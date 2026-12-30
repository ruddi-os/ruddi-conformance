// SPDX-License-Identifier: AGPL-3.0-or-later
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use hickory_proto::rr::{DNSClass, RecordType};
use ruddi_conformance::client::{build_query, exchange};
use ruddi_conformance::observe::Observation;
use ruddi_conformance::runner::{self, PROBE_NAME, RunOptions};
use ruddi_conformance_format::{Query, QuerySet, TargetsFile, Transport, load_dir};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{Duration, Instant};

/// Differential DNS conformance harness for RuDDI.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Check query-set files (and optionally a targets file) without sending anything.
    Lint {
        /// Targets file to cross-check `known` entries against.
        #[arg(long)]
        targets: Option<PathBuf>,
        /// Query-set files or directories.
        #[arg(default_value = "querysets")]
        paths: Vec<PathBuf>,
    },
    /// Run query sets against the targets.
    Run {
        #[arg(long, default_value = "targets/local.toml")]
        targets: PathBuf,
        /// Subject for this run (a target name), or `none` for survey mode.
        #[arg(long)]
        subject: Option<String>,
        /// Only these targets (comma separated).
        #[arg(long, value_delimiter = ',')]
        only: Option<Vec<String>>,
        /// Only cases whose id contains this text (repeatable).
        #[arg(long = "case")]
        cases: Vec<String>,
        /// Also query targets that lack a capability the case requires.
        #[arg(long)]
        include_unsupported: bool,
        /// Directory for report.json and report.md.
        #[arg(long)]
        out: Option<PathBuf>,
        /// What to print.
        #[arg(long, value_enum, default_value_t = Output::Text)]
        format: Output,
        /// Show references' spec failures and known differences too.
        #[arg(short, long)]
        verbose: bool,
        /// Exit with status 1 on differences between subject and references
        /// that no `known` entry covers (default: only on subject failures).
        #[arg(long)]
        fail_on_diff: bool,
        /// Per-query timeout in milliseconds.
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
        /// Query-set files or directories.
        #[arg(default_value = "querysets")]
        paths: Vec<PathBuf>,
    },
    /// Check that the fixture upstream and the targets answer.
    Probe {
        #[arg(long, default_value = "targets/local.toml")]
        targets: PathBuf,
        /// Keep trying for this many seconds until everything answers.
        #[arg(long, default_value_t = 0)]
        wait: u64,
    },
    /// Ask every target one question and show the answers side by side.
    Query {
        #[arg(long, default_value = "targets/local.toml")]
        targets: PathBuf,
        qname: String,
        #[arg(default_value = "A")]
        qtype: String,
        #[arg(long)]
        tcp: bool,
        /// Set the DNSSEC OK bit.
        #[arg(long = "do")]
        dnssec_ok: bool,
        /// Attach EDNS Client Subnet, `address/prefix`.
        #[arg(long)]
        ecs: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Output {
    Text,
    Json,
    Markdown,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    match real_main().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

async fn real_main() -> Result<ExitCode> {
    match Cli::parse().cmd {
        Cmd::Lint { targets, paths } => lint(targets.as_deref(), &paths),
        Cmd::Run {
            targets,
            subject,
            only,
            cases,
            include_unsupported,
            out,
            format,
            verbose,
            fail_on_diff,
            timeout_ms,
            paths,
        } => {
            let file = TargetsFile::load(&targets)?;
            let sets = load_sets(&paths)?;
            check_known_targets(&sets, &file)?;
            let opts = RunOptions {
                subject,
                only,
                filter: cases,
                include_unsupported,
                timeout: Duration::from_millis(timeout_ms),
                ..RunOptions::default()
            };
            let report = runner::run(&sets, &file, &opts).await?;
            if let Some(dir) = out {
                std::fs::create_dir_all(&dir)
                    .with_context(|| format!("creating {}", dir.display()))?;
                std::fs::write(
                    dir.join("report.json"),
                    serde_json::to_string_pretty(&report)?,
                )?;
                std::fs::write(dir.join("report.md"), report.render_markdown())?;
            }
            match format {
                Output::Text => print!("{}", report.render_text(verbose)),
                Output::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                Output::Markdown => print!("{}", report.render_markdown()),
            }
            let failed = report.subject_failures() > 0
                || (fail_on_diff && report.unexpected_differences() > 0);
            Ok(if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        Cmd::Probe { targets, wait } => probe(&targets, wait).await,
        Cmd::Query {
            targets,
            qname,
            qtype,
            tcp,
            dnssec_ok,
            ecs,
        } => adhoc(&targets, &qname, &qtype, tcp, dnssec_ok, ecs).await,
    }
}

fn load_sets(paths: &[PathBuf]) -> Result<Vec<QuerySet>> {
    let mut sets = Vec::new();
    let mut errors = Vec::new();
    for p in paths {
        let (s, e) = load_dir(p);
        sets.extend(s);
        errors.extend(e);
    }
    if !errors.is_empty() {
        for e in &errors {
            eprintln!("{e}");
        }
        bail!(
            "{} query-set file(s) have errors (run `lint` for details)",
            errors.len()
        );
    }
    if sets.is_empty() {
        bail!(
            "no query sets found in {}",
            paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    Ok(sets)
}

fn check_known_targets(sets: &[QuerySet], file: &TargetsFile) -> Result<()> {
    let mut bad = Vec::new();
    for s in sets {
        for t in s.referenced_targets() {
            if file.get(t).is_none() {
                bad.push(format!(
                    "{}: `known` names target `{t}`, which {} does not define",
                    s.path.display(),
                    file.path.display()
                ));
            }
        }
    }
    if bad.is_empty() {
        Ok(())
    } else {
        bail!(bad.join("\n"))
    }
}

fn lint(targets: Option<&Path>, paths: &[PathBuf]) -> Result<ExitCode> {
    let mut ok = true;
    let mut sets = Vec::new();
    for p in paths {
        let (s, errors) = load_dir(p);
        for e in errors {
            ok = false;
            eprintln!("{e}");
        }
        sets.extend(s);
    }
    let cases: usize = sets.iter().map(|s| s.cases.len()).sum();
    if let Some(t) = targets {
        match TargetsFile::load(t) {
            Ok(file) => {
                if let Err(e) = check_known_targets(&sets, &file) {
                    ok = false;
                    eprintln!("{e}");
                }
            }
            Err(e) => {
                ok = false;
                eprintln!("{e}");
            }
        }
    }
    if ok {
        println!("ok: {} query sets, {cases} cases", sets.len());
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn plain_query(qname: &str, qtype: RecordType, transport: Transport) -> Query {
    Query {
        qname: qname.to_string(),
        qtype,
        qclass: DNSClass::IN,
        transport,
        rd: true,
        cd: false,
        dnssec_ok: false,
        edns: true,
        udp_size: 1232,
        ecs: None,
        repeat: 1,
        timeout_ms: None,
    }
}

async fn ask_once(addr: std::net::SocketAddr, q: &Query, timeout: Duration) -> Result<Observation> {
    let msg = build_query(q, "", rand_id())?;
    Ok(Observation::from_exchange(
        &exchange(addr, &msg, q.transport, timeout).await,
    ))
}

fn rand_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u8(0);
    h.finish() as u16
}

async fn probe(targets: &Path, wait: u64) -> Result<ExitCode> {
    let file = TargetsFile::load(targets)?;
    let q = plain_query(PROBE_NAME, RecordType::A, Transport::Udp);
    let deadline = Instant::now() + Duration::from_secs(wait);
    let timeout = Duration::from_millis(1500);
    loop {
        let mut all = true;
        let mut lines = Vec::new();
        let o = ask_once(file.oracle.address, &q, timeout).await?;
        all &= o.answered();
        lines.push(format!(
            "  {:<12} {:<22} {}",
            "oracle",
            file.oracle.address,
            status(&o)
        ));
        for t in file.targets.iter().filter(|t| t.enabled) {
            let o = ask_once(t.address, &q, timeout).await?;
            all &= o.answered();
            lines.push(format!("  {:<12} {:<22} {}", t.name, t.address, status(&o)));
        }
        if all || Instant::now() >= deadline {
            println!("{}", lines.join("\n"));
            return Ok(if all {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            });
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn status(o: &Observation) -> String {
    match o.rcode {
        Some(r) => format!("{r} in {:.1} ms", o.latency_ms),
        None => format!("no answer: {}", o.error.as_deref().unwrap_or("?")),
    }
}

async fn adhoc(
    targets: &Path,
    qname: &str,
    qtype: &str,
    tcp: bool,
    dnssec_ok: bool,
    ecs: Option<String>,
) -> Result<ExitCode> {
    let file = TargetsFile::load(targets)?;
    let qname = if qname.ends_with('.') {
        qname.to_string()
    } else {
        format!("{qname}.")
    };
    let rtype = RecordType::from_str(&qtype.to_ascii_uppercase())
        .map_err(|_| anyhow::anyhow!("unknown type {qtype}"))?;
    let mut q = plain_query(
        &qname,
        rtype,
        if tcp { Transport::Tcp } else { Transport::Udp },
    );
    q.dnssec_ok = dnssec_ok;
    q.ecs = ecs;
    let timeout = Duration::from_millis(2000);
    let oracle = ask_once(file.oracle.address, &q, timeout).await?;
    let mut rows = vec![("oracle".to_string(), oracle.clone())];
    for t in file.targets.iter().filter(|t| t.enabled) {
        rows.push((t.name.clone(), ask_once(t.address, &q, timeout).await?));
    }
    for (name, o) in rows {
        let verdict = if name == "oracle" {
            String::new()
        } else {
            o.verdict(&oracle).to_string()
        };
        println!("{name:<12} {:<10} {verdict}", status(&o));
        let flags = o.flags;
        println!(
            "             flags:{}{}{}{}{}",
            if flags.aa { " aa" } else { "" },
            if flags.tc { " tc" } else { "" },
            if flags.ra { " ra" } else { "" },
            if flags.ad { " ad" } else { "" },
            if flags.cd { " cd" } else { "" }
        );
        for r in &o.records {
            println!("             {} {} {} {}", r.owner, r.ttl, r.rtype, r.data);
        }
        if let Some(t) = o.negative_ttl {
            println!("             (SOA in authority, TTL {t})");
        }
        for e in &o.ede {
            println!("             EDE {} {}", e.code, e.text);
        }
    }
    Ok(ExitCode::SUCCESS)
}
