// SPDX-License-Identifier: AGPL-3.0-or-later
//! Runs query sets against the targets and builds the report.

use anyhow::{Context, Result, bail};
use hickory_proto::rr::RecordType;
use ruddi_conformance_format::{
    Capability, Case, Field, Query, QuerySet, Role, Target, TargetsFile, Transport,
};
use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime};

use crate::client::{build_query, exchange};
use crate::evaluate::{Observed, UpstreamSeen, check, diff, show};
use crate::observe::Observation;
use crate::report::{
    CaseReport, CompareStatus, Comparison, FieldDiff, Report, SetReport, TargetInfo, TargetResult,
    TargetStatus, rfc3339,
};
use crate::upstream::{ControlClient, UpstreamQuery};

/// Name the readiness probe asks every target and the fixture upstream for.
/// The fixture zones must answer it (see `fixtures/zones/harness.fixture.zone`).
pub const PROBE_NAME: &str = "ready.harness.fixture.";

#[derive(Debug, Clone)]
pub struct RunOptions {
    /// Use this target as the subject instead of the file's `role = "subject"`.
    /// `Some("none")` forces survey mode.
    pub subject: Option<String>,
    /// Only these targets (and the subject, if it is one of them).
    pub only: Option<Vec<String>>,
    /// Only cases whose full id contains one of these strings.
    pub filter: Vec<String>,
    /// Query targets even when they lack a required capability.
    pub include_unsupported: bool,
    /// Wait this long before reading the upstream log, for cases that need it.
    pub settle: Duration,
    /// Default per-query timeout.
    pub timeout: Duration,
}

impl Default for RunOptions {
    fn default() -> Self {
        RunOptions {
            subject: None,
            only: None,
            filter: vec![],
            include_unsupported: false,
            settle: Duration::from_millis(150),
            timeout: Duration::from_millis(2000),
        }
    }
}

struct Active {
    target: Target,
    timeout: Duration,
}

pub async fn run(sets: &[QuerySet], file: &TargetsFile, opts: &RunOptions) -> Result<Report> {
    let started = SystemTime::now();
    let clock = Instant::now();
    let run_id = run_id();

    // Pick targets.
    let mut selected: Vec<Target> = file
        .targets
        .iter()
        .filter(|t| t.enabled)
        .filter(|t| opts.only.as_ref().is_none_or(|o| o.contains(&t.name)))
        .cloned()
        .collect();
    if let Some(only) = &opts.only {
        for n in only {
            if file.get(n).is_none() {
                bail!("unknown target `{n}` (not in {})", file.path.display());
            }
        }
    }
    let subject_name = match opts.subject.as_deref() {
        Some("none") => None,
        Some(n) => {
            if !selected.iter().any(|t| t.name == n) {
                bail!("subject `{n}` is not an enabled, selected target");
            }
            Some(n.to_string())
        }
        None => selected
            .iter()
            .find(|t| t.role == Role::Subject)
            .map(|t| t.name.clone()),
    };
    // The subject goes first; everything else is a reference for this run.
    selected.sort_by_key(|t| Some(&t.name) != subject_name.as_ref());

    // The oracle must answer; targets that don't are reported and left out.
    let oracle = file.oracle.address;
    let probe = probe_query();
    let o = probe_once(oracle, &probe, opts.timeout).await;
    if !o.answered() {
        bail!(
            "the fixture upstream at {oracle} does not answer ({}); is the environment up?",
            o.error.as_deref().unwrap_or("no answer")
        );
    }
    let mut infos = Vec::new();
    let mut active = Vec::new();
    for t in selected {
        let timeout = t
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(opts.timeout);
        let p = probe_once(t.address, &probe, timeout).await;
        let status = if p.answered() {
            TargetStatus::Ok
        } else {
            TargetStatus::Unreachable
        };
        infos.push(TargetInfo {
            name: t.name.clone(),
            role: if Some(&t.name) == subject_name.as_ref() {
                "subject"
            } else {
                "reference"
            },
            product: t.product.clone(),
            address: t.address.to_string(),
            capabilities: t.capabilities.iter().copied().collect(),
            status,
            note: p.error.clone(),
        });
        if p.answered() {
            active.push(Active { target: t, timeout });
        } else {
            tracing::warn!(
                "target {} at {} does not answer; leaving it out",
                t.name,
                t.address
            );
        }
    }
    let subject_name = subject_name.filter(|s| active.iter().any(|a| &a.target.name == s));

    let mut control = match file.oracle.control {
        Some(addr) => match ControlClient::connect(addr).await {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!("no upstream query log: {e:#}");
                None
            }
        },
        None => None,
    };

    let mut set_reports = Vec::new();
    let mut n = 0usize;
    for set in sets {
        let mut cases = Vec::new();
        for case in &set.cases {
            if !opts.filter.is_empty()
                && !opts
                    .filter
                    .iter()
                    .any(|f| case.full_id.contains(f.as_str()))
            {
                continue;
            }
            n += 1;
            let nonce = format!("{run_id}-{n}");
            cases.push(
                run_case(
                    case,
                    &nonce,
                    oracle,
                    &active,
                    subject_name.as_deref(),
                    control.as_mut(),
                    opts,
                )
                .await?,
            );
        }
        if !cases.is_empty() {
            set_reports.push(SetReport {
                id: set.id.clone(),
                title: set.title.clone(),
                path: set.path.display().to_string(),
                spec: set.spec.clone(),
                cases,
            });
        }
    }

    let mut report = Report {
        format: 1,
        tool_version: env!("CARGO_PKG_VERSION"),
        run_id,
        started: rfc3339(started),
        duration_ms: clock.elapsed().as_millis() as u64,
        subject: subject_name,
        oracle: oracle.to_string(),
        upstream_log: control.is_some(),
        targets: infos,
        sets: set_reports,
        summary: Default::default(),
    };
    report.summarise();
    Ok(report)
}

fn probe_query() -> Query {
    Query {
        qname: PROBE_NAME.into(),
        qtype: RecordType::A,
        qclass: hickory_proto::rr::DNSClass::IN,
        transport: Transport::Udp,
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

async fn probe_once(addr: SocketAddr, q: &Query, timeout: Duration) -> Observation {
    // A few tries: containers that just started can drop the first packets.
    let mut last = None;
    for _ in 0..3 {
        let msg = build_query(q, "", query_id()).expect("probe query is valid");
        let ex = exchange(addr, &msg, Transport::Udp, timeout).await;
        let o = Observation::from_exchange(&ex);
        if o.answered() {
            return o;
        }
        last = Some(o);
    }
    last.expect("at least one try")
}

async fn ask(addr: SocketAddr, q: &Query, nonce: &str, timeout: Duration) -> Result<Observation> {
    let mut obs = None;
    for _ in 0..q.repeat {
        let msg = build_query(q, nonce, query_id())?;
        let ex = exchange(addr, &msg, q.transport, timeout).await;
        obs = Some(Observation::from_exchange(&ex));
    }
    Ok(obs.expect("repeat >= 1"))
}

fn needs_upstream(case: &Case) -> bool {
    case.compare.contains(&Field::Upstream)
        || case
            .expect
            .as_ref()
            .is_some_and(|e| e.upstream.is_some() || e.upstream_ecs.is_some())
}

async fn run_case(
    case: &Case,
    nonce: &str,
    oracle: SocketAddr,
    active: &[Active],
    subject: Option<&str>,
    control: Option<&mut ControlClient>,
    opts: &RunOptions,
) -> Result<CaseReport> {
    let qname = case.query.qname_with(nonce);
    let mut report = CaseReport {
        id: case.id.clone(),
        full_id: case.full_id.clone(),
        description: case.description.clone(),
        qname: qname.clone(),
        qtype: case.query.qtype.to_string(),
        transport: case.query.transport.to_string(),
        compare: case.compare.clone(),
        skipped: case.skip.clone(),
        oracle: None,
        results: vec![],
    };
    if case.skip.is_some() {
        return Ok(report);
    }

    let (mark, mut control) = match control {
        Some(c) => match c.mark().await {
            Ok(m) => (Some(m), Some(c)),
            Err(e) => {
                tracing::warn!("upstream log: {e:#}");
                (None, None)
            }
        },
        None => (None, None),
    };

    // The oracle is asked once, plainly: it is the truth the verdicts are derived from.
    let mut oq = case.query.clone();
    oq.repeat = 1;
    // Never wait longer for the oracle than the default: a case with a long
    // timeout is usually one where the upstream drops the query on purpose.
    let oracle_timeout = case
        .query
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or(opts.timeout)
        .min(opts.timeout);
    let oracle_obs = ask(oracle, &oq, nonce, oracle_timeout).await?;

    // Targets in parallel, each with its own repeats in sequence.
    let mut handles = Vec::new();
    for a in active {
        let applicable = a.target.has_all(&case.requires) || opts.include_unsupported;
        if !applicable {
            handles.push(None);
            continue;
        }
        let timeout = case
            .query
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(a.timeout);
        let (addr, q, nonce) = (a.target.address, case.query.clone(), nonce.to_string());
        handles.push(Some(tokio::spawn(async move {
            ask(addr, &q, &nonce, timeout).await
        })));
    }
    let mut observations: Vec<Option<Observation>> = Vec::new();
    for h in handles {
        observations.push(match h {
            Some(h) => Some(h.await.context("query task")??),
            None => None,
        });
    }

    let upstream_log: Option<Vec<UpstreamQuery>> = match (mark, control.as_mut()) {
        (Some(m), Some(c)) => {
            if needs_upstream(case) {
                tokio::time::sleep(opts.settle).await;
            }
            c.since(m).await.ok()
        }
        _ => None,
    };

    let oracle_observed = Observed {
        verdict: oracle_obs.verdict(&oracle_obs),
        obs: oracle_obs.clone(),
        upstream: UpstreamSeen::default(),
    };

    let mut observed: Vec<Option<Observed>> = Vec::new();
    for (a, o) in active.iter().zip(observations) {
        observed.push(o.map(|obs| Observed {
            verdict: obs.verdict(&oracle_obs),
            upstream: upstream_seen(&a.target, &qname, upstream_log.as_deref()),
            obs,
        }));
    }

    let subject_idx = subject.and_then(|s| active.iter().position(|a| a.target.name == s));
    let subject_obs = subject_idx.and_then(|i| observed[i].clone());

    for (i, (a, o)) in active.iter().zip(observed.iter()).enumerate() {
        let missing: Vec<Capability> = a.target.missing(&case.requires);
        let Some(o) = o else {
            report.results.push(TargetResult {
                target: a.target.name.clone(),
                applicable: false,
                missing,
                observed: None,
                expect: None,
                comparison: None,
            });
            continue;
        };
        let expect = case.expect.as_ref().map(|e| check(e, o, nonce));
        let comparison = match (&subject_obs, subject_idx) {
            (Some(s), Some(si)) if si != i => Some(compare(case, &a.target.name, s, o)),
            (None, Some(si)) if si != i => Some(Comparison {
                status: CompareStatus::Incomparable,
                fields: vec![],
                known_reason: None,
            }),
            _ => None,
        };
        report.results.push(TargetResult {
            target: a.target.name.clone(),
            applicable: true,
            missing,
            observed: Some(o.clone()),
            expect,
            comparison,
        });
    }
    report.oracle = Some(oracle_observed);
    Ok(report)
}

fn compare(case: &Case, reference: &str, subject: &Observed, other: &Observed) -> Comparison {
    let fields = diff(&case.compare, subject, other);
    if fields.is_empty() {
        return Comparison {
            status: CompareStatus::Same,
            fields: vec![],
            known_reason: None,
        };
    }
    let known: Vec<_> = case
        .known
        .iter()
        .filter(|k| k.target == reference)
        .collect();
    let covered = |f: &Field| {
        known
            .iter()
            .any(|k| k.fields.is_empty() || k.fields.contains(f))
    };
    let all_known = fields.iter().all(covered);
    let diffs = fields
        .iter()
        .map(|f| FieldDiff {
            field: *f,
            subject: show(*f, subject),
            reference: show(*f, other),
            known: covered(f),
        })
        .collect();
    Comparison {
        status: if all_known {
            CompareStatus::Known
        } else {
            CompareStatus::Differs
        },
        fields: diffs,
        known_reason: (!known.is_empty()).then(|| {
            known
                .iter()
                .map(|k| k.reason.clone())
                .collect::<Vec<_>>()
                .join("; ")
        }),
    }
}

fn upstream_seen(t: &Target, qname: &str, log: Option<&[UpstreamQuery]>) -> UpstreamSeen {
    let (Some(log), Some(egress)) = (log, t.egress) else {
        return UpstreamSeen::default();
    };
    let q = qname.to_ascii_lowercase();
    let hits: Vec<&UpstreamQuery> = log
        .iter()
        .filter(|e| e.src == egress && e.qname == q)
        .collect();
    UpstreamSeen {
        forwarded: Some(!hits.is_empty()),
        ecs: hits.iter().filter_map(|e| e.ecs.clone()).collect(),
    }
}

/// Random enough for query ids and run ids: std's per-process random hasher keys.
fn random_u64() -> u64 {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    );
    h.finish()
}

fn query_id() -> u16 {
    (random_u64() & 0xffff) as u16
}

/// Short lower-case id used in nonces, so names stay valid DNS labels.
fn run_id() -> String {
    format!("r{:08x}", random_u64() as u32)
}

/// Targets in report order: subject first. Used by renderers.
pub fn target_order(report: &Report) -> Vec<String> {
    report
        .targets
        .iter()
        .filter(|t| t.status == TargetStatus::Ok)
        .map(|t| t.name.clone())
        .collect()
}

/// Per-target lookup of a case's results.
pub fn results_by_target(case: &CaseReport) -> BTreeMap<&str, &TargetResult> {
    case.results
        .iter()
        .map(|r| (r.target.as_str(), r))
        .collect()
}
