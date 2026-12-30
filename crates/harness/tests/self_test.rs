// SPDX-License-Identifier: AGPL-3.0-or-later
//! End to end without containers: the fixture upstream runs in-process and is
//! both the oracle and the only target, so every answer must be "forwarded" and
//! every expectation that a plain forwarder meets must pass.

use ruddi_conformance::runner::{RunOptions, run};
use ruddi_conformance_format::{QuerySet, TargetsFile, Verdict};
use ruddi_fixture_dns::{Fixture, config::Config, control, server, zones::ZoneSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

async fn start_fixture() -> (std::net::SocketAddr, std::net::SocketAddr) {
    let config = Config::load(&repo().join("fixtures/fixture.toml")).unwrap();
    let zones = ZoneSet::load_dir(&config.zones).unwrap();
    let fixture = Arc::new(Fixture::new(zones, config));
    // UDP and TCP on the same port.
    let (udp, tcp) = loop {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port();
        if let Ok(tcp) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            break (udp, tcp);
        }
    };
    let dns = udp.local_addr().unwrap();
    let ctl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctl_addr = ctl.local_addr().unwrap();
    tokio::spawn(server::serve_udp_socket(fixture.clone(), Arc::new(udp)));
    tokio::spawn(server::serve_tcp_listener(fixture.clone(), tcp));
    tokio::spawn(control::serve_listener(fixture, ctl));
    (dns, ctl_addr)
}

fn targets(dns: std::net::SocketAddr, ctl: std::net::SocketAddr) -> TargetsFile {
    let text = format!(
        r#"
format = 1
[oracle]
address = "{dns}"
control = "{ctl}"
[[target]]
name = "fixture"
role = "subject"
address = "{dns}"
egress = "127.0.0.1"
capabilities = ["tcp"]
"#
    );
    TargetsFile::parse(&text, Path::new("self-test.toml")).unwrap()
}

fn load(name: &str) -> QuerySet {
    QuerySet::load(&repo().join("querysets").join(name)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn smoke_set_passes_against_the_fixture_itself() {
    let (dns, ctl) = start_fixture().await;
    let report = run(
        &[load("smoke.toml"), load("transport.toml")],
        &targets(dns, ctl),
        &RunOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(report.subject.as_deref(), Some("fixture"));
    assert!(report.upstream_log);
    for set in &report.sets {
        for c in &set.cases {
            let r = &c.results[0];
            let o = r.observed.as_ref().expect("answered");
            if set.id == "smoke" {
                assert_eq!(o.verdict, Verdict::Forwarded, "{}", c.full_id);
            }
            if let Some(e) = &r.expect {
                assert!(e.passed(), "{}: {:?}", c.full_id, e.failures);
            }
        }
    }
    assert_eq!(report.subject_failures(), 0);
    let text = report.render_text(true);
    assert!(text.contains("smoke"));
    assert!(report.render_markdown().contains("| `a` |"));
}

#[tokio::test(flavor = "multi_thread")]
async fn blocking_expectations_fail_on_a_plain_forwarder() {
    let (dns, ctl) = start_fixture().await;
    let opts = RunOptions {
        include_unsupported: true,
        ..RunOptions::default()
    };
    let report = run(&[load("blocking.toml")], &targets(dns, ctl), &opts)
        .await
        .unwrap();
    let listed = report.sets[0]
        .cases
        .iter()
        .find(|c| c.id == "listed-a")
        .unwrap();
    let r = &listed.results[0];
    assert_eq!(r.observed.as_ref().unwrap().verdict, Verdict::Forwarded);
    assert!(!r.expect.as_ref().unwrap().passed());
    // Without --include-unsupported the target lacks `blocklist` and is not asked.
    let report = run(
        &[load("blocking.toml")],
        &targets(dns, ctl),
        &RunOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        report.sets[0]
            .cases
            .iter()
            .all(|c| !c.results[0].applicable)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_failures_are_classified() {
    let (dns, ctl) = start_fixture().await;
    let opts = RunOptions {
        filter: vec!["servfail".into(), "refused".into(), "slow".into()],
        ..RunOptions::default()
    };
    let report = run(&[load("upstream-failures.toml")], &targets(dns, ctl), &opts)
        .await
        .unwrap();
    let verdict = |id: &str| {
        let c = report.sets[0].cases.iter().find(|c| c.id == id).unwrap();
        c.results[0].observed.as_ref().unwrap().verdict
    };
    assert_eq!(verdict("servfail"), Verdict::Servfail);
    assert_eq!(verdict("refused"), Verdict::Refused);
    assert_eq!(verdict("slow"), Verdict::Forwarded);
}
