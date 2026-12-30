// SPDX-License-Identifier: AGPL-3.0-or-later
use anyhow::{Context, Result};
use clap::Parser;
use ruddi_fixture_dns::{Fixture, config::Config, control, http, server, zones::ZoneSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

/// Fixture upstream for RuDDI conformance runs.
#[derive(Parser, Debug)]
#[command(version)]
struct Args {
    /// Path to fixture.toml.
    #[arg(long, default_value = "fixtures/fixture.toml")]
    config: PathBuf,
    /// DNS listen address (UDP and TCP).
    #[arg(long, default_value = "0.0.0.0:53")]
    dns: SocketAddr,
    /// Control port listen address (query log for the harness).
    #[arg(long)]
    control: Option<SocketAddr>,
    /// HTTP listen address for the list files.
    #[arg(long)]
    http: Option<SocketAddr>,
    /// Load and check the configuration and zones, then exit.
    #[arg(long)]
    check: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    let config = Config::load(&args.config)?;
    let zones = ZoneSet::load_dir(&config.zones)?;
    tracing::info!(
        "loaded {} zones from {}",
        zones.len(),
        config.zones.display()
    );
    if args.check {
        println!("ok: {} zones", zones.len());
        return Ok(());
    }
    let lists = config.lists.clone();
    let fixture = Arc::new(Fixture::new(zones, config));

    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(server::serve_udp(fixture.clone(), args.dns));
    tasks.spawn(server::serve_tcp(fixture.clone(), args.dns));
    if let Some(addr) = args.control {
        tasks.spawn(control::serve(fixture.clone(), addr));
    }
    if let Some(addr) = args.http {
        let root = lists.context("--http needs `lists` in fixture.toml")?;
        tasks.spawn(http::serve(root, addr));
    }
    tokio::select! {
        r = tasks.join_next() => {
            if let Some(r) = r { r??; }
        }
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}
