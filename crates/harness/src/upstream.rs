// SPDX-License-Identifier: AGPL-3.0-or-later
//! Client for the fixture upstream's control port (its query log).

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// One query the fixture upstream received (mirrors `ruddi_fixture_dns::log::LogEntry`).
#[derive(Debug, Clone, Deserialize)]
pub struct UpstreamQuery {
    pub seq: u64,
    pub src: IpAddr,
    pub transport: String,
    pub qname: String,
    pub qtype: String,
    #[serde(default)]
    pub ecs: Option<String>,
    #[serde(default)]
    pub dnssec_ok: bool,
}

pub struct ControlClient {
    lines: tokio::io::Lines<BufReader<OwnedReadHalf>>,
    w: OwnedWriteHalf,
}

const IO_TIMEOUT: Duration = Duration::from_secs(5);

impl ControlClient {
    pub async fn connect(addr: SocketAddr) -> Result<ControlClient> {
        let s = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr))
            .await
            .context("timeout")?
            .with_context(|| format!("connecting to the fixture control port {addr}"))?;
        let (r, w) = s.into_split();
        let mut c = ControlClient {
            lines: BufReader::new(r).lines(),
            w,
        };
        let pong = c.command("PING").await?;
        if pong != "PONG" {
            bail!("unexpected control reply `{pong}`");
        }
        Ok(c)
    }

    async fn send(&mut self, cmd: &str) -> Result<()> {
        self.w.write_all(format!("{cmd}\n").as_bytes()).await?;
        Ok(())
    }

    async fn line(&mut self) -> Result<String> {
        tokio::time::timeout(IO_TIMEOUT, self.lines.next_line())
            .await
            .context("control port timeout")??
            .context("control port closed")
    }

    async fn command(&mut self, cmd: &str) -> Result<String> {
        self.send(cmd).await?;
        self.line().await
    }

    pub async fn mark(&mut self) -> Result<u64> {
        let l = self.command("MARK").await?;
        l.parse().with_context(|| format!("bad MARK reply `{l}`"))
    }

    pub async fn since(&mut self, seq: u64) -> Result<Vec<UpstreamQuery>> {
        self.send(&format!("LOG {seq}")).await?;
        let mut out = Vec::new();
        loop {
            let l = self.line().await?;
            if l == "." {
                return Ok(out);
            }
            if let Some(e) = l.strip_prefix("ERR") {
                bail!("control port error:{e}");
            }
            out.push(serde_json::from_str(&l).with_context(|| format!("bad log line `{l}`"))?);
        }
    }
}
