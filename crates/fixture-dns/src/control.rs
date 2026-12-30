// SPDX-License-Identifier: AGPL-3.0-or-later
//! Control port: a line protocol over TCP for the harness.
//!
//! ```text
//! PING           -> PONG
//! MARK           -> <seq>            newest log sequence number
//! LOG <seq>      -> one JSON object per line for entries newer than <seq>, then "."
//! CLEAR          -> OK               drop all log entries
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::server::Fixture;

pub async fn serve(fixture: Arc<Fixture>, addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("control port on {}", listener.local_addr()?);
    serve_listener(fixture, listener).await
}

pub async fn serve_listener(fixture: Arc<Fixture>, listener: TcpListener) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let f = fixture.clone();
        tokio::spawn(async move {
            if let Err(e) = conn(f, stream).await {
                tracing::debug!("control {peer}: {e}");
            }
        });
    }
}

async fn conn(f: Arc<Fixture>, stream: TcpStream) -> std::io::Result<()> {
    let (r, mut w) = stream.into_split();
    let mut lines = BufReader::new(r).lines();
    while let Some(line) = lines.next_line().await? {
        let mut parts = line.split_whitespace();
        let out = match (parts.next(), parts.next()) {
            (Some("PING"), None) => "PONG\n".to_string(),
            (Some("MARK"), None) => format!("{}\n", f.log.mark()),
            (Some("LOG"), Some(n)) => match n.parse::<u64>() {
                Ok(after) => {
                    let mut s = String::new();
                    for e in f.log.since(after) {
                        s.push_str(&serde_json::to_string(&e).unwrap_or_default());
                        s.push('\n');
                    }
                    s.push_str(".\n");
                    s
                }
                Err(_) => "ERR bad sequence number\n".to_string(),
            },
            (Some("CLEAR"), None) => {
                f.log.clear();
                "OK\n".to_string()
            }
            _ => "ERR unknown command\n".to_string(),
        };
        w.write_all(out.as_bytes()).await?;
    }
    Ok(())
}
