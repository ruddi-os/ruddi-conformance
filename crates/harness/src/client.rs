// SPDX-License-Identifier: AGPL-3.0-or-later
//! A small, fully controllable DNS client: we build every query ourselves so that
//! flags, EDNS options and the transport are exactly what the case says.

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query as DnsQuery};
use hickory_proto::rr::Name;
use hickory_proto::rr::rdata::opt::{ClientSubnet, EdnsOption};
use ruddi_conformance_format::{Query, Transport};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// One query/response exchange with a server.
#[derive(Debug, Clone)]
pub struct Exchange {
    pub response: Option<Message>,
    /// Why there is no response (timeout, connection refused, parse error).
    pub error: Option<String>,
    pub latency: Duration,
    /// Transport of the final attempt.
    pub transport: &'static str,
    /// The UDP answer was truncated and the query was retried over TCP.
    pub retried_tcp: bool,
}

/// Build the wire query for `q` with `{nonce}` replaced.
pub fn build_query(q: &Query, nonce: &str, id: u16) -> anyhow::Result<Message> {
    let name = Name::from_ascii(q.qname_with(nonce))?;
    let mut dq = DnsQuery::query(name, q.qtype);
    dq.set_query_class(q.qclass);
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = q.rd;
    m.metadata.checking_disabled = q.cd;
    m.add_query(dq);
    if q.edns {
        let mut edns = Edns::new();
        edns.set_max_payload(q.udp_size);
        edns.set_dnssec_ok(q.dnssec_ok);
        if let Some(ecs) = &q.ecs {
            let subnet =
                ClientSubnet::from_str(ecs).map_err(|e| anyhow::anyhow!("ecs `{ecs}`: {e}"))?;
            edns.options_mut().insert(EdnsOption::Subnet(subnet));
        }
        m.set_edns(edns);
    }
    Ok(m)
}

/// Send `msg` to `server` the way the case's transport says.
pub async fn exchange(
    server: SocketAddr,
    msg: &Message,
    transport: Transport,
    timeout: Duration,
) -> Exchange {
    let start = Instant::now();
    let bytes = match msg.to_vec() {
        Ok(b) => b,
        Err(e) => return failed(start, "udp", format!("encode: {e}")),
    };
    match transport {
        Transport::Tcp => tcp(server, &bytes, msg.metadata.id, timeout, start, false).await,
        Transport::Udp | Transport::UdpNoRetry => {
            let ex = udp(server, &bytes, msg.metadata.id, timeout, start).await;
            let truncated = ex.response.as_ref().is_some_and(|r| r.metadata.truncation);
            if truncated && transport == Transport::Udp {
                tcp(server, &bytes, msg.metadata.id, timeout, start, true).await
            } else {
                ex
            }
        }
    }
}

fn failed(start: Instant, transport: &'static str, error: String) -> Exchange {
    Exchange {
        response: None,
        error: Some(error),
        latency: start.elapsed(),
        transport,
        retried_tcp: false,
    }
}

async fn udp(
    server: SocketAddr,
    bytes: &[u8],
    id: u16,
    timeout: Duration,
    start: Instant,
) -> Exchange {
    let bind: SocketAddr = match server.ip() {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let sock = match UdpSocket::bind(bind).await {
        Ok(s) => s,
        Err(e) => return failed(start, "udp", format!("bind: {e}")),
    };
    if let Err(e) = sock.send_to(bytes, server).await {
        return failed(start, "udp", format!("send: {e}"));
    }
    let deadline = start + timeout;
    let mut buf = vec![0u8; 65535];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
            Err(_) => return failed(start, "udp", "timeout".into()),
            Ok(Err(e)) => return failed(start, "udp", format!("recv: {e}")),
            Ok(Ok((n, from))) => {
                // Ignore stray datagrams and answers to other ids (spoofing-style checks).
                if from != server || n < 2 || u16::from_be_bytes([buf[0], buf[1]]) != id {
                    continue;
                }
                return parsed(&buf[..n], start, "udp", false);
            }
        }
    }
}

async fn tcp(
    server: SocketAddr,
    bytes: &[u8],
    id: u16,
    timeout: Duration,
    start: Instant,
    retried: bool,
) -> Exchange {
    let fut = async {
        let mut s = TcpStream::connect(server)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let mut out = Vec::with_capacity(bytes.len() + 2);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(bytes);
        s.write_all(&out).await.map_err(|e| format!("send: {e}"))?;
        loop {
            let mut len = [0u8; 2];
            s.read_exact(&mut len)
                .await
                .map_err(|e| format!("recv: {e}"))?;
            let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut buf)
                .await
                .map_err(|e| format!("recv: {e}"))?;
            if buf.len() >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == id {
                return Ok::<_, String>(buf);
            }
        }
    };
    match tokio::time::timeout(timeout.saturating_sub(start.elapsed()), fut).await {
        Err(_) => Exchange {
            retried_tcp: retried,
            ..failed(start, "tcp", "timeout".into())
        },
        Ok(Err(e)) => Exchange {
            retried_tcp: retried,
            ..failed(start, "tcp", e)
        },
        Ok(Ok(buf)) => parsed(&buf, start, "tcp", retried),
    }
}

fn parsed(buf: &[u8], start: Instant, transport: &'static str, retried_tcp: bool) -> Exchange {
    match Message::from_vec(buf) {
        Ok(m) => Exchange {
            response: Some(m),
            error: None,
            latency: start.elapsed(),
            transport,
            retried_tcp,
        },
        Err(e) => Exchange {
            retried_tcp,
            ..failed(
                start,
                transport,
                format!("unparseable response ({} bytes): {e}", buf.len()),
            )
        },
    }
}
