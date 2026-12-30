// SPDX-License-Identifier: AGPL-3.0-or-later
//! DNS over UDP and TCP.

use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsOption;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::config::{Action, Config};
use crate::log::{LogEntry, QueryLog};
use crate::zones::ZoneSet;

/// UDP payload size the fixture advertises and honours at most (DNS Flag Day 2020).
const MAX_UDP: usize = 1232;

/// Everything a running fixture upstream needs.
pub struct Fixture {
    pub zones: ZoneSet,
    pub config: Config,
    pub log: QueryLog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

impl Fixture {
    pub fn new(zones: ZoneSet, config: Config) -> Self {
        Fixture {
            zones,
            config,
            log: QueryLog::default(),
        }
    }

    /// Answer one DNS message. `None` means: send nothing.
    pub async fn handle(&self, buf: &[u8], src: IpAddr, proto: Proto) -> Option<Vec<u8>> {
        let req = match Message::from_vec(buf) {
            Ok(m) => m,
            Err(_) => return formerr_from_raw(buf),
        };
        if req.metadata.message_type != MessageType::Query {
            return None;
        }
        let id = req.metadata.id;
        if req.queries.len() != 1 {
            return encode(error_response(&req, ResponseCode::FormErr), proto);
        }
        let q = &req.queries[0];
        self.log.record(log_entry(&req, src, proto));

        if req.metadata.op_code != OpCode::Query {
            return encode(error_response(&req, ResponseCode::NotImp), proto);
        }
        if let Some(b) = self.config.behaviour_for(q.name()) {
            match b.action {
                Action::Drop => return None,
                Action::Servfail => {
                    return encode(error_response(&req, ResponseCode::ServFail), proto);
                }
                Action::Refused => {
                    return encode(error_response(&req, ResponseCode::Refused), proto);
                }
                Action::Delay => tokio::time::sleep(Duration::from_millis(b.delay_ms)).await,
            }
        }

        let res = self.zones.resolve(q.name(), q.query_type());
        let mut resp = response_skeleton(&req);
        resp.metadata.id = id;
        resp.metadata.response_code = rcode_of(res.rcode);
        let wants_ad =
            req.metadata.authentic_data || req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
        resp.metadata.authentic_data =
            wants_ad && res.rcode != 5 && self.config.is_secure(q.name());
        resp.answers = res.answers;
        resp.authorities = res.authority;
        encode(resp, proto).map(|bytes| {
            let limit = udp_limit(&req);
            if proto == Proto::Udp && bytes.len() > limit {
                let mut t = response_skeleton(&req);
                t.metadata.truncation = true;
                t.metadata.response_code = rcode_of(res.rcode);
                t.to_vec().unwrap_or_default()
            } else {
                bytes
            }
        })
    }
}

fn udp_limit(req: &Message) -> usize {
    match &req.edns {
        Some(e) => (e.max_payload() as usize).clamp(512, MAX_UDP),
        None => 512,
    }
}

/// Response header and question, as a recursive upstream would send them.
fn response_skeleton(req: &Message) -> Message {
    let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
    resp.metadata.recursion_desired = req.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.authoritative = false;
    resp.metadata.checking_disabled = req.metadata.checking_disabled;
    resp.add_queries(req.queries.iter().cloned());
    if let Some(e) = &req.edns {
        let mut edns = Edns::new();
        edns.set_max_payload(MAX_UDP as u16);
        edns.set_dnssec_ok(e.flags().dnssec_ok);
        resp.set_edns(edns);
    }
    resp
}

fn error_response(req: &Message, code: ResponseCode) -> Message {
    let mut r = response_skeleton(req);
    r.metadata.response_code = code;
    r
}

fn encode(m: Message, _proto: Proto) -> Option<Vec<u8>> {
    match m.to_vec() {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!("could not encode response: {e}");
            None
        }
    }
}

/// FORMERR for a message we could not parse, if at least the header is there.
fn formerr_from_raw(buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 12 || buf[2] & 0x80 != 0 {
        return None;
    }
    let mut out = buf[..12].to_vec();
    out[2] = 0x80 | (buf[2] & 0x79); // QR=1, keep opcode and RD
    out[3] = 0x01; // FORMERR
    out[4..12].fill(0);
    Some(out)
}

fn log_entry(req: &Message, src: IpAddr, proto: Proto) -> LogEntry {
    let q = &req.queries[0];
    let (edns_options, ecs) = match &req.edns {
        Some(e) => {
            let codes = e
                .options()
                .as_ref()
                .iter()
                .map(|(c, _)| u16::from(*c))
                .collect();
            let ecs = e.options().as_ref().iter().find_map(|(_, o)| match o {
                EdnsOption::Subnet(s) => Some(format!("{}/{}", s.addr(), s.source_prefix())),
                _ => None,
            });
            (codes, ecs)
        }
        None => (vec![], None),
    };
    LogEntry {
        seq: 0,
        unix_ms: 0,
        src,
        transport: match proto {
            Proto::Udp => "udp",
            Proto::Tcp => "tcp",
        },
        qname: q.name().to_ascii().to_ascii_lowercase(),
        qtype: q.query_type().to_string(),
        rd: req.metadata.recursion_desired,
        cd: req.metadata.checking_disabled,
        edns: req.edns.is_some(),
        dnssec_ok: req.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok),
        edns_options,
        ecs,
    }
}

pub async fn serve_udp(fixture: Arc<Fixture>, addr: SocketAddr) -> std::io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(addr).await?);
    tracing::info!("DNS over UDP on {}", sock.local_addr()?);
    serve_udp_socket(fixture, sock).await
}

pub async fn serve_udp_socket(fixture: Arc<Fixture>, sock: Arc<UdpSocket>) -> std::io::Result<()> {
    let mut buf = vec![0u8; 65535];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let data = buf[..n].to_vec();
        let (f, s) = (fixture.clone(), sock.clone());
        tokio::spawn(async move {
            if let Some(resp) = f.handle(&data, peer.ip(), Proto::Udp).await
                && let Err(e) = s.send_to(&resp, peer).await
            {
                tracing::debug!("send to {peer}: {e}");
            }
        });
    }
}

pub async fn serve_tcp(fixture: Arc<Fixture>, addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("DNS over TCP on {}", listener.local_addr()?);
    serve_tcp_listener(fixture, listener).await
}

pub async fn serve_tcp_listener(
    fixture: Arc<Fixture>,
    listener: TcpListener,
) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let f = fixture.clone();
        tokio::spawn(async move {
            if let Err(e) = tcp_conn(f, stream, peer).await {
                tracing::debug!("tcp {peer}: {e}");
            }
        });
    }
}

async fn tcp_conn(f: Arc<Fixture>, mut stream: TcpStream, peer: SocketAddr) -> std::io::Result<()> {
    loop {
        let mut len = [0u8; 2];
        match tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        let n = u16::from_be_bytes(len) as usize;
        let mut buf = vec![0u8; n];
        stream.read_exact(&mut buf).await?;
        if let Some(resp) = f.handle(&buf, peer.ip(), Proto::Tcp).await {
            let mut out = Vec::with_capacity(resp.len() + 2);
            out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
            out.extend_from_slice(&resp);
            stream.write_all(&out).await?;
        }
    }
}

fn rcode_of(v: u16) -> ResponseCode {
    <ResponseCode as From<u16>>::from(v)
}
