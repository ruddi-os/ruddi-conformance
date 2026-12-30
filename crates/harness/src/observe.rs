// SPDX-License-Identifier: AGPL-3.0-or-later
//! Normalised view of an answer: the parts that are compared, with everything
//! that legitimately varies between servers (ids, TTLs, record order, case)
//! removed or kept apart.

use hickory_proto::op::Message;
use hickory_proto::rr::rdata::opt::EdnsOption;
use hickory_proto::rr::{RData, Record, RecordType};
use ruddi_conformance_format::{Rcode, Verdict};
use serde::Serialize;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::client::Exchange;

/// EDE info code: Blocked (RFC 8914 section 4.16).
pub const EDE_BLOCKED: u16 = 15;
/// EDE info code: Censored.
pub const EDE_CENSORED: u16 = 16;
/// EDE info code: Filtered.
pub const EDE_FILTERED: u16 = 17;

/// One answer record without its TTL, lower-cased, data in presentation format.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Rr {
    pub owner: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub data: String,
}

impl std::fmt::Display for Rr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} {}", self.owner, self.rtype, self.data)
    }
}

/// An answer record as received, TTL included (for reports).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnswerRecord {
    pub owner: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Flags {
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub ad: bool,
    pub cd: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ede {
    pub code: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub text: String,
}

/// What came back, normalised.
#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    /// `None` when there was no (parseable) answer.
    pub rcode: Option<Rcode>,
    pub flags: Flags,
    /// The answer section as a set, for comparisons (TTL left out).
    #[serde(skip)]
    pub answer: BTreeSet<Rr>,
    /// The answer section in wire order, with TTLs.
    pub records: Vec<AnswerRecord>,
    /// Record types in the authority section (e.g. SOA for negative answers).
    pub authority_types: BTreeSet<String>,
    /// TTL of the SOA in the authority section, if any.
    pub negative_ttl: Option<u32>,
    pub edns: bool,
    pub ede: Vec<Ede>,
    pub latency_ms: f64,
    pub transport: &'static str,
    pub retried_tcp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Observation {
    pub fn from_exchange(ex: &Exchange) -> Observation {
        let latency_ms = ex.latency.as_secs_f64() * 1000.0;
        let Some(m) = &ex.response else {
            return Observation {
                rcode: None,
                flags: Flags::default(),
                answer: BTreeSet::new(),
                records: vec![],
                authority_types: BTreeSet::new(),
                negative_ttl: None,
                edns: false,
                ede: vec![],
                latency_ms,
                transport: ex.transport,
                retried_tcp: ex.retried_tcp,
                error: ex.error.clone(),
            };
        };
        Observation {
            rcode: Some(Rcode(u16::from(m.metadata.response_code))),
            flags: flags(m),
            answer: m.answers.iter().map(rr).collect(),
            records: m
                .answers
                .iter()
                .map(|r| {
                    let x = rr(r);
                    AnswerRecord {
                        owner: x.owner,
                        rtype: x.rtype,
                        ttl: r.ttl,
                        data: x.data,
                    }
                })
                .collect(),
            authority_types: m
                .authorities
                .iter()
                .map(|r| r.record_type().to_string())
                .collect(),
            negative_ttl: m
                .authorities
                .iter()
                .find(|r| r.record_type() == RecordType::SOA)
                .map(|r| r.ttl),
            edns: m.edns.is_some(),
            ede: ede(m),
            latency_ms,
            transport: ex.transport,
            retried_tcp: ex.retried_tcp,
            error: None,
        }
    }

    pub fn answered(&self) -> bool {
        self.rcode.is_some()
    }

    pub fn ede_codes(&self) -> BTreeSet<u16> {
        self.ede.iter().map(|e| e.code).collect()
    }

    pub fn answer_types(&self) -> BTreeSet<String> {
        self.answer.iter().map(|r| r.rtype.clone()).collect()
    }

    /// Same rcode and same answer records as `other`.
    pub fn same_answer(&self, other: &Observation) -> bool {
        self.rcode == other.rcode && self.answer == other.answer
    }

    /// The answer's addresses are all unspecified (`0.0.0.0` / `::`), the usual
    /// "null" blocking reply. CNAMEs before them are allowed.
    pub fn is_null_answer(&self) -> bool {
        let addrs: Vec<&Rr> = self
            .answer
            .iter()
            .filter(|r| r.rtype == "A" || r.rtype == "AAAA")
            .collect();
        !addrs.is_empty()
            && addrs.iter().all(|r| {
                r.data == Ipv4Addr::UNSPECIFIED.to_string()
                    || r.data == Ipv6Addr::UNSPECIFIED.to_string()
            })
    }

    /// The verdict, given the fixture upstream's answer to the same query.
    pub fn verdict(&self, oracle: &Observation) -> Verdict {
        let Some(rcode) = self.rcode else {
            return Verdict::NoResponse;
        };
        let codes = self.ede_codes();
        if codes.contains(&EDE_BLOCKED)
            || codes.contains(&EDE_CENSORED)
            || codes.contains(&EDE_FILTERED)
        {
            return Verdict::Blocked;
        }
        // Error RCODEs are what they are, even when the upstream said the same.
        match rcode {
            Rcode::REFUSED => return Verdict::Refused,
            Rcode::SERVFAIL => return Verdict::Servfail,
            Rcode::NOERROR | Rcode::NXDOMAIN => {}
            _ => return Verdict::Error,
        }
        if oracle.answered() && self.same_answer(oracle) {
            return Verdict::Forwarded;
        }
        if self.is_null_answer() {
            return Verdict::Blocked;
        }
        match rcode {
            Rcode::NXDOMAIN => Verdict::Nxdomain,
            _ if self.answer.is_empty() => Verdict::Nodata,
            _ => Verdict::Rewritten,
        }
    }

    /// TTLs that `ttl_max`/`ttl_min` apply to: the answer records, or the SOA of a negative answer.
    pub fn ttls_for_checks(&self) -> Vec<u32> {
        if self.records.is_empty() {
            self.negative_ttl.into_iter().collect()
        } else {
            self.records.iter().map(|r| r.ttl).collect()
        }
    }
}

fn flags(m: &Message) -> Flags {
    let h = &m.metadata;
    Flags {
        aa: h.authoritative,
        tc: h.truncation,
        rd: h.recursion_desired,
        ra: h.recursion_available,
        ad: h.authentic_data,
        cd: h.checking_disabled,
    }
}

pub fn rr(r: &Record) -> Rr {
    Rr {
        owner: r.name.to_ascii().to_ascii_lowercase(),
        rtype: r.record_type().to_string(),
        data: canonical_rdata(&r.data),
    }
}

fn canonical_rdata(d: &RData) -> String {
    ruddi_conformance_format::RecordSpec::canonical_data(d)
}

fn ede(m: &Message) -> Vec<Ede> {
    let Some(edns) = &m.edns else { return vec![] };
    edns.options()
        .as_ref()
        .iter()
        .filter_map(|(_, o)| match o {
            EdnsOption::Unknown(15, data) if data.len() >= 2 => Some(Ede {
                code: u16::from_be_bytes([data[0], data[1]]),
                text: String::from_utf8_lossy(&data[2..])
                    .trim_end_matches('\0')
                    .to_string(),
            }),
            _ => None,
        })
        .collect()
}
