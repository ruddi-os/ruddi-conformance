// SPDX-License-Identifier: AGPL-3.0-or-later
//! Checking one observation against a case's `expect`, and comparing two
//! observations field by field.

use ruddi_conformance_format::{Expect, Field, RecordSpec, UpstreamExpect, Verdict};
use serde::Serialize;
use std::collections::BTreeSet;

use crate::observe::{Observation, Rr};

/// What the fixture upstream saw from one target during one case.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpstreamSeen {
    /// `None` when it can't be known (no control port or no egress address).
    pub forwarded: Option<bool>,
    /// ECS options on the forwarded queries (`address/prefix`), if any.
    pub ecs: Vec<String>,
}

/// One target's observation in one case, with everything derived from it.
#[derive(Debug, Clone, Serialize)]
pub struct Observed {
    pub verdict: Verdict,
    #[serde(flatten)]
    pub obs: Observation,
    pub upstream: UpstreamSeen,
}

/// Outcome of checking `expect`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ExpectOutcome {
    pub failures: Vec<String>,
    /// Conditions that could not be checked (and so neither pass nor fail).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unchecked: Vec<String>,
}

impl ExpectOutcome {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

pub fn check(e: &Expect, o: &Observed, nonce: &str) -> ExpectOutcome {
    let mut out = ExpectOutcome::default();
    let f = &mut out.failures;
    if let Some(v) = &e.verdict
        && !v.contains(&o.verdict)
    {
        f.push(format!(
            "verdict is {}, expected {}",
            o.verdict,
            list(v.as_slice())
        ));
    }
    if let Some(r) = &e.rcode {
        match o.obs.rcode {
            Some(rc) if r.contains(&rc) => {}
            Some(rc) => f.push(format!("rcode is {rc}, expected {}", list(r.as_slice()))),
            None => f.push(format!("no answer, expected rcode {}", list(r.as_slice()))),
        }
    }
    if let Some(specs) = &e.answer {
        match match_records(specs, &o.obs.answer, nonce) {
            Err(msg) => f.push(msg),
            Ok((unmatched_specs, unmatched_rrs)) => {
                if !unmatched_specs.is_empty() || !unmatched_rrs.is_empty() {
                    f.push(format!(
                        "answer is [{}], expected [{}]",
                        o.obs
                            .answer
                            .iter()
                            .map(|r| r.to_string())
                            .collect::<Vec<_>>()
                            .join(", "),
                        list(specs)
                    ));
                }
            }
        }
    }
    if let Some(specs) = &e.answer_contains {
        match match_records(specs, &o.obs.answer, nonce) {
            Err(msg) => f.push(msg),
            Ok((unmatched_specs, _)) => {
                if !unmatched_specs.is_empty() {
                    f.push(format!("answer lacks [{}]", list(&unmatched_specs)));
                }
            }
        }
    }
    let codes = o.obs.ede_codes();
    if let Some(want) = &e.ede {
        let want: BTreeSet<u16> = want.iter().copied().collect();
        if want != codes {
            f.push(format!(
                "EDE codes are {}, expected {}",
                set(&codes),
                set(&want)
            ));
        }
    }
    if let Some(any) = &e.ede_any_of
        && !any.iter().any(|c| codes.contains(c))
    {
        f.push(format!(
            "EDE codes are {}, expected one of [{}]",
            set(&codes),
            list(any)
        ));
    }
    let ttls = o.obs.ttls_for_checks();
    if let Some(max) = e.ttl_max
        && let Some(t) = ttls.iter().find(|t| **t > max)
    {
        f.push(format!("TTL {t} is above ttl_max {max}"));
    }
    if let Some(min) = e.ttl_min
        && let Some(t) = ttls.iter().find(|t| **t < min)
    {
        f.push(format!("TTL {t} is below ttl_min {min}"));
    }
    if (e.ttl_max.is_some() || e.ttl_min.is_some()) && ttls.is_empty() && o.obs.answered() {
        out.unchecked
            .push("ttl: the answer has no records and no SOA".into());
    }
    if let Some(fl) = &e.flags {
        let got = o.obs.flags;
        for (name, want, have) in [
            ("AA", fl.aa, got.aa),
            ("TC", fl.tc, got.tc),
            ("RA", fl.ra, got.ra),
            ("AD", fl.ad, got.ad),
        ] {
            if let Some(w) = want
                && o.obs.answered()
                && w != have
            {
                out.failures
                    .push(format!("{name} flag is {}, expected {}", bit(have), bit(w)));
            }
        }
    }
    if let Some(up) = e.upstream {
        match (up, o.upstream.forwarded) {
            (_, None) => out
                .unchecked
                .push("upstream: no query log for this target".into()),
            (UpstreamExpect::None, Some(true)) => {
                out.failures.push("the query was forwarded upstream".into())
            }
            (UpstreamExpect::Forwarded, Some(false)) => out
                .failures
                .push("the query was not forwarded upstream".into()),
            _ => {}
        }
    }
    if let Some(want_ecs) = e.upstream_ecs {
        match o.upstream.forwarded {
            Some(true) => {
                let has = !o.upstream.ecs.is_empty();
                if has != want_ecs {
                    out.failures.push(if has {
                        format!(
                            "the forwarded query carried ECS {}",
                            o.upstream.ecs.join(", ")
                        )
                    } else {
                        "the forwarded query carried no ECS".into()
                    });
                }
            }
            _ => out
                .unchecked
                .push("upstream_ecs: no forwarded query to inspect".into()),
        }
    }
    out
}

fn bit(b: bool) -> &'static str {
    if b { "set" } else { "clear" }
}

fn list<T: std::fmt::Display>(v: &[T]) -> String {
    v.iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn set(v: &BTreeSet<u16>) -> String {
    if v.is_empty() {
        "none".into()
    } else {
        format!(
            "[{}]",
            v.iter()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// Specs that matched no record, and records that matched no spec.
fn match_records(
    specs: &[RecordSpec],
    rrs: &BTreeSet<Rr>,
    nonce: &str,
) -> Result<(Vec<RecordSpec>, Vec<Rr>), String> {
    let mut canon = Vec::new();
    for s in specs {
        canon.push((s, s.canonical(nonce)?));
    }
    let matches = |(owner, t, data): &(Option<String>, hickory_proto::rr::RecordType, String),
                   r: &Rr| {
        owner.as_ref().is_none_or(|o| *o == r.owner) && t.to_string() == r.rtype && *data == r.data
    };
    let unmatched_specs = canon
        .iter()
        .filter(|(_, c)| !rrs.iter().any(|r| matches(c, r)))
        .map(|(s, _)| (*s).clone())
        .collect();
    let unmatched_rrs = rrs
        .iter()
        .filter(|r| !canon.iter().any(|(_, c)| matches(c, r)))
        .cloned()
        .collect();
    Ok((unmatched_specs, unmatched_rrs))
}

/// Fields on which `a` and `b` differ. Fields that can't be known for either
/// side (upstream without a log) are left out.
pub fn diff(fields: &[Field], a: &Observed, b: &Observed) -> Vec<Field> {
    fields
        .iter()
        .copied()
        .filter(|f| match f {
            Field::Verdict => a.verdict != b.verdict,
            Field::Rcode => a.obs.rcode != b.obs.rcode,
            Field::Answer => a.obs.answer != b.obs.answer,
            Field::AnswerTypes => a.obs.answer_types() != b.obs.answer_types(),
            Field::Ede => a.obs.ede_codes() != b.obs.ede_codes(),
            Field::FlagAa => a.obs.flags.aa != b.obs.flags.aa,
            Field::FlagTc => a.obs.flags.tc != b.obs.flags.tc,
            Field::FlagRa => a.obs.flags.ra != b.obs.flags.ra,
            Field::FlagAd => a.obs.flags.ad != b.obs.flags.ad,
            Field::Upstream => match (a.upstream.forwarded, b.upstream.forwarded) {
                (Some(x), Some(y)) => x != y,
                _ => false,
            },
        })
        .collect()
}

/// Short text for a field's value, used in reports next to a difference.
pub fn show(field: Field, o: &Observed) -> String {
    match field {
        Field::Verdict => o.verdict.to_string(),
        Field::Rcode => o
            .obs
            .rcode
            .map(|r| r.to_string())
            .unwrap_or_else(|| "-".into()),
        Field::Answer => {
            if o.obs.answer.is_empty() {
                "(empty)".into()
            } else {
                o.obs
                    .answer
                    .iter()
                    .map(|r| format!("{} {}", r.rtype, r.data))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        }
        Field::AnswerTypes => o
            .obs
            .answer_types()
            .into_iter()
            .collect::<Vec<_>>()
            .join(","),
        Field::Ede => set(&o.obs.ede_codes()),
        Field::FlagAa => bit(o.obs.flags.aa).into(),
        Field::FlagTc => bit(o.obs.flags.tc).into(),
        Field::FlagRa => bit(o.obs.flags.ra).into(),
        Field::FlagAd => bit(o.obs.flags.ad).into(),
        Field::Upstream => match o.upstream.forwarded {
            Some(true) => "forwarded".into(),
            Some(false) => "not forwarded".into(),
            None => "unknown".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::{Flags, Observation};
    use ruddi_conformance_format::{OneOrMany, Rcode};

    fn obs(rcode: u16, answer: &[(&str, &str, &str)], ttl: u32, ede: &[u16]) -> Observation {
        Observation {
            rcode: Some(Rcode(rcode)),
            flags: Flags {
                ra: true,
                rd: true,
                ..Flags::default()
            },
            answer: answer
                .iter()
                .map(|(o, t, d)| Rr {
                    owner: o.to_string(),
                    rtype: t.to_string(),
                    data: d.to_string(),
                })
                .collect(),
            records: answer
                .iter()
                .map(|(o, t, d)| crate::observe::AnswerRecord {
                    owner: o.to_string(),
                    rtype: t.to_string(),
                    ttl,
                    data: d.to_string(),
                })
                .collect(),
            authority_types: Default::default(),
            negative_ttl: None,
            edns: true,
            ede: ede
                .iter()
                .map(|c| crate::observe::Ede {
                    code: *c,
                    text: String::new(),
                })
                .collect(),
            latency_ms: 1.0,
            transport: "udp",
            retried_tcp: false,
            error: None,
        }
    }

    fn observed(o: Observation, oracle: &Observation) -> Observed {
        Observed {
            verdict: o.verdict(oracle),
            obs: o,
            upstream: UpstreamSeen::default(),
        }
    }

    #[test]
    fn verdicts() {
        let oracle = obs(0, &[("ads.test.", "A", "192.0.2.1")], 300, &[]);
        assert_eq!(
            obs(0, &[("ads.test.", "A", "192.0.2.1")], 20, &[]).verdict(&oracle),
            Verdict::Forwarded
        );
        assert_eq!(
            obs(0, &[("ads.test.", "A", "0.0.0.0")], 2, &[]).verdict(&oracle),
            Verdict::Blocked
        );
        assert_eq!(obs(3, &[], 0, &[15]).verdict(&oracle), Verdict::Blocked);
        assert_eq!(obs(3, &[], 0, &[]).verdict(&oracle), Verdict::Nxdomain);
        assert_eq!(obs(0, &[], 0, &[]).verdict(&oracle), Verdict::Nodata);
        assert_eq!(obs(5, &[], 0, &[]).verdict(&oracle), Verdict::Refused);
        assert_eq!(
            obs(0, &[("ads.test.", "A", "10.0.0.1")], 2, &[]).verdict(&oracle),
            Verdict::Rewritten
        );
        let nx_oracle = obs(3, &[], 0, &[]);
        assert_eq!(obs(3, &[], 0, &[]).verdict(&nx_oracle), Verdict::Forwarded);
    }

    #[test]
    fn expectations() {
        let oracle = obs(0, &[("ads.test.", "A", "192.0.2.1")], 300, &[]);
        let o = observed(obs(0, &[("ads.test.", "A", "0.0.0.0")], 2, &[15]), &oracle);
        let pass = Expect {
            verdict: Some(OneOrMany::One(Verdict::Blocked)),
            answer: Some(vec!["A 0.0.0.0".parse().unwrap()]),
            ede_any_of: Some(vec![15, 17]),
            ttl_max: Some(2),
            ..Expect::default()
        };
        assert!(check(&pass, &o, "n").passed());
        let fail = Expect {
            verdict: Some(OneOrMany::Many(vec![Verdict::Nxdomain, Verdict::Nodata])),
            answer: Some(vec![
                "A 0.0.0.0".parse().unwrap(),
                "AAAA ::".parse().unwrap(),
            ]),
            ede: Some(vec![]),
            ttl_max: Some(1),
            ..Expect::default()
        };
        let out = check(&fail, &o, "n");
        assert_eq!(out.failures.len(), 4, "{:?}", out.failures);
    }

    #[test]
    fn upstream_unknown_is_unchecked_not_failed() {
        let oracle = obs(0, &[], 0, &[]);
        let o = observed(obs(0, &[], 0, &[]), &oracle);
        let e = Expect {
            upstream: Some(UpstreamExpect::None),
            ..Expect::default()
        };
        let out = check(&e, &o, "n");
        assert!(out.passed());
        assert_eq!(out.unchecked.len(), 1);
    }

    #[test]
    fn diffs() {
        let oracle = obs(0, &[("a.test.", "A", "192.0.2.1")], 300, &[]);
        let a = observed(obs(0, &[("a.test.", "A", "0.0.0.0")], 2, &[15]), &oracle);
        let b = observed(obs(0, &[("a.test.", "A", "0.0.0.0")], 30, &[]), &oracle);
        assert_eq!(
            diff(&[Field::Verdict, Field::Answer, Field::Ede], &a, &b),
            vec![Field::Ede]
        );
    }
}
