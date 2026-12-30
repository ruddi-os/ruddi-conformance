// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zone data: RFC 1035 zone files, answered the way a recursive upstream would
//! answer after resolving them (CNAME chains followed across zones, wildcards
//! expanded, negative answers with the zone's SOA).

use anyhow::{Context, Result, bail};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::txt::Parser;
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Longest CNAME chain followed before giving up (the answer is returned as it is).
const MAX_CNAME_HOPS: usize = 12;

#[derive(Debug)]
pub struct Zone {
    pub origin: Name,
    soa: Record,
    rrsets: HashMap<(Name, RecordType), Vec<Record>>,
    /// Every owner name and every empty non-terminal between it and the origin.
    nodes: HashSet<Name>,
}

enum Lookup {
    Records(Vec<Record>),
    Cname(Box<Record>),
    NoData,
    NxDomain,
}

impl Zone {
    /// Parse zone-file text. `origin` is used when the file has no `$ORIGIN`.
    pub fn parse(text: &str, origin: &Name, path: Option<&Path>) -> Result<Zone> {
        let (origin, sets) = Parser::new(text, path.map(Path::to_path_buf), Some(origin.clone()))
            .parse()
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let origin = origin.to_lowercase();
        let mut rrsets: HashMap<(Name, RecordType), Vec<Record>> = HashMap::new();
        let mut nodes = HashSet::new();
        for (key, set) in sets {
            let owner = Name::from(key.name).to_lowercase();
            if !origin.zone_of(&owner) {
                bail!("record {owner} is outside the zone {origin}");
            }
            let mut n = owner.clone();
            loop {
                nodes.insert(n.clone());
                if n == origin || n.is_root() {
                    break;
                }
                n = n.base_name();
            }
            let records: Vec<Record> = set.records_without_rrsigs().cloned().collect();
            rrsets
                .entry((owner, key.record_type))
                .or_default()
                .extend(records);
        }
        let soa = rrsets
            .get(&(origin.clone(), RecordType::SOA))
            .and_then(|v| v.first().cloned())
            .with_context(|| format!("zone {origin} has no SOA record at its apex"))?;
        for ((owner, t), recs) in &rrsets {
            if *t != RecordType::CNAME && rrsets.contains_key(&(owner.clone(), RecordType::CNAME)) {
                bail!("{owner} has a CNAME and other data ({t})");
            }
            if *t == RecordType::CNAME && recs.len() > 1 {
                bail!("{owner} has more than one CNAME");
            }
        }
        Ok(Zone {
            origin,
            soa,
            rrsets,
            nodes,
        })
    }

    /// Negative-answer SOA, with the TTL lowered to the SOA minimum (RFC 2308).
    fn negative_soa(&self) -> Record {
        let mut soa = self.soa.clone();
        if let RData::SOA(s) = &soa.data {
            soa.ttl = soa.ttl.min(s.minimum);
        }
        soa
    }

    fn lookup(&self, qname: &Name, qtype: RecordType) -> Lookup {
        let lname = qname.to_lowercase();
        if self.nodes.contains(&lname) {
            return self.lookup_at(&lname, qname, qtype);
        }
        // Wildcard (RFC 4592): find the closest encloser, then look for `*.<encloser>`.
        let mut anc = lname.base_name();
        loop {
            if !self.origin.zone_of(&anc) {
                break;
            }
            if self.nodes.contains(&anc) {
                if let Ok(wc) = anc.prepend_label("*")
                    && self.nodes.contains(&wc)
                {
                    return self.lookup_at(&wc, qname, qtype);
                }
                break;
            }
            if anc.is_root() {
                break;
            }
            anc = anc.base_name();
        }
        Lookup::NxDomain
    }

    fn lookup_at(&self, node: &Name, owner: &Name, qtype: RecordType) -> Lookup {
        let rename = |r: &Record| {
            let mut r = r.clone();
            r.name = owner.clone();
            r
        };
        if qtype == RecordType::ANY {
            let all: Vec<Record> = self
                .rrsets
                .iter()
                .filter(|((n, _), _)| n == node)
                .flat_map(|(_, v)| v.iter().map(rename))
                .collect();
            return if all.is_empty() {
                Lookup::NoData
            } else {
                Lookup::Records(all)
            };
        }
        if let Some(v) = self.rrsets.get(&(node.clone(), qtype)) {
            return Lookup::Records(v.iter().map(rename).collect());
        }
        if qtype != RecordType::CNAME
            && let Some(c) = self
                .rrsets
                .get(&(node.clone(), RecordType::CNAME))
                .and_then(|v| v.first())
        {
            return Lookup::Cname(Box::new(rename(c)));
        }
        Lookup::NoData
    }
}

/// Result of resolving one question against all zones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub rcode: u16,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
}

#[derive(Debug, Default)]
pub struct ZoneSet {
    /// Sorted by number of labels, longest first, so the closest zone wins.
    zones: Vec<Zone>,
}

impl ZoneSet {
    /// Load every `*.zone` file in `dir`. The origin is the file name without
    /// the extension (`example.test.zone` is `example.test.`), `root.zone` is `.`.
    pub fn load_dir(dir: &Path) -> Result<ZoneSet> {
        let mut zones = Vec::new();
        let entries =
            std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?;
        for e in entries {
            let path = e?.path();
            if path.extension().is_none_or(|x| x != "zone") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let origin = if stem == "root" {
                Name::root()
            } else {
                Name::from_ascii(format!("{stem}."))?
            };
            let text = std::fs::read_to_string(&path)?;
            let zone = Zone::parse(&text, &origin, Some(&path))
                .with_context(|| format!("loading {}", path.display()))?;
            zones.push(zone);
        }
        Self::from_zones(zones)
    }

    pub fn from_zones(mut zones: Vec<Zone>) -> Result<ZoneSet> {
        let mut seen = HashSet::new();
        for z in &zones {
            if !seen.insert(z.origin.clone()) {
                bail!("zone {} is defined twice", z.origin);
            }
        }
        zones.sort_by_key(|z| std::cmp::Reverse(z.origin.num_labels()));
        Ok(ZoneSet { zones })
    }

    pub fn len(&self) -> usize {
        self.zones.len()
    }

    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }

    fn zone_for(&self, name: &Name) -> Option<&Zone> {
        let lname = name.to_lowercase();
        self.zones.iter().find(|z| z.origin.zone_of(&lname))
    }

    /// Answer `qname`/`qtype` like a recursive resolver that has all zones.
    pub fn resolve(&self, qname: &Name, qtype: RecordType) -> Resolution {
        let mut answers = Vec::new();
        let mut name = qname.clone();
        for _ in 0..=MAX_CNAME_HOPS {
            let Some(zone) = self.zone_for(&name) else {
                // Nothing serves this name (no root zone loaded).
                let rcode = if answers.is_empty() { 5 } else { 0 };
                return Resolution {
                    rcode,
                    answers,
                    authority: vec![],
                };
            };
            match zone.lookup(&name, qtype) {
                Lookup::Records(rs) => {
                    answers.extend(rs);
                    return Resolution {
                        rcode: 0,
                        answers,
                        authority: vec![],
                    };
                }
                Lookup::Cname(c) => {
                    let target = match &c.data {
                        RData::CNAME(t) => t.0.clone(),
                        _ => unreachable!("CNAME lookup returned other data"),
                    };
                    answers.push(*c);
                    name = target;
                }
                Lookup::NoData => {
                    return Resolution {
                        rcode: 0,
                        answers,
                        authority: vec![zone.negative_soa()],
                    };
                }
                Lookup::NxDomain => {
                    return Resolution {
                        rcode: 3,
                        answers,
                        authority: vec![zone.negative_soa()],
                    };
                }
            }
        }
        Resolution {
            rcode: 0,
            answers,
            authority: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ZONE: &str = r#"
$TTL 300
@        IN SOA ns.example.test. hostmaster.example.test. 1 3600 600 86400 60
@        IN NS  ns.example.test.
ns       IN A   192.0.2.53
www      IN A   192.0.2.10
www      IN AAAA 2001:db8::10
alias    IN CNAME www
loop1    IN CNAME loop2
loop2    IN CNAME loop1
out      IN CNAME target.other.test.
*.wild   IN A   192.0.2.80
a.b.deep IN A   192.0.2.90
"#;

    const OTHER_ZONE: &str = r#"
$TTL 60
@      IN SOA ns.other.test. h.other.test. 1 3600 600 86400 30
target IN A 198.51.100.1
"#;

    const ROOT_ZONE: &str = r#"
@ 86400 IN SOA a.root.test. h.root.test. 1 1800 900 604800 86400
"#;

    fn set() -> ZoneSet {
        let n = |s: &str| Name::from_ascii(s).unwrap();
        ZoneSet::from_zones(vec![
            Zone::parse(ROOT_ZONE, &Name::root(), None).unwrap(),
            Zone::parse(TEST_ZONE, &n("example.test."), None).unwrap(),
            Zone::parse(OTHER_ZONE, &n("other.test."), None).unwrap(),
        ])
        .unwrap()
    }

    fn q(s: &str, t: RecordType) -> Resolution {
        set().resolve(&Name::from_ascii(s).unwrap(), t)
    }

    #[test]
    fn exact_answer() {
        let r = q("www.example.test.", RecordType::A);
        assert_eq!(r.rcode, 0);
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].data.to_string(), "192.0.2.10");
    }

    #[test]
    fn case_insensitive_and_owner_preserved() {
        let r = q("WWW.Example.TEST.", RecordType::A);
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].name.to_ascii(), "WWW.Example.TEST.");
    }

    #[test]
    fn nodata_has_soa() {
        let r = q("www.example.test.", RecordType::MX);
        assert_eq!(r.rcode, 0);
        assert!(r.answers.is_empty());
        assert_eq!(r.authority[0].record_type(), RecordType::SOA);
        assert_eq!(r.authority[0].ttl, 60, "negative TTL is the SOA minimum");
    }

    #[test]
    fn nxdomain_has_soa() {
        let r = q("nope.example.test.", RecordType::A);
        assert_eq!(r.rcode, 3);
        assert_eq!(r.authority.len(), 1);
    }

    #[test]
    fn empty_non_terminal_is_nodata() {
        let r = q("b.deep.example.test.", RecordType::A);
        assert_eq!(r.rcode, 0);
        assert!(r.answers.is_empty());
    }

    #[test]
    fn cname_followed_across_zones() {
        let r = q("out.example.test.", RecordType::A);
        assert_eq!(r.rcode, 0);
        let types: Vec<_> = r.answers.iter().map(|a| a.record_type()).collect();
        assert_eq!(types, vec![RecordType::CNAME, RecordType::A]);
    }

    #[test]
    fn cname_query_not_followed() {
        let r = q("alias.example.test.", RecordType::CNAME);
        assert_eq!(r.answers.len(), 1);
    }

    #[test]
    fn cname_loop_terminates() {
        let r = q("loop1.example.test.", RecordType::A);
        assert_eq!(r.rcode, 0);
        assert!(r.answers.len() > 2);
    }

    #[test]
    fn wildcard_synthesised() {
        let r = q("abc123.wild.example.test.", RecordType::A);
        assert_eq!(r.rcode, 0);
        assert_eq!(r.answers[0].name.to_ascii(), "abc123.wild.example.test.");
        // The wildcard does not cover names below an existing node.
        let r = q("x.a.b.deep.example.test.", RecordType::A);
        assert_eq!(r.rcode, 3);
    }

    #[test]
    fn unknown_tld_falls_to_root() {
        let r = q("printer.", RecordType::A);
        assert_eq!(r.rcode, 3);
        assert_eq!(r.authority[0].name, Name::root());
    }

    #[test]
    fn rejects_cname_with_other_data() {
        let bad = "$TTL 1\n@ IN SOA a. b. 1 1 1 1 1\nx IN CNAME y\nx IN A 192.0.2.1\n";
        assert!(Zone::parse(bad, &Name::from_ascii("z.test.").unwrap(), None).is_err());
    }
}
