// SPDX-License-Identifier: AGPL-3.0-or-later
//! Query-set files. The format is described for humans in `docs/query-set-format.md`;
//! keep the two in step.

use hickory_proto::rr::{DNSClass, RecordType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::error::{Issue, LoadError};
use crate::names::{Field, Rcode, Transport, Verdict};
use crate::record_spec::{RecordSpec, canonical_name};
use crate::{Capability, FORMAT_VERSION};

/// Replaced by a fresh random label for every case run, so that caches in the
/// targets never answer a case from an earlier run.
pub const NONCE_PLACEHOLDER: &str = "{nonce}";

/// Highest `repeat` value accepted; protects targets from typos like `repeat = 100000`.
const MAX_REPEAT: u32 = 5000;

/// Highest per-case timeout accepted.
const MAX_TIMEOUT_MS: u64 = 30_000;

/// A value written either as a single item or as an array (`verdict = "blocked"`
/// or `verdict = ["blocked", "nxdomain"]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T: PartialEq> OneOrMany<T> {
    pub fn as_slice(&self) -> &[T] {
        match self {
            OneOrMany::One(v) => std::slice::from_ref(v),
            OneOrMany::Many(v) => v,
        }
    }

    pub fn contains(&self, v: &T) -> bool {
        self.as_slice().contains(v)
    }
}

// ---------------------------------------------------------------------------
// Raw file layout (what serde reads). Resolved into `QuerySet` / `Case` below.
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawQuerySet {
    format: u32,
    id: String,
    title: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    /// References to the plan, RFCs or issues this set checks.
    #[serde(default)]
    spec: Vec<String>,
    #[serde(default)]
    requires: Vec<Capability>,
    #[serde(default)]
    defaults: RawQuery,
    #[serde(default, rename = "case")]
    cases: Vec<RawCase>,
}

/// Query options; every field may also appear in `[defaults]`.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawQuery {
    qtype: Option<String>,
    qclass: Option<String>,
    transport: Option<Transport>,
    rd: Option<bool>,
    cd: Option<bool>,
    #[serde(rename = "do")]
    dnssec_ok: Option<bool>,
    edns: Option<bool>,
    udp_size: Option<u16>,
    ecs: Option<String>,
    repeat: Option<u32>,
    timeout_ms: Option<u64>,
    compare: Option<Vec<Field>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCase {
    id: String,
    qname: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    requires: Vec<Capability>,
    #[serde(default)]
    expect: Option<Expect>,
    #[serde(default)]
    known: Vec<KnownDifference>,
    /// When set, the case is parsed and validated but not run; the text says why.
    #[serde(default)]
    skip: Option<String>,
    // Query options, same as in `RawQuery` (serde's `flatten` would disable
    // `deny_unknown_fields`, so they are repeated here).
    qtype: Option<String>,
    qclass: Option<String>,
    transport: Option<Transport>,
    rd: Option<bool>,
    cd: Option<bool>,
    #[serde(rename = "do")]
    dnssec_ok: Option<bool>,
    edns: Option<bool>,
    udp_size: Option<u16>,
    ecs: Option<String>,
    repeat: Option<u32>,
    timeout_ms: Option<u64>,
    compare: Option<Vec<Field>>,
}

impl RawCase {
    fn query(&self) -> RawQuery {
        RawQuery {
            qtype: self.qtype.clone(),
            qclass: self.qclass.clone(),
            transport: self.transport,
            rd: self.rd,
            cd: self.cd,
            dnssec_ok: self.dnssec_ok,
            edns: self.edns,
            udp_size: self.udp_size,
            ecs: self.ecs.clone(),
            repeat: self.repeat,
            timeout_ms: self.timeout_ms,
            compare: self.compare.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// Resolved types.
// ---------------------------------------------------------------------------

/// A validated query set with defaults applied to every case.
#[derive(Debug, Clone, Serialize)]
pub struct QuerySet {
    pub id: String,
    pub title: String,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub spec: Vec<String>,
    pub path: PathBuf,
    pub cases: Vec<Case>,
}

/// One query and what is expected of the answer.
#[derive(Debug, Clone, Serialize)]
pub struct Case {
    /// `<set id>/<case id>`.
    pub full_id: String,
    pub id: String,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub query: Query,
    /// Set-level and case-level requirements together.
    pub requires: BTreeSet<Capability>,
    /// Fields compared between the subject and each reference.
    pub compare: Vec<Field>,
    pub expect: Option<Expect>,
    pub known: Vec<KnownDifference>,
    pub skip: Option<String>,
}

/// A fully specified query. `qname` may still contain `{nonce}` and keeps the
/// letter case it was written in.
#[derive(Debug, Clone, Serialize)]
pub struct Query {
    pub qname: String,
    #[serde(serialize_with = "ser_display")]
    pub qtype: RecordType,
    #[serde(serialize_with = "ser_display")]
    pub qclass: DNSClass,
    pub transport: Transport,
    pub rd: bool,
    pub cd: bool,
    pub dnssec_ok: bool,
    pub edns: bool,
    pub udp_size: u16,
    /// EDNS Client Subnet to attach, as `address/prefix`.
    pub ecs: Option<String>,
    /// How many times to send the query; the last answer is evaluated.
    pub repeat: u32,
    /// Per-query timeout for this case, overriding the target's.
    pub timeout_ms: Option<u64>,
}

fn ser_display<T: std::fmt::Display, S: serde::Serializer>(v: &T, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(v)
}

impl Query {
    pub fn uses_nonce(&self) -> bool {
        self.qname.contains(NONCE_PLACEHOLDER)
    }

    pub fn qname_with(&self, nonce: &str) -> String {
        self.qname.replace(NONCE_PLACEHOLDER, nonce)
    }
}

/// What RuDDI's `dnsd` must answer. Every key is optional; all given keys must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    /// One verdict, or a list of acceptable verdicts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<OneOrMany<Verdict>>,
    /// One RCODE, or a list of acceptable RCODEs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<OneOrMany<Rcode>>,
    /// The answer section must be exactly this set of records (TTL ignored).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<Vec<RecordSpec>>,
    /// The answer section must contain at least these records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer_contains: Option<Vec<RecordSpec>>,
    /// The set of EDE info codes must be exactly this (empty list: no EDE at all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ede: Option<Vec<u16>>,
    /// At least one of these EDE info codes must be present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ede_any_of: Option<Vec<u16>>,
    /// Every answer record's TTL must be at most this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_max: Option<u32>,
    /// Every answer record's TTL must be at least this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_min: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<FlagExpect>,
    /// Whether the query name may reach the upstream (needs the fixture's control port).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<UpstreamExpect>,
    /// Whether the query forwarded upstream may carry an EDNS Client Subnet option.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_ecs: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlagExpect {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aa: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tc: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ra: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ad: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamExpect {
    /// The upstream must not see the query name from this target.
    None,
    /// The upstream must see the query name from this target.
    Forwarded,
}

/// A difference between the subject and one reference that is understood and
/// accepted. It is reported, but does not count as a regression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownDifference {
    pub target: String,
    /// Fields the difference is about; empty means all compared fields.
    #[serde(default)]
    pub fields: Vec<Field>,
    pub reason: String,
    /// Optional link to an issue or document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

// ---------------------------------------------------------------------------
// Loading and validation.
// ---------------------------------------------------------------------------

impl QuerySet {
    /// Read and validate one query-set file.
    pub fn load(path: &Path) -> Result<QuerySet, LoadError> {
        let text = std::fs::read_to_string(path).map_err(|source| LoadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text, path)
    }

    /// Validate query-set text. `path` is used for messages and the id check.
    pub fn parse(text: &str, path: &Path) -> Result<QuerySet, LoadError> {
        let raw: RawQuerySet = toml::from_str(text).map_err(|e| LoadError::Syntax {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        let mut issues = Vec::new();
        let set = resolve(raw, path, &mut issues);
        if issues.is_empty() {
            Ok(set)
        } else {
            Err(LoadError::Invalid {
                path: path.to_path_buf(),
                issues,
            })
        }
    }

    /// Every target name mentioned in `known` entries (for cross-checking with a targets file).
    pub fn referenced_targets(&self) -> BTreeSet<&str> {
        self.cases
            .iter()
            .flat_map(|c| c.known.iter().map(|k| k.target.as_str()))
            .collect()
    }
}

/// Load every `*.toml` file below `dir` (recursively), sorted by path.
/// Returns the sets that loaded and the errors of those that didn't.
pub fn load_dir(dir: &Path) -> (Vec<QuerySet>, Vec<LoadError>) {
    let mut files = Vec::new();
    collect_toml(dir, &mut files);
    files.sort();
    let mut sets = Vec::new();
    let mut errors = Vec::new();
    for f in files {
        match QuerySet::load(&f) {
            Ok(s) => sets.push(s),
            Err(e) => errors.push(e),
        }
    }
    let mut seen = HashSet::new();
    for s in &sets {
        if !seen.insert(s.id.clone()) {
            errors.push(LoadError::Invalid {
                path: s.path.clone(),
                issues: vec![Issue::new(
                    "",
                    format!("query set id `{}` is used twice", s.id),
                )],
            });
        }
    }
    (sets, errors)
}

fn collect_toml(dir: &Path, out: &mut Vec<PathBuf>) {
    if dir.is_file() {
        out.push(dir.to_path_buf());
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_toml(&p, out);
        } else if p.extension().is_some_and(|x| x == "toml") {
            out.push(p);
        }
    }
}

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

fn resolve(raw: RawQuerySet, path: &Path, issues: &mut Vec<Issue>) -> QuerySet {
    if raw.format != FORMAT_VERSION {
        issues.push(Issue::new(
            "",
            format!(
                "format = {} is not supported (this harness reads format = {FORMAT_VERSION})",
                raw.format
            ),
        ));
    }
    if !is_slug(&raw.id) {
        issues.push(Issue::new(
            "",
            format!(
                "id `{}` must be lower case letters, digits and dashes",
                raw.id
            ),
        ));
    }
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        && stem != raw.id
    {
        issues.push(Issue::new(
            "",
            format!("id `{}` must match the file name `{stem}.toml`", raw.id),
        ));
    }
    if raw.title.trim().is_empty() {
        issues.push(Issue::new("", "title must not be empty"));
    }
    if raw.cases.is_empty() {
        issues.push(Issue::new("", "a query set needs at least one [[case]]"));
    }
    if raw.defaults.repeat.is_some() {
        issues.push(Issue::new(
            "[defaults]",
            "`repeat` can only be set per case",
        ));
    }

    let mut seen = HashSet::new();
    let mut cases = Vec::new();
    for rc in raw.cases {
        let loc = format!("case \"{}\"", rc.id);
        if !is_slug(&rc.id) {
            issues.push(Issue::new(
                &loc,
                "id must be lower case letters, digits and dashes",
            ));
        }
        if !seen.insert(rc.id.clone()) {
            issues.push(Issue::new(&loc, "duplicate case id"));
        }
        let q = merge(&raw.defaults, &rc.query());
        let query = resolve_query(&rc.qname, &q, &loc, issues);
        let compare = q
            .compare
            .clone()
            .unwrap_or_else(|| Field::DEFAULT_COMPARE.to_vec());
        if compare.is_empty() {
            issues.push(Issue::new(&loc, "`compare` must list at least one field"));
        }
        if let Some(e) = &rc.expect {
            check_expect(e, &loc, issues);
        }
        for k in &rc.known {
            if k.reason.trim().is_empty() {
                issues.push(Issue::new(
                    &loc,
                    format!("known difference for `{}` needs a reason", k.target),
                ));
            }
            for f in &k.fields {
                if !compare.contains(f) {
                    issues.push(Issue::new(
                        &loc,
                        format!("known difference for `{}` names field `{f}`, which this case does not compare", k.target),
                    ));
                }
            }
        }
        if let Some(s) = &rc.skip
            && s.trim().is_empty()
        {
            issues.push(Issue::new(&loc, "`skip` must say why the case is skipped"));
        }
        let mut requires: BTreeSet<Capability> = raw.requires.iter().copied().collect();
        requires.extend(rc.requires.iter().copied());
        if query.transport == Transport::Tcp {
            requires.insert(Capability::Tcp);
        }
        cases.push(Case {
            full_id: format!("{}/{}", raw.id, rc.id),
            id: rc.id,
            description: rc.description,
            tags: rc.tags,
            query,
            requires,
            compare,
            expect: rc.expect,
            known: rc.known,
            skip: rc.skip,
        });
    }

    QuerySet {
        id: raw.id,
        title: raw.title,
        description: raw.description,
        tags: raw.tags,
        spec: raw.spec,
        path: path.to_path_buf(),
        cases,
    }
}

fn merge(d: &RawQuery, c: &RawQuery) -> RawQuery {
    RawQuery {
        qtype: c.qtype.clone().or_else(|| d.qtype.clone()),
        qclass: c.qclass.clone().or_else(|| d.qclass.clone()),
        transport: c.transport.or(d.transport),
        rd: c.rd.or(d.rd),
        cd: c.cd.or(d.cd),
        dnssec_ok: c.dnssec_ok.or(d.dnssec_ok),
        edns: c.edns.or(d.edns),
        udp_size: c.udp_size.or(d.udp_size),
        ecs: c.ecs.clone().or_else(|| d.ecs.clone()),
        repeat: c.repeat,
        timeout_ms: c.timeout_ms.or(d.timeout_ms),
        compare: c.compare.clone().or_else(|| d.compare.clone()),
    }
}

fn resolve_query(qname: &str, q: &RawQuery, loc: &str, issues: &mut Vec<Issue>) -> Query {
    let probe = qname.replace(NONCE_PLACEHOLDER, "n0nce");
    if let Err(e) = canonical_name(&probe) {
        issues.push(Issue::new(loc, format!("qname: {e}")));
    }
    let qtype_s = q.qtype.as_deref().unwrap_or("A").to_ascii_uppercase();
    let qtype = RecordType::from_str(&qtype_s).unwrap_or_else(|_| {
        issues.push(Issue::new(loc, format!("unknown qtype `{qtype_s}`")));
        RecordType::A
    });
    let qclass_s = q.qclass.as_deref().unwrap_or("IN").to_ascii_uppercase();
    let qclass = DNSClass::from_str(&qclass_s).unwrap_or_else(|_| {
        issues.push(Issue::new(loc, format!("unknown qclass `{qclass_s}`")));
        DNSClass::IN
    });
    let edns = q.edns.unwrap_or(true);
    let dnssec_ok = q.dnssec_ok.unwrap_or(false);
    if !edns && (dnssec_ok || q.ecs.is_some() || q.udp_size.is_some()) {
        issues.push(Issue::new(
            loc,
            "`do`, `ecs` and `udp_size` need EDNS (`edns = false` is set)",
        ));
    }
    if let Some(ecs) = &q.ecs {
        let ok = ecs
            .split_once('/')
            .and_then(|(a, p)| {
                let addr: std::net::IpAddr = a.parse().ok()?;
                let p: u8 = p.parse().ok()?;
                let max = if addr.is_ipv4() { 32 } else { 128 };
                (p <= max).then_some(())
            })
            .is_some();
        if !ok {
            issues.push(Issue::new(
                loc,
                format!("ecs `{ecs}` must be `address/prefix`"),
            ));
        }
    }
    let udp_size = q.udp_size.unwrap_or(1232);
    if udp_size < 512 {
        issues.push(Issue::new(loc, "udp_size must be at least 512"));
    }
    if let Some(t) = q.timeout_ms
        && !(1..=MAX_TIMEOUT_MS).contains(&t)
    {
        issues.push(Issue::new(
            loc,
            format!("timeout_ms must be between 1 and {MAX_TIMEOUT_MS}"),
        ));
    }
    let repeat = q.repeat.unwrap_or(1);
    if repeat == 0 || repeat > MAX_REPEAT {
        issues.push(Issue::new(
            loc,
            format!("repeat must be between 1 and {MAX_REPEAT}"),
        ));
    }
    Query {
        // Kept as written: letter case is part of what a case may test.
        qname: qname.to_string(),
        qtype,
        qclass,
        transport: q.transport.unwrap_or_default(),
        rd: q.rd.unwrap_or(true),
        cd: q.cd.unwrap_or(false),
        dnssec_ok,
        edns,
        udp_size,
        ecs: q.ecs.clone(),
        repeat,
        timeout_ms: q.timeout_ms,
    }
}

fn check_expect(e: &Expect, loc: &str, issues: &mut Vec<Issue>) {
    if e == &Expect::default() {
        issues.push(Issue::new(
            loc,
            "`expect` is empty; remove it or add a condition",
        ));
    }
    if e.answer.is_some() && e.answer_contains.is_some() {
        issues.push(Issue::new(
            loc,
            "use either `answer` or `answer_contains`, not both",
        ));
    }
    if e.ede.is_some() && e.ede_any_of.is_some() {
        issues.push(Issue::new(
            loc,
            "use either `ede` or `ede_any_of`, not both",
        ));
    }
    if let Some(any) = &e.ede_any_of
        && any.is_empty()
    {
        issues.push(Issue::new(loc, "`ede_any_of` must not be empty"));
    }
    for code in e.ede.iter().flatten().chain(e.ede_any_of.iter().flatten()) {
        // RFC 8914 registry: 0-24 assigned at publication, later additions below 49152.
        if *code >= 49152 {
            issues.push(Issue::new(
                loc,
                format!("EDE code {code} is in the private-use range"),
            ));
        }
    }
    if let (Some(min), Some(max)) = (e.ttl_min, e.ttl_max)
        && min > max
    {
        issues.push(Issue::new(loc, "ttl_min is greater than ttl_max"));
    }
    if let Some(v) = &e.verdict
        && v.as_slice().is_empty()
    {
        issues.push(Issue::new(loc, "`verdict` list must not be empty"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<QuerySet, LoadError> {
        QuerySet::parse(text, Path::new("querysets/sample.toml"))
    }

    const GOOD: &str = r#"
format = 1
id = "sample"
title = "Sample"
requires = ["blocklist"]

[defaults]
qtype = "AAAA"
compare = ["verdict", "rcode"]

[[case]]
id = "listed"
qname = "ads.blocked.test."
expect = { verdict = "blocked", ede_any_of = [15, 17], ttl_max = 2 }
known = [{ target = "dnsmasq", fields = ["verdict"], reason = "no lists" }]

[[case]]
id = "nonce"
qname = "{nonce}.wild.test."
qtype = "A"
transport = "tcp"
requires = ["ede"]
expect = { answer = ["{nonce}.wild.test. A 192.0.2.80"], verdict = ["forwarded"] }
"#;

    #[test]
    fn good_file_resolves_defaults() {
        let s = parse(GOOD).unwrap();
        assert_eq!(s.cases.len(), 2);
        let c0 = &s.cases[0];
        assert_eq!(c0.full_id, "sample/listed");
        assert_eq!(c0.query.qtype, RecordType::AAAA);
        assert!(c0.query.rd && c0.query.edns && !c0.query.dnssec_ok);
        assert_eq!(c0.compare, vec![Field::Verdict, Field::Rcode]);
        assert!(c0.requires.contains(&Capability::Blocklist));
        let c1 = &s.cases[1];
        assert_eq!(c1.query.qtype, RecordType::A);
        assert!(c1.query.uses_nonce());
        assert!(c1.requires.contains(&Capability::Tcp));
        assert!(c1.requires.contains(&Capability::Ede));
        assert_eq!(
            s.referenced_targets().into_iter().collect::<Vec<_>>(),
            vec!["dnsmasq"]
        );
    }

    fn issues(text: &str) -> Vec<String> {
        match parse(text) {
            Err(LoadError::Invalid { issues, .. }) => {
                issues.into_iter().map(|i| i.to_string()).collect()
            }
            Err(e) => vec![e.to_string()],
            Ok(_) => vec![],
        }
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let t = GOOD.replace("ttl_max = 2", "ttl_maxx = 2");
        assert!(matches!(parse(&t), Err(LoadError::Syntax { .. })));
    }

    #[test]
    fn unknown_case_keys_are_rejected() {
        let t = GOOD.replace(
            "qname = \"ads.blocked.test.\"",
            "qname = \"ads.blocked.test.\"\nqnmae = \"x\"",
        );
        assert!(matches!(parse(&t), Err(LoadError::Syntax { .. })));
    }

    #[test]
    fn relative_names_and_bad_types_are_reported() {
        let t = GOOD
            .replace("ads.blocked.test.", "ads.blocked.test")
            .replace("qtype = \"A\"", "qtype = \"BOGUS\"");
        let i = issues(&t);
        assert!(i.iter().any(|m| m.contains("must be absolute")), "{i:?}");
        assert!(i.iter().any(|m| m.contains("unknown qtype")), "{i:?}");
    }

    #[test]
    fn id_must_match_file_name() {
        let t = GOOD.replace("id = \"sample\"", "id = \"other\"");
        assert!(
            issues(&t)
                .iter()
                .any(|m| m.contains("must match the file name"))
        );
    }

    #[test]
    fn duplicate_case_ids() {
        let t = GOOD.replace("id = \"nonce\"", "id = \"listed\"");
        assert!(issues(&t).iter().any(|m| m.contains("duplicate case id")));
    }

    #[test]
    fn known_difference_needs_compared_field() {
        let t = GOOD.replace("fields = [\"verdict\"]", "fields = [\"ede\"]");
        assert!(issues(&t).iter().any(|m| m.contains("does not compare")));
    }

    #[test]
    fn known_difference_needs_reason() {
        let t = GOOD.replace("reason = \"no lists\"", "reason = \" \"");
        assert!(issues(&t).iter().any(|m| m.contains("needs a reason")));
    }

    #[test]
    fn conflicting_expectations() {
        let t = GOOD.replace("ede_any_of = [15, 17]", "ede_any_of = [15], ede = [15]");
        assert!(
            issues(&t)
                .iter()
                .any(|m| m.contains("either `ede` or `ede_any_of`"))
        );
    }

    #[test]
    fn edns_options_need_edns() {
        let t = GOOD.replace("transport = \"tcp\"", "edns = false\ndo = true");
        assert!(issues(&t).iter().any(|m| m.contains("need EDNS")));
    }

    #[test]
    fn bad_ecs() {
        let t = GOOD.replace("transport = \"tcp\"", "ecs = \"192.0.2.0/40\"");
        assert!(issues(&t).iter().any(|m| m.contains("ecs")));
    }

    #[test]
    fn wrong_format_version() {
        let t = GOOD.replace("format = 1", "format = 2");
        assert!(issues(&t).iter().any(|m| m.contains("not supported")));
    }
}
