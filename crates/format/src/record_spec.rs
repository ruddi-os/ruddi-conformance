// SPDX-License-Identifier: AGPL-3.0-or-later
use hickory_proto::rr::{Name, RData, RecordType};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

use crate::queryset::NONCE_PLACEHOLDER;

/// An expected answer record, written as `"TYPE DATA"` or `"owner. TYPE DATA"`.
///
/// Examples: `"A 192.0.2.10"`, `"AAAA ::"`, `"cdn.example.test. CNAME edge.example.test."`,
/// `"TXT \"hello\""`. The class is always IN and TTLs are never part of a record
/// spec (use `ttl_max` / `ttl_min`). Without an owner, the record matches any owner.
/// `{nonce}` may appear in the owner or the data and is replaced at run time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RecordSpec {
    /// Owner name template, absolute, lower case. `None` matches any owner.
    pub owner: Option<String>,
    pub rtype: RecordType,
    /// Record data in presentation format, as written (template).
    pub data: String,
}

impl RecordSpec {
    /// Canonical `(owner, type, data)` after replacing `{nonce}`.
    ///
    /// The data is parsed and printed again so `"A 192.0.2.010"`-style spelling
    /// differences, letter case in names and extra spaces don't matter.
    pub fn canonical(&self, nonce: &str) -> Result<(Option<String>, RecordType, String), String> {
        let owner = match &self.owner {
            Some(o) => Some(canonical_name(&o.replace(NONCE_PLACEHOLDER, nonce))?),
            None => None,
        };
        let data = self.data.replace(NONCE_PLACEHOLDER, nonce);
        let rdata = RData::try_from_str(self.rtype, &data)
            .map_err(|e| format!("invalid {} data `{data}`: {e}", self.rtype))?;
        Ok((owner, self.rtype, canonical_rdata(&rdata)))
    }
}

/// Presentation form used for every comparison of record data.
/// Names inside record data are case-insensitive, so the text is lower-cased;
/// TXT strings are kept as they are.
pub(crate) fn canonical_rdata(rdata: &RData) -> String {
    match rdata {
        RData::TXT(_) => rdata.to_string(),
        _ => rdata.to_string().to_ascii_lowercase(),
    }
}

impl RecordSpec {
    /// The presentation form the harness compares record data in. Exposed so
    /// observed records and expected records are always canonicalised alike.
    pub fn canonical_data(rdata: &RData) -> String {
        canonical_rdata(rdata)
    }
}

/// Lower-case absolute name.
pub fn canonical_name(s: &str) -> Result<String, String> {
    if !s.ends_with('.') {
        return Err(format!("name `{s}` must be absolute (end with a dot)"));
    }
    let name = Name::from_ascii(s).map_err(|e| format!("invalid name `{s}`: {e}"))?;
    Ok(name.to_ascii().to_ascii_lowercase())
}

impl FromStr for RecordSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let mut parts = s.splitn(2, char::is_whitespace);
        let first = parts.next().unwrap_or_default();
        let rest = parts.next().unwrap_or_default().trim_start();
        if first.is_empty() || rest.is_empty() {
            return Err(format!(
                "record `{s}`: expected `TYPE DATA` or `owner. TYPE DATA`"
            ));
        }
        let (owner, rtype, data) = match RecordType::from_str(&first.to_ascii_uppercase()) {
            Ok(t) if !first.ends_with('.') => (None, t, rest.to_string()),
            _ => {
                let mut p = rest.splitn(2, char::is_whitespace);
                let t = p.next().unwrap_or_default();
                let d = p.next().unwrap_or_default().trim_start();
                let rtype = RecordType::from_str(&t.to_ascii_uppercase())
                    .map_err(|_| format!("record `{s}`: unknown record type `{t}`"))?;
                if d.is_empty() {
                    return Err(format!("record `{s}`: missing record data"));
                }
                (Some(first.to_ascii_lowercase()), rtype, d.to_string())
            }
        };
        let spec = RecordSpec { owner, rtype, data };
        // Validate now with a stand-in nonce, so mistakes show up in `lint`.
        spec.canonical("n0nce")
            .map_err(|e| format!("record `{s}`: {e}"))?;
        Ok(spec)
    }
}

impl fmt::Display for RecordSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(o) = &self.owner {
            write!(f, "{o} ")?;
        }
        write!(f, "{} {}", self.rtype, self.data)
    }
}

impl Serialize for RecordSpec {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RecordSpec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_without_owner() {
        let r: RecordSpec = "A 192.0.2.10".parse().unwrap();
        assert_eq!(r.owner, None);
        assert_eq!(r.rtype, RecordType::A);
        assert_eq!(r.canonical("x").unwrap().2, "192.0.2.10");
    }

    #[test]
    fn parses_with_owner_and_canonicalises() {
        let r: RecordSpec = "WWW.Example.TEST. cname Edge.Example.Test."
            .parse()
            .unwrap();
        let (owner, t, data) = r.canonical("x").unwrap();
        assert_eq!(owner.as_deref(), Some("www.example.test."));
        assert_eq!(t, RecordType::CNAME);
        assert_eq!(data, "edge.example.test.");
    }

    #[test]
    fn unspecified_v6() {
        let r: RecordSpec = "AAAA ::".parse().unwrap();
        assert_eq!(r.canonical("x").unwrap().2, "::");
    }

    #[test]
    fn nonce_substitution() {
        let r: RecordSpec = "{nonce}.wild.test. A 192.0.2.1".parse().unwrap();
        assert_eq!(
            r.canonical("abc").unwrap().0.as_deref(),
            Some("abc.wild.test.")
        );
    }

    #[test]
    fn rejects_bad_data() {
        assert!("A 300.1.1.1".parse::<RecordSpec>().is_err());
        assert!("A".parse::<RecordSpec>().is_err());
        assert!("foo.test. BOGUS 1".parse::<RecordSpec>().is_err());
        assert!("foo.test A 1.2.3.4".parse::<RecordSpec>().is_err());
    }
}
