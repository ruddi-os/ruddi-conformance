// SPDX-License-Identifier: AGPL-3.0-or-later
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// Transport used to send a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// UDP, retried over TCP when the answer is truncated (TC bit), as stub resolvers do.
    #[default]
    Udp,
    /// TCP only.
    Tcp,
    /// UDP only: a truncated answer is kept and compared as it is.
    UdpNoRetry,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            Transport::UdpNoRetry => "udpnoretry",
        })
    }
}

/// What a target did with a query, derived by comparing its answer with the
/// fixture upstream's answer for the same query (see `docs/architecture.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// NOERROR or NXDOMAIN, with the same records as the upstream's answer.
    Forwarded,
    /// The answer carries EDE 15, 16 or 17, or consists only of unspecified
    /// addresses (`0.0.0.0` / `::`) where the upstream had a different answer.
    Blocked,
    /// NXDOMAIN where the upstream answered differently.
    Nxdomain,
    /// NOERROR with an empty answer where the upstream answered differently.
    Nodata,
    /// REFUSED (whatever the upstream said).
    Refused,
    /// SERVFAIL (whatever the upstream said).
    Servfail,
    /// Any other answer that differs from the upstream's (local data, rewrites).
    Rewritten,
    /// Another error RCODE (FORMERR, NOTIMP, ...).
    Error,
    /// No answer before the timeout.
    NoResponse,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Forwarded => "forwarded",
            Verdict::Blocked => "blocked",
            Verdict::Nxdomain => "nxdomain",
            Verdict::Nodata => "nodata",
            Verdict::Refused => "refused",
            Verdict::Servfail => "servfail",
            Verdict::Rewritten => "rewritten",
            Verdict::Error => "error",
            Verdict::NoResponse => "no-response",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A part of an answer that can be compared between targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Field {
    Verdict,
    Rcode,
    /// The answer section as a set of (owner, type, data); TTLs are ignored.
    Answer,
    /// Only the record types present in the answer section.
    AnswerTypes,
    /// The set of Extended DNS Error info codes.
    Ede,
    FlagAa,
    FlagTc,
    FlagRa,
    FlagAd,
    /// Whether the target forwarded the query name to the fixture upstream.
    Upstream,
}

impl Field {
    pub const ALL: [Field; 10] = [
        Field::Verdict,
        Field::Rcode,
        Field::Answer,
        Field::AnswerTypes,
        Field::Ede,
        Field::FlagAa,
        Field::FlagTc,
        Field::FlagRa,
        Field::FlagAd,
        Field::Upstream,
    ];

    /// Fields compared when a case does not say otherwise.
    pub const DEFAULT_COMPARE: [Field; 3] = [Field::Verdict, Field::Rcode, Field::Answer];

    pub fn as_str(self) -> &'static str {
        match self {
            Field::Verdict => "verdict",
            Field::Rcode => "rcode",
            Field::Answer => "answer",
            Field::AnswerTypes => "answer-types",
            Field::Ede => "ede",
            Field::FlagAa => "flags.aa",
            Field::FlagTc => "flags.tc",
            Field::FlagRa => "flags.ra",
            Field::FlagAd => "flags.ad",
            Field::Upstream => "upstream",
        }
    }
}

impl FromStr for Field {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Field::ALL
            .into_iter()
            .find(|f| f.as_str() == s)
            .ok_or_else(|| {
                let names: Vec<_> = Field::ALL.iter().map(|f| f.as_str()).collect();
                format!("unknown field `{s}`, expected one of: {}", names.join(", "))
            })
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Field {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Field {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A DNS response code, written by its mnemonic (`NOERROR`, `NXDOMAIN`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Rcode(pub u16);

const RCODE_NAMES: [(u16, &str); 13] = [
    (0, "NOERROR"),
    (1, "FORMERR"),
    (2, "SERVFAIL"),
    (3, "NXDOMAIN"),
    (4, "NOTIMP"),
    (5, "REFUSED"),
    (6, "YXDOMAIN"),
    (7, "YXRRSET"),
    (8, "NXRRSET"),
    (9, "NOTAUTH"),
    (10, "NOTZONE"),
    (16, "BADVERS"),
    (23, "BADCOOKIE"),
];

impl Rcode {
    pub const NOERROR: Rcode = Rcode(0);
    pub const FORMERR: Rcode = Rcode(1);
    pub const SERVFAIL: Rcode = Rcode(2);
    pub const NXDOMAIN: Rcode = Rcode(3);
    pub const NOTIMP: Rcode = Rcode(4);
    pub const REFUSED: Rcode = Rcode(5);

    pub fn name(self) -> Option<&'static str> {
        RCODE_NAMES
            .iter()
            .find(|(v, _)| *v == self.0)
            .map(|(_, n)| *n)
    }
}

impl fmt::Display for Rcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(n) => f.write_str(n),
            None => write!(f, "RCODE{}", self.0),
        }
    }
}

impl FromStr for Rcode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let upper = s.to_ascii_uppercase();
        if let Some((v, _)) = RCODE_NAMES.iter().find(|(_, n)| *n == upper) {
            return Ok(Rcode(*v));
        }
        if let Some(num) = upper.strip_prefix("RCODE")
            && let Ok(v) = num.parse::<u16>()
        {
            return Ok(Rcode(v));
        }
        Err(format!("unknown rcode `{s}`"))
    }
}

impl Serialize for Rcode {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Rcode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rcode_round_trip() {
        assert_eq!("nxdomain".parse::<Rcode>().unwrap(), Rcode::NXDOMAIN);
        assert_eq!(Rcode(3).to_string(), "NXDOMAIN");
        assert_eq!("RCODE12".parse::<Rcode>().unwrap(), Rcode(12));
        assert_eq!(Rcode(12).to_string(), "RCODE12");
        assert!("NOPE".parse::<Rcode>().is_err());
    }

    #[test]
    fn field_round_trip() {
        for f in Field::ALL {
            assert_eq!(f.as_str().parse::<Field>().unwrap(), f);
        }
        assert!("flags.xx".parse::<Field>().is_err());
    }
}
