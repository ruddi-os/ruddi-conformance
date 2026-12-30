// SPDX-License-Identifier: AGPL-3.0-or-later
//! Target files: which DNS servers take part in a run and how to reach them.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::error::{Issue, LoadError};
use crate::{Capability, FORMAT_VERSION};

/// Role of a target in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// The server under test (RuDDI `dnsd`). Expectations are checked against it,
    /// and every reference is compared with it. At most one per file.
    Subject,
    /// A black-box reference server (for example unbound or dnsmasq).
    Reference,
}

/// The fixture upstream: the authoritative "internet" every target forwards to.
/// Its answer is the truth that verdicts are derived from.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oracle {
    /// DNS address of the fixture upstream, as reachable from the harness.
    pub address: SocketAddr,
    /// Control port of the fixture upstream (query log). Without it, `upstream`
    /// expectations and the `upstream` field are reported as not checked.
    #[serde(default)]
    pub control: Option<SocketAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Short name used in reports and in `known` entries: lower case, digits, dashes.
    pub name: String,
    pub role: Role,
    /// DNS address as reachable from the harness.
    pub address: SocketAddr,
    /// Source address the fixture upstream sees when this target forwards a query.
    /// Needed to attribute upstream queries to targets.
    #[serde(default)]
    pub egress: Option<IpAddr>,
    #[serde(default)]
    pub capabilities: BTreeSet<Capability>,
    /// Disabled targets stay in the file but take no part in runs.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Product and version, for reports.
    #[serde(default)]
    pub product: Option<String>,
    /// Per-query timeout in milliseconds (default 2000).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Free text: how the target is configured, quirks.
    #[serde(default)]
    pub notes: Option<String>,
}

fn yes() -> bool {
    true
}

impl Target {
    pub fn has_all(&self, caps: &BTreeSet<Capability>) -> bool {
        caps.is_subset(&self.capabilities)
    }

    pub fn missing(&self, caps: &BTreeSet<Capability>) -> Vec<Capability> {
        caps.difference(&self.capabilities).copied().collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetsFile {
    pub format: u32,
    pub oracle: Oracle,
    #[serde(rename = "target")]
    pub targets: Vec<Target>,
    #[serde(skip)]
    pub path: PathBuf,
}

impl TargetsFile {
    pub fn load(path: &Path) -> Result<TargetsFile, LoadError> {
        let text = std::fs::read_to_string(path).map_err(|source| LoadError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text, path)
    }

    pub fn parse(text: &str, path: &Path) -> Result<TargetsFile, LoadError> {
        let mut file: TargetsFile = toml::from_str(text).map_err(|e| LoadError::Syntax {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        file.path = path.to_path_buf();
        let issues = file.validate();
        if issues.is_empty() {
            Ok(file)
        } else {
            Err(LoadError::Invalid {
                path: path.to_path_buf(),
                issues,
            })
        }
    }

    fn validate(&self) -> Vec<Issue> {
        let mut issues = Vec::new();
        if self.format != FORMAT_VERSION {
            issues.push(Issue::new(
                "",
                format!("format = {} is not supported", self.format),
            ));
        }
        if self.targets.is_empty() {
            issues.push(Issue::new("", "no [[target]] entries"));
        }
        let mut names = HashSet::new();
        for t in &self.targets {
            let loc = format!("target \"{}\"", t.name);
            let slug = !t.name.is_empty()
                && t.name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !slug {
                issues.push(Issue::new(
                    &loc,
                    "name must be lower case letters, digits and dashes",
                ));
            }
            if t.name == "oracle" {
                issues.push(Issue::new(
                    &loc,
                    "`oracle` is reserved for the fixture upstream",
                ));
            }
            if !names.insert(t.name.as_str()) {
                issues.push(Issue::new(&loc, "duplicate target name"));
            }
            if t.timeout_ms == Some(0) {
                issues.push(Issue::new(&loc, "timeout_ms must be positive"));
            }
        }
        let subjects = self
            .targets
            .iter()
            .filter(|t| t.role == Role::Subject)
            .count();
        if subjects > 1 {
            issues.push(Issue::new(
                "",
                "at most one target can have role = \"subject\"",
            ));
        }
        issues
    }

    pub fn get(&self, name: &str) -> Option<&Target> {
        self.targets.iter().find(|t| t.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"
format = 1
[oracle]
address = "127.0.0.1:5399"
control = "127.0.0.1:8053"

[[target]]
name = "dnsd"
role = "subject"
address = "127.0.0.1:5300"
egress = "10.53.0.10"
capabilities = ["blocklist", "ede"]
enabled = false

[[target]]
name = "unbound"
role = "reference"
address = "127.0.0.1:5301"
"#;

    #[test]
    fn parses() {
        let f = TargetsFile::parse(GOOD, Path::new("t.toml")).unwrap();
        assert_eq!(f.targets.len(), 2);
        assert!(!f.targets[0].enabled);
        assert!(f.targets[1].enabled);
        assert!(
            f.get("dnsd")
                .unwrap()
                .capabilities
                .contains(&Capability::Ede)
        );
    }

    #[test]
    fn two_subjects_rejected() {
        let t = GOOD.replace("role = \"reference\"", "role = \"subject\"");
        assert!(TargetsFile::parse(&t, Path::new("t.toml")).is_err());
    }

    #[test]
    fn unknown_capability_rejected() {
        let t = GOOD.replace("\"ede\"]", "\"edee\"]");
        assert!(matches!(
            TargetsFile::parse(&t, Path::new("t.toml")),
            Err(LoadError::Syntax { .. })
        ));
    }
}
