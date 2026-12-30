// SPDX-License-Identifier: AGPL-3.0-or-later
//! `fixture.toml`: where the zones and lists are, and special behaviours.

use anyhow::{Context, Result, bail};
use hickory_proto::rr::Name;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Never answer (the client times out).
    Drop,
    /// Answer SERVFAIL.
    Servfail,
    /// Answer REFUSED.
    Refused,
    /// Answer normally after `delay_ms`.
    Delay,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBehaviour {
    name: String,
    action: Action,
    #[serde(default)]
    delay_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    format: u32,
    zones: PathBuf,
    #[serde(default)]
    lists: Option<PathBuf>,
    #[serde(default)]
    secure: Vec<String>,
    #[serde(default, rename = "behaviour")]
    behaviours: Vec<RawBehaviour>,
}

/// A behaviour applied to a name and every name below it.
#[derive(Debug, Clone)]
pub struct Behaviour {
    pub name: Name,
    pub action: Action,
    pub delay_ms: u64,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub zones: PathBuf,
    pub lists: Option<PathBuf>,
    /// Answers at or below these names get the AD bit when the query sets DO or AD,
    /// the way a validating upstream marks secure data.
    pub secure: Vec<Name>,
    pub behaviours: Vec<Behaviour>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let raw: RawConfig =
            toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        if raw.format != 1 {
            bail!(
                "{}: format = {} is not supported",
                path.display(),
                raw.format
            );
        }
        let base = path.parent().unwrap_or(Path::new("."));
        let mut secure = Vec::new();
        for s in raw.secure {
            secure.push(abs_name(&s)?);
        }
        let mut behaviours = Vec::new();
        for b in raw.behaviours {
            if b.action == Action::Delay && b.delay_ms.is_none() {
                bail!(
                    "behaviour for {}: action = \"delay\" needs delay_ms",
                    b.name
                );
            }
            behaviours.push(Behaviour {
                name: abs_name(&b.name)?,
                action: b.action,
                delay_ms: b.delay_ms.unwrap_or(0),
            });
        }
        // Most specific name first.
        behaviours.sort_by_key(|b| std::cmp::Reverse(b.name.num_labels()));
        Ok(Config {
            zones: base.join(raw.zones),
            lists: raw.lists.map(|l| base.join(l)),
            secure,
            behaviours,
        })
    }

    pub fn behaviour_for(&self, qname: &Name) -> Option<&Behaviour> {
        let l = qname.to_lowercase();
        self.behaviours.iter().find(|b| b.name.zone_of(&l))
    }

    pub fn is_secure(&self, qname: &Name) -> bool {
        let l = qname.to_lowercase();
        self.secure.iter().any(|s| s.zone_of(&l))
    }
}

fn abs_name(s: &str) -> Result<Name> {
    if !s.ends_with('.') {
        bail!("name `{s}` must be absolute (end with a dot)");
    }
    Ok(Name::from_ascii(s)?.to_lowercase())
}
