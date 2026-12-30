// SPDX-License-Identifier: AGPL-3.0-or-later
use serde::{Deserialize, Serialize};
use std::fmt;

/// A behaviour a target has been configured for.
///
/// Query sets and cases list the capabilities they `require`. A target that lacks
/// one is reported as "not applicable" for that case instead of being compared,
/// because the difference would only say "this server has no such feature".
/// Capabilities describe the target *as configured for conformance runs*: a
/// feature the product has but that is switched off in `env/` is not listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    /// Blocks the names in the fixture domain list (`fixtures/lists/domains.txt`).
    Blocklist,
    /// A listed name also blocks every name below it.
    BlocklistSubdomains,
    /// Understands the ABP-style list (`fixtures/lists/abp.txt`: `||name^`, `@@` exceptions).
    AbpLists,
    /// Applies an exact-name allowlist on top of the blocklist.
    Allowlist,
    /// Checks every CNAME target in an answer against the blocklist.
    CnameInspection,
    /// Adds RFC 8914 Extended DNS Errors to blocked or failed answers.
    Ede,
    /// Answers the special domains itself: the Firefox DoH canary, iCloud Private
    /// Relay and `resolver.arpa`.
    SpecialDomains,
    /// Serves configured local records (`fixtures/local-zone.toml`).
    LocalZone,
    /// Never forwards single-label (dotless) names upstream.
    DotlessLocal,
    /// Answers reverse lookups for private address ranges itself.
    PrivatePtrLocal,
    /// Drops private-range addresses in answers for public names.
    RebindingProtection,
    /// Removes the EDNS Client Subnet option before forwarding upstream.
    EcsStrip,
    /// Passes the upstream's AD (authenticated data) bit through to the client.
    AdPassthrough,
    /// Answers over TCP.
    Tcp,
}

impl Capability {
    pub const ALL: [Capability; 14] = [
        Capability::Blocklist,
        Capability::BlocklistSubdomains,
        Capability::AbpLists,
        Capability::Allowlist,
        Capability::CnameInspection,
        Capability::Ede,
        Capability::SpecialDomains,
        Capability::LocalZone,
        Capability::DotlessLocal,
        Capability::PrivatePtrLocal,
        Capability::RebindingProtection,
        Capability::EcsStrip,
        Capability::AdPassthrough,
        Capability::Tcp,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Capability::Blocklist => "blocklist",
            Capability::BlocklistSubdomains => "blocklist-subdomains",
            Capability::AbpLists => "abp-lists",
            Capability::Allowlist => "allowlist",
            Capability::CnameInspection => "cname-inspection",
            Capability::Ede => "ede",
            Capability::SpecialDomains => "special-domains",
            Capability::LocalZone => "local-zone",
            Capability::DotlessLocal => "dotless-local",
            Capability::PrivatePtrLocal => "private-ptr-local",
            Capability::RebindingProtection => "rebinding-protection",
            Capability::EcsStrip => "ecs-strip",
            Capability::AdPassthrough => "ad-passthrough",
            Capability::Tcp => "tcp",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_names_match_as_str() {
        for cap in Capability::ALL {
            let toml = format!("c = \"{}\"", cap.as_str());
            #[derive(Deserialize)]
            struct W {
                c: Capability,
            }
            let w: W = toml::from_str(&toml).unwrap();
            assert_eq!(w.c, cap);
        }
    }
}
