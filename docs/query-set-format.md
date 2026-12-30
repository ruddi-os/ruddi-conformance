<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Query-set format (format 1)

A query set is one TOML file in `querysets/`. It lists DNS queries (*cases*)
and what RuDDI's `dnsd` must answer to each. The harness sends every case to
every target, derives a verdict for each answer, checks the expectations, and
compares the targets with each other.

`ruddi-conformance lint` validates every file without sending anything. Unknown
keys are errors, so a typo never silently disables a check.

## A complete example

```toml
format = 1
id = "blocking"                       # must equal the file name (blocking.toml)
title = "Blocking names from a plain domain list"
description = "Free text, shown in reports."
tags = ["blocking"]
spec = ["plan 5.1 steps 4 and 11", "RFC 8914"]   # what this set checks
requires = ["blocklist"]              # capabilities every case needs

[defaults]                            # any query option, applied to every case
qtype = "A"
compare = ["verdict", "rcode", "answer", "ede"]

[[case]]
id = "listed-a"
qname = "tracker.blocked.fixture."
expect = { verdict = "blocked", answer = ["A 0.0.0.0"], ttl_max = 2, ede_any_of = [15, 17] }
known = [
  { target = "dnsmasq", fields = ["ede"], reason = "dnsmasq has no EDE for address= blocks" },
]
```

## Top-level keys

| Key | Required | Meaning |
|---|---|---|
| `format` | yes | Always `1`. A future incompatible format gets a new number. |
| `id` | yes | Lower case letters, digits and dashes. Must equal the file name without `.toml`. |
| `title` | yes | One line, shown in reports. |
| `description` | no | Free text. |
| `tags` | no | Free labels. |
| `spec` | no | References: plan sections, RFCs, issues. |
| `requires` | no | Capabilities every case in the set needs (see below). |
| `defaults` | no | Query options applied to every case unless the case sets them. `repeat` can't be a default. |
| `case` | yes | One or more `[[case]]` tables. |

## Case keys

| Key | Default | Meaning |
|---|---|---|
| `id` | required | Unique in the set; lower case letters, digits, dashes. Reports use `<set>/<case>`. |
| `qname` | required | Absolute name (ends with a dot). Letter case is kept as written. `{nonce}` is replaced by a fresh label for every run and case, so no cache can answer. |
| `qtype` | `A` | Any type name hickory-proto knows (`A`, `AAAA`, `MX`, `TXT`, `SVCB`, `HTTPS`, `PTR`, ...). |
| `qclass` | `IN` | |
| `transport` | `udp` | `udp` (retried over TCP when truncated, like a stub resolver), `tcp`, or `udpnoretry` (a truncated answer is kept). |
| `rd` | `true` | Recursion desired. |
| `cd` | `false` | Checking disabled. |
| `do` | `false` | DNSSEC OK (EDNS). |
| `edns` | `true` | Send an OPT record. `do`, `ecs` and `udp_size` need it. |
| `udp_size` | `1232` | Advertised EDNS buffer size, at least 512. |
| `ecs` | none | EDNS Client Subnet to attach, `address/prefix`. |
| `repeat` | `1` | Send the query this many times (1 to 5000); the last answer is evaluated. |
| `timeout_ms` | target's | Per-query timeout for this case (1 to 30000). |
| `compare` | `["verdict", "rcode", "answer"]` | Fields compared between the subject and each reference. |
| `requires` | none | Extra capabilities, added to the set's. TCP transport adds `tcp` automatically. |
| `expect` | none | What `dnsd` must answer (below). |
| `known` | none | Accepted differences per reference (below). |
| `skip` | none | A reason. The case is validated but not sent. |
| `description`, `tags` | none | Free text. |

## Verdicts

Every target's answer gets a verdict by comparing it with the fixture
upstream's answer to the same query (the fixture is the truth, see
`docs/architecture.md`):

| Verdict | When |
|---|---|
| `forwarded` | NOERROR or NXDOMAIN with the same records as the upstream (TTLs, order and letter case ignored). |
| `blocked` | The answer carries EDE 15 (Blocked), 16 (Censored) or 17 (Filtered), or its addresses are all `0.0.0.0` / `::`, where the upstream answered differently. |
| `nxdomain` | NXDOMAIN where the upstream answered differently. |
| `nodata` | NOERROR with an empty answer where the upstream answered differently. |
| `rewritten` | Any other NOERROR answer that differs from the upstream's (local records, rewrites). |
| `refused` | REFUSED, whatever the upstream said. |
| `servfail` | SERVFAIL, whatever the upstream said. |
| `error` | Any other RCODE (FORMERR, NOTIMP, ...). |
| `no-response` | Nothing came back before the timeout. |

## Expectations (`expect`)

All keys are optional; every key given must hold. They describe RuDDI's
behaviour, so a failure on the subject fails the run. The same checks run on
the references, which shows where they behave differently from RuDDI's spec.

| Key | Example | Holds when |
|---|---|---|
| `verdict` | `"blocked"` or `["nxdomain", "nodata"]` | The verdict is one of these. |
| `rcode` | `"NXDOMAIN"` or `["NOERROR", "NXDOMAIN"]` | The RCODE is one of these. |
| `answer` | `["A 0.0.0.0"]` | The answer section is exactly this set of records. `[]` means empty. |
| `answer_contains` | `["edge.cdn.fixture. A 11.53.1.20"]` | The answer section contains at least these. |
| `ede` | `[15]` | The set of EDE info codes is exactly this. `[]` means none. |
| `ede_any_of` | `[15, 17]` | At least one of these EDE codes is present. |
| `ttl_max`, `ttl_min` | `2` | Every answer record's TTL is within the bound; for an answer without records, the SOA TTL in the authority section. |
| `flags` | `{ ad = true, tc = false }` | The header bits `aa`, `tc`, `ra`, `ad` have these values. |
| `upstream` | `"none"` or `"forwarded"` | Whether the fixture upstream saw this query name from the target during the case. Needs the fixture's control port and the target's `egress` address; otherwise reported as unchecked. |
| `upstream_ecs` | `false` | Whether the query the target forwarded carried an EDNS Client Subnet option. |

Record specs are `"TYPE DATA"` or `"owner. TYPE DATA"` in zone-file
presentation format, class IN, no TTL. Without an owner a spec matches any
owner. `{nonce}` may appear in owners and data. Data is parsed and printed
again before comparing, so spelling differences don't matter.

`answer` and `answer_contains` can't be combined; nor can `ede` and
`ede_any_of`.

## Compared fields

`compare` lists what must be equal between the subject and each reference:
`verdict`, `rcode`, `answer`, `answer-types`, `ede`, `flags.aa`, `flags.tc`,
`flags.ra`, `flags.ad`, `upstream`.

## Known differences (`known`)

A difference between the subject and one reference that is understood and
accepted:

```toml
known = [
  { target = "unbound", fields = ["ede"], reason = "...", link = "https://..." },
]
```

`fields` must be compared by the case; an empty list covers every compared
field. `reason` is required. Known differences are reported but don't count
as regressions, also with `--fail-on-diff`. `lint --targets FILE` checks that
every named target exists.

## Capabilities

A case is sent only to targets that have every capability it requires;
others show `-` (not applicable) instead of a meaningless difference.
`run --include-unsupported` sends it anyway, which is how a survey shows what
each server does by default.

| Capability | The target... |
|---|---|
| `blocklist` | blocks the names in `fixtures/lists/domains.txt` |
| `blocklist-subdomains` | also blocks every name below a listed one |
| `abp-lists` | understands `fixtures/lists/abp.txt` (`\|\|name^`, `@@` exceptions) |
| `allowlist` | lets `fixtures/lists/allow.txt` override the blocklist |
| `cname-inspection` | blocks an answer whose CNAME chain reaches a listed name |
| `ede` | adds RFC 8914 Extended DNS Errors |
| `special-domains` | answers the DoH canary, iCloud Private Relay and `resolver.arpa` itself |
| `local-zone` | serves the local records under `home.arpa` |
| `dotless-local` | never forwards single-label names |
| `private-ptr-local` | answers private-range reverse lookups itself |
| `rebinding-protection` | drops private addresses in answers for public names |
| `ecs-strip` | removes EDNS Client Subnet before forwarding |
| `ad-passthrough` | passes the upstream's AD bit on |
| `tcp` | answers over TCP |

Capabilities describe a target *as configured in `env/`*, not every feature
the product has. They are declared in the targets file.

## Ordering

Sets run in file-name order and cases in file order, one case at a time (the
targets of one case in parallel). Cases may rely on order on purpose, for
example `blocking/cname-warms-cache` followed by
`blocking/listed-after-cname-answer`; say so in the description.

## Changing the format

Additive, optional keys can be added to format 1. Anything that changes the
meaning of an existing file needs `format = 2` and a converter.
