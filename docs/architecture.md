<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# How the harness works

```
                      ┌────────────── docker network 10.53.0.0/24 ──────────────┐
 ruddi-conformance ──►│ dnsd 10.53.0.10    unbound 10.53.0.13   dnsmasq 10.53.0.14 │
   (on the host,      │        │                  │                   │          │
    127.0.0.1:53xx)   │        └──────── forward ─┴───────────────────┘          │
        │             │                          ▼                               │
        ├────────────►│              fixture upstream 10.53.0.2                  │
        │  oracle     │   zones/*.zone · query log · lists over HTTP             │
        └────────────►│   control port (query log) 8053                          │
                      └──────────────────────────────────────────────────────────┘
```

## Parts

- **`crates/format`** (`ruddi-conformance-format`): the query-set and target
  file formats, parsing and validation. No network code.
- **`crates/fixture-dns`** (`ruddi-fixture-dns`): the fixture upstream. It
  answers from RFC 1035 zone files the way a recursive resolver would after
  resolving them (CNAME chains followed across zones, wildcards expanded,
  negative answers with the zone's SOA, RA set, AA clear, truncation at the
  client's EDNS size up to 1232 bytes). It logs every query it receives, can
  fail on purpose (drop, SERVFAIL, REFUSED, delay) for chosen names, marks
  chosen zones as DNSSEC-secure with the AD bit, and serves the list files
  over HTTP so subscriptions work without internet access.
- **`crates/harness`** (`ruddi-conformance`): the DNS client, the runner, the
  evaluation and the reports, plus the CLI.

## One case, step by step

1. Replace `{nonce}` in the query name with `<run id>-<case number>`.
2. Ask the fixture's control port for the current query-log position.
3. Send the query to the fixture itself. Its answer is the **oracle**: the
   truth every target's answer is compared with.
4. Send the query to every target that has the required capabilities, all
   targets in parallel (`repeat` sends happen in sequence per target).
5. Read the query log since step 2. A log entry from a target's `egress`
   address with the same name means the target forwarded the query.
6. For every target: normalise the answer (RCODE, header bits, answer records
   as a set without TTLs, EDE codes, TTLs kept apart), derive the verdict
   against the oracle, check `expect`, and compare with the subject on the
   case's `compare` fields.

The client is written on `hickory-proto` messages with its own UDP and TCP
transport, so every header bit and EDNS option is exactly what the case says.
(The plan mentioned `hickory-client`; that crate has no 0.26 release, its
client moved into other crates, and a test harness needs the lower level anyway.)

## Subject, references and survey mode

- The **subject** is the target with `role = "subject"` (RuDDI `dnsd`), or the
  one named with `--subject`. Its expectation failures fail the run (exit 1).
- Every other target is a **reference** and is compared with the subject.
  Differences not covered by a `known` entry are reported, and fail the run
  only with `--fail-on-diff`.
- When no subject answers (today: `dnsd` isn't built yet) the run is in
  **survey mode**: expectations are checked on every target, which shows where
  each reference behaves differently from RuDDI's spec.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The subject met every expectation (and, with `--fail-on-diff`, no unknown differences). |
| 1 | The subject failed at least one expectation, or `--fail-on-diff` found differences. |
| 2 | The harness could not run: bad files, fixture not answering, I/O errors. |

## Reports

- Terminal text: one table per set, cells `<mark> <verdict>`; then details.
  Marks: `ok` / `FAIL` (expectation), `=` same as the subject, `≠` differs,
  `~` known difference, `-` not applicable, `..` no expectation.
- `--out DIR` writes `report.json` (everything: queries, every answer with
  TTLs and EDE texts, the oracle's answer, upstream log hits, expectation
  results, differences) and `report.md` (tables and notes, for CI artifacts
  and issues). The JSON has its own `format` number.

## Determinism

- The fixture is the only upstream, so answers never depend on the internet.
- `{nonce}` names defeat caches where a case needs a fresh lookup.
- Reference servers keep state between runs (caches). `env/run.sh` restarts
  them before every run so each run starts from the same state.
- Within a run, sets and cases run in a fixed order.

## Clean-room rule

Reference servers are black boxes. They are configured from their published
documentation and observed only over DNS. Nobody working on RuDDI reads their
source code for this project, and nothing from them is copied into RuDDI.

## Planned

- An `ad` query option (AD bit in the query, RFC 6840) and NSID.
- Multi-step cases (for example: query, wait, query again for cache TTLs and
  serve-stale) as format additions.
- Signed fixture zones for real DNSSEC results once `dnsd` has its own
  validation (plan v1.1).
- Rate-limit cases (they need a target configured with a known limit).
- DoT and DoH transports for upstream and client side.
