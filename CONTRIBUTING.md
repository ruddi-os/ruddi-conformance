<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Contributing

## Clean-room rule

RuDDI is its own project. This suite describes how RuDDI should behave in its
own words, from RFCs and from public, documented behaviour of DNS servers.

- Read documentation and observe behaviour over the wire. Do not read, copy or
  translate source code of other DNS servers, filters or resolvers into this
  repository or into RuDDI.
- Write expectations from RuDDI's specification, not from what a reference
  server happens to do. References are there to compare with, not to copy.
- Do not name other products in RuDDI code or docs beyond the reference
  servers this suite runs.

## Adding a case

1. Pick the query set for the area (`querysets/*.toml`) or start a new file;
   the file name is the set's `id`.
2. If the case needs new names, add them to a zone in `fixtures/zones/`
   (under `.fixture`, see [fixtures/README.md](fixtures/README.md)).
3. Write the `expect` block from the specification. If the behaviour depends
   on a feature some servers lack, set `requires` to the capability.
4. Run `cargo run -p ruddi-conformance -- lint` and then the set itself:
   `sh env/run.sh --case <set>/<case>`.
5. If a reference differs for an understood reason, add a `known` entry with
   the reason and, where there is one, a link to the RFC or documentation.

[docs/query-set-format.md](docs/query-set-format.md) has the full format.

## Code

- `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`
  and `cargo test --workspace` must pass; CI runs all three.
- No `unsafe` (the workspace forbids it).
- New dependencies need a licence on the allowlist in `deny.toml`.
- Source, data and doc files carry an `SPDX-License-Identifier: AGPL-3.0-or-later` line at the top.
