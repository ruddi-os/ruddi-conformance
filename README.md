<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# ruddi-conformance

Differential DNS conformance tests for RuDDI OS.

The suite sends the same queries to RuDDI `dnsd` and to reference DNS
servers, all of which forward to one fixture upstream that the suite controls.
Each answer is classified (forwarded, blocked, NXDOMAIN, ...), checked against
what RuDDI's specification says should happen, and compared with what the
references did. The fixture also logs every query it receives, so a test can
tell whether a name leaked upstream.

Status: the harness, fixture, query sets and environment work today with the
two reference servers (unbound and dnsmasq). `dnsd` is not built yet
(ruddi-core milestone M3); until it is, runs are **survey runs** that show how
the references behave. [docs/dnsd-contract.md](docs/dnsd-contract.md) says
what `dnsd` needs to plug in.

## Quick start

Needs Docker with Compose v2 and Rust (the version is pinned in
`rust-toolchain.toml`).

```sh
sh env/run.sh                         # start everything, run all query sets
sh env/run.sh --case blocking/        # one query set
sh env/run.sh --format markdown --out reports
```

With a `dnsd` image:

```sh
RUDDI_DNSD_IMAGE=ruddi-dnsd:dev PROFILE=subject sh env/run.sh --fail-on-diff
```

Other commands:

```sh
cargo run -p ruddi-conformance -- lint            # check query sets and targets
cargo run -p ruddi-conformance -- probe --wait 60 # who is answering?
cargo run -p ruddi-conformance -- query www.example.fixture AAAA --do
cargo run -p ruddi-fixture-dns -- --config fixtures/fixture.toml --check
```

`run` exits 0 when every expectation holds, 1 when one fails (or, with
`--fail-on-diff`, when the subject differs from a reference in a way not
marked `known`), and 2 on errors such as an unreachable fixture.

## Layout

| Path | What |
|---|---|
| `crates/harness` | `ruddi-conformance`: runner, DNS client, verdicts, reports |
| `crates/format` | query-set and targets file formats, shared by tools |
| `crates/fixture-dns` | `ruddi-fixture-dns`: the fixture upstream (zones, query log, list server) |
| `querysets/` | test cases, one TOML file per area |
| `targets/local.toml` | the servers started by `env/compose.yaml` |
| `fixtures/` | the fixture's zones and block/allow lists |
| `env/` | Docker Compose environment and reference server configs |
| `docs/` | format spec, architecture, `dnsd` contract |

## Docs

- [Query-set format](docs/query-set-format.md): how to write cases.
- [Architecture](docs/architecture.md): how a run works.
- [`dnsd` contract](docs/dnsd-contract.md): what the subject must provide.
- [Environment](env/README.md) and [fixture](fixtures/README.md).
- [Contributing](CONTRIBUTING.md), including the clean-room rule.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
