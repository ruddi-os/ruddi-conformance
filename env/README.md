<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Conformance environment

`compose.yaml` starts the fixture upstream, the reference servers and,
optionally, RuDDI `dnsd` on one isolated Docker network. Every server forwards
only to the fixture, and DNS ports are published on `127.0.0.1` only.

| Service | Network address | Host port | Role |
|---|---|---|---|
| `fixture` | 10.53.0.2 | 5399 (DNS), 8053 (control) | upstream and oracle; lists over HTTP on :80 inside the network |
| `dnsd` | 10.53.0.10 | 5300 | subject (`--profile subject`) |
| `unbound` | 10.53.0.13 | 5303 | reference |
| `dnsmasq` | 10.53.0.14 | 5304 | reference |

The harness queries from the host, so the servers see queries from the Docker
gateway `10.53.0.1`. The fixture sees the servers' own addresses, which is how
`targets/local.toml`'s `egress` field attributes forwarded queries.

Use `env/run.sh` rather than starting Compose by hand: it also restarts the
references so their caches are empty at the start of every run.

## How the references are set up

Both use their Ubuntu 24.04 packages, forward to `10.53.0.2` only, and read
the fixture's lists at start-up (`entrypoint.sh` turns `domains.txt` minus
`allow.txt` into native configuration). Both carry the same local zone:

```
nas.home.arpa.      A      192.168.1.10
printer.home.arpa.  A      192.168.1.20
files.home.arpa.    CNAME  nas.home.arpa.
```

- **unbound**: iterator only (no validator), `always_null` local zones for
  listed names, the local zone above with PTR records.
- **dnsmasq**: `no-resolv`, `domain-needed`, `bogus-priv`, `stop-dns-rebind`,
  `address=/name/` lines for listed names.

The capabilities in `targets/local.toml` describe each server **as configured
here**, not everything the product can do. A case that needs a capability a
target lacks is shown as n/a for it (or run anyway with
`--include-unsupported`, which is how survey runs find out what a server
really does). Keep this file and the capabilities in step.

## `dnsd/`

Configuration for the subject, mounted read-only at `/etc/ruddi`. Empty until
`dnsd` exists; see [../docs/dnsd-contract.md](../docs/dnsd-contract.md).

## Running in CI

`.forgejo/workflows/conformance.yml` runs the suite nightly and uploads the
Markdown report. The runner needs Docker.
