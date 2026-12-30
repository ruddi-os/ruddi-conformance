<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# The fixture internet

Every server under test forwards to `ruddi-fixture-dns` and nothing else, so
the zones here are the whole internet those servers can see. That keeps runs
repeatable and offline, and it lets the fixture act as the **oracle**: its own
answer to a query is what "forwarded unchanged" looks like.

## Files

- `fixture.toml`: zone and list directories, names that get the AD bit, and
  failure behaviours (drop, SERVFAIL, REFUSED, delay).
- `zones/<origin>.zone`: RFC 1035 zone files. The file name is the origin;
  `root.zone` is the root zone (used for single-label names).
- `lists/`: block and allow lists served over HTTP at `http://10.53.0.2/`.
  `domains.txt` and `hosts.txt` hold the same names in two formats.

Check the configuration with:

```sh
cargo run -p ruddi-fixture-dns -- --config fixtures/fixture.toml --check
```

## Names and addresses

- Test names live under the private TLD **`.fixture`**. `.test` would be the
  obvious choice, but RFC 6761 lets resolvers answer `.test` themselves, and
  some do, so queries would never reach the fixture. (`test.zone` exists only
  to see which servers do that.)
- Public-looking answers use **`11.53.0.0/16`** and **`2a0f:53::/32`**-style
  addresses. The RFC 5737 documentation ranges look private to some rebinding
  filters, which would turn ordinary answers into blocks. These ranges are
  never routed anywhere: the fixture is the only upstream on the network.
- Private answers (for rebinding cases) use `192.168.1.50`, `10.0.0.5`,
  `127.0.0.1` and `fd00::50`.
- `harness.fixture` holds names the harness itself uses: `ready` for the
  readiness probe and the failure behaviours.
- `blocked.fixture` holds every name the lists mention, plus near misses
  (`tracker-not`, `notlisted`) that must not be blocked.
- `example.fixture` holds CNAME chains, wildcards, every common record type
  and a TXT answer larger than 1232 bytes for truncation cases.

## Query log

The fixture logs every query (source address, transport, name, type, flags,
EDNS options including ECS) and serves the log on its control port
(`127.0.0.1:8053`). The harness marks a point in the log before each case and
reads what arrived after it, so it can tell which target forwarded what.
Only the harness should talk to that port; it has no authentication and is
published on loopback only.
