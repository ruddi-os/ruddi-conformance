<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# What `dnsd` needs for conformance runs

The suite is ready before `dnsd` is (ruddi-core milestone M3). This page is
the contract between the two repositories: what the subject container must
do so every query set applies to it. Settings are named by behaviour; the
real keys come from `dnsd`'s own configuration format.

## Container

- An image whose name is given in `RUDDI_DNSD_IMAGE`, started with
  `PROFILE=subject sh env/run.sh` (compose profile `subject`).
- Listens on port 53, UDP and TCP, on all addresses of the container.
- Reads its configuration from `/etc/ruddi/` (mounted read-only from
  `env/dnsd/`). Anything it writes goes to a tmpfs or `/data` volume.
- Answers `ready.harness.fixture. A` once it is serving (the readiness probe).
  A plain forward of that name is enough.

## Network and upstream

- Fixed address `10.53.0.10` (compose does this). The fixture upstream uses
  the source address to attribute forwarded queries, so `dnsd` must forward
  from that address (no NAT, no proxy).
- One upstream: `10.53.0.2` port 53, **plain DNS** over UDP with TCP fallback.
  (The fixture has no DoT or DoH yet; plain upstream is the plan's opt-in.)
- No DNSSEC validation of its own (none in v1 anyway); pass the upstream's AD
  bit on.
- ACL: answer clients in `10.53.0.0/24` (the harness's queries arrive from the
  Docker gateway `10.53.0.1`).
- Rate limiting off, or above 10,000 queries per minute.

## Filtering

- Block list subscriptions, downloaded from the fixture over HTTP:
  - `http://10.53.0.2/domains.txt` (plain domains; `hosts.txt` is the same in
    hosts format)
  - `http://10.53.0.2/abp.txt` (ABP subset)
- Allow list subscription: `http://10.53.0.2/allow.txt`.
- Response mode **null** (`0.0.0.0` / `::`), block TTL 2 seconds, EDE on
  blocked answers, CNAME inspection on.
- Special domains, dotless-name and private-PTR handling, rebinding protection
  and ECS stripping at their defaults (all on).

## Local zone

```
nas.home.arpa.      A      192.168.1.10
printer.home.arpa.  A      192.168.1.20
files.home.arpa.    CNAME  nas.home.arpa.
```

with automatic PTR records for the A records.

## When `dnsd` lands

1. Put its conformance configuration in `env/dnsd/`.
2. Run `RUDDI_DNSD_IMAGE=<image> PROFILE=subject sh env/run.sh --out reports`.
3. Every `FAIL` on `dnsd` is either a `dnsd` bug or a wrong expectation;
   fix the one that is wrong. Differences from the references that are
   understood go into `known` with a reason.
