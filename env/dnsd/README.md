<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# dnsd conformance configuration

This directory is mounted read-only at `/etc/ruddi` in the `dnsd` container
(`docker compose --profile subject`). It stays empty until ruddi-core ships
`dnsd`; [../../docs/dnsd-contract.md](../../docs/dnsd-contract.md) lists what
the configuration must set.
