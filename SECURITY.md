<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Security

This repository is test tooling. It never runs on a RuDDI device and is not
part of a RuDDI image.

- The environment binds every port to `127.0.0.1`, and the containers sit on
  their own Docker network with no upstream except the fixture. Do not publish
  those ports on other addresses: the fixture's control port has no
  authentication.
- The fixture's containers run read-only, as an unprivileged user, with all
  capabilities dropped. dnsmasq needs `NET_ADMIN` for its own start-up.

Security problems in RuDDI itself, including ones this suite finds, belong
with the ruddi-core and ruddi-os maintainers; report them privately rather
than in a public issue.
