#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Turn the fixture lists into local-zone lines: each listed name (and every
# name below it) answers 0.0.0.0 / ::. Names on the allowlist are left out.
set -eu
mkdir -p /run/conformance
{
  grep -v -e '^#' -e '^[[:space:]]*$' /lists/domains.txt | while read -r name; do
    if ! grep -qx "$name" /lists/allow.txt; then
      echo "local-zone: \"$name.\" always_null"
    fi
  done
} > /run/conformance/blocklist.conf
unbound-checkconf /etc/unbound/conformance.conf
exec unbound -d -c /etc/unbound/conformance.conf
