#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Turn the fixture lists into address= lines: each listed name (and every name
# below it) answers 0.0.0.0 / ::. Names on the allowlist are left out.
set -eu
mkdir -p /run/conformance
{
  grep -v -e '^#' -e '^[[:space:]]*$' /lists/domains.txt | while read -r name; do
    if ! grep -qx "$name" /lists/allow.txt; then
      echo "address=/$name/0.0.0.0"
      echo "address=/$name/::"
    fi
  done
} > /run/conformance/blocklist.conf
dnsmasq --test -C /etc/dnsmasq-conformance.conf
exec dnsmasq -k -C /etc/dnsmasq-conformance.conf --log-facility=-
