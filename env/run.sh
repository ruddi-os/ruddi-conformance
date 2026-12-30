#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Bring the environment up, clear the reference servers' caches, wait until
# everything answers, then run the harness. Arguments go to `ruddi-conformance run`.
#
#   sh env/run.sh                       # all query sets, text report
#   sh env/run.sh --case blocking/      # one set
#   RUDDI_DNSD_IMAGE=... PROFILE=subject sh env/run.sh --out reports
#
# Caches matter: a reference that cached a listed name through a CNAME answer
# keeps answering it from cache in the next run. Restarting gives every run the
# same starting state.
set -eu
cd "$(dirname "$0")/.."
compose="docker compose -f env/compose.yaml"
if [ -n "${PROFILE:-}" ]; then
  compose="$compose --profile $PROFILE"
fi
$compose up -d --build
$compose restart unbound dnsmasq
if [ -n "${PROFILE:-}" ]; then
  $compose restart dnsd
fi
cargo build --locked --release -p ruddi-conformance
./target/release/ruddi-conformance probe --targets targets/local.toml --wait 60 || true
exec ./target/release/ruddi-conformance run --targets targets/local.toml "$@"
