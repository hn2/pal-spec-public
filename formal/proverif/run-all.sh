#!/usr/bin/env bash
# Runs every ProVerif model in this directory and prints the RESULT lines.
# Usage: ./run-all.sh [path-to-proverif]
set -u
PV=${1:-proverif}
cd "$(dirname "$0")"
for f in pal3-handshake.pv pal3-ephemeral.pv pal3-rekey.pv pal3-resumption.pv; do
  echo "== $f"
  "$PV" "$f" | grep -E '^RESULT'
done
for f in pal3-identity-hiding-*.pv; do
  echo "== $f"
  "$PV" -lib pal3-identity-hiding "$f" | grep -E '^RESULT|Observational equivalence'
done
