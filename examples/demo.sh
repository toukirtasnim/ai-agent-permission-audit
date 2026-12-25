#!/bin/sh
# One-command demo: proves the audit on the shipped examples.
# --today is pinned so the output is identical whenever you run it.
set -u
cd "$(dirname "$0")/.." || exit 1

fail=0

echo "== Clean inventory (expect READY, exit 0) =="
python3 audit.py examples/clean.csv --today 2026-12-20
code=$?
echo "exit code: $code"
[ "$code" -eq 0 ] || fail=1
echo

echo "== Risky inventory (expect NOT READY, exit 1) =="
python3 audit.py examples/risky.csv --today 2026-12-20
code=$?
echo "exit code: $code"
[ "$code" -eq 1 ] || fail=1
echo

echo "== Same clean inventory as JSON (expect READY, exit 0) =="
python3 audit.py examples/agents.json --today 2026-12-20
code=$?
echo "exit code: $code"
[ "$code" -eq 0 ] || fail=1

exit "$fail"
