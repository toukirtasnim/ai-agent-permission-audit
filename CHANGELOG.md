# Changelog

## v1.0.0 — 2026-12-20

- First release.
- Offline least-privilege audit for AI agents: CSV or JSON inventory in
  (one row per agent-tool grant), READY / NOT READY verdict out, with a
  per-agent risk score, a worst-case summary line, and an exact fix for
  every finding.
- Nine checks: irreversible-without-approval, broad-scope, no-owner,
  non-dedicated-credential, prod-delete-or-admin,
  no/past review date, secret-access, exfiltration-path (read+write+send on
  one agent), and duplicate-grant.
- `--json` for CI/dashboards, `--strict` to fail on warnings, `--today`
  to pin the review-date check. Exit codes: 0 clean, 1 findings,
  2 bad input.
- Hardened input handling: 5 MiB / 10,000-row caps, malformed CSV/JSON
  (including deeply nested JSON and huge integers) reported as one clear
  error (no traceback), recognised secret-token formats redacted from
  report fields and the inventory path, and control characters stripped
  from both.
- Worked examples: `examples/template.csv` (placeholder starting point,
  audits READY), `examples/clean.csv` (READY), `examples/risky.csv`
  (NOT READY, 12 errors / 9 warnings), `examples/agents.json`, and a
  one-command demo (`sh examples/demo.sh`).
- Python standard library only; 63-test unittest suite.
