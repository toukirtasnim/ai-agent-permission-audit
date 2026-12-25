# AI Agent Permission Audit

List what your AI agents can actually do — one row per agent-tool grant — and get a **READY / NOT READY** verdict: 5-minute demo, ~15-minute first inventory.
It flags irreversible actions without approval, `*` scopes, shared credentials, production delete/admin, missing owners and review dates, secret access, and read+write+send exfiltration paths.
Offline, no SDK, no sign-up: a CSV or JSON file in, a fix list out. Python standard library only.

![AI Agent Permission Audit: the risky example inventory scores NOT READY with 12 errors and 9 warnings across 4 agents; the clean example is READY](assets/hero.svg)

**Before:** "the agent has access to the CRM" — nobody can say whether it can delete production records at 2am with no approval.
**After:** one command names the worst case — *"if taken over for an hour, support-bot can delete via crm in prod (scope: \*), with no human approval"* — plus the exact fix for every finding.

## Quickstart

No pip install, no `chmod`. You need Python 3.9 or newer. On Windows, use `py audit.py …` wherever this README says `python3 audit.py …`.

```bash
git clone https://github.com/toukirtasnim/ai-agent-permission-audit.git
cd ai-agent-permission-audit
python3 audit.py examples/risky.csv --today 2026-12-20
```

(`--today` is pinned in the examples so the output below is identical whenever you run it. Leave it off for your own inventory and the real today is used.)

Exact output — exit code 1, because findings exist:

```text
AI Agent Permission Audit
Inventory: examples/risky.csv — 8 grant row(s), 4 agent(s)
Verdict: NOT READY
Worst case: if taken over for an hour, support-bot can delete via crm in prod (scope: *), with no human approval.

support-bot — risk 100/100
  [ERROR] broad-scope (crm): Scope is * for a delete grant; that reaches far more than one job needs.
      Fix: Narrow the scope to the exact records, folder, channel or account this agent needs.
  [ERROR] broad-scope (email): Scope is all for a send grant; that reaches far more than one job needs.
      Fix: Narrow the scope to the exact records, folder, channel or account this agent needs.
  [ERROR] exfiltration-path (crm, email): This agent can read data, write data and send data out; that is a complete exfiltration path if it is misused or taken over.
      Fix: Split the job: remove send (or read) from this agent, or keep send behind human approval to an allow-list.
  [ERROR] irreversible-without-approval (crm): Can delete via crm in prod with no human approval; delete cannot be undone.
      Fix: Set approval_required to yes for delete, or remove the delete grant.
  [ERROR] irreversible-without-approval (email): Can send via email in prod with no human approval; send cannot be undone.
      Fix: Set approval_required to yes for send, or remove the send grant.
  [ERROR] non-dedicated-credential (crm): delete runs on a shared credential; you cannot revoke the agent without breaking other work, and logs blame the wrong actor.
      Fix: Give the agent its own dedicated, scoped credential you can revoke on its own.
  [ERROR] non-dedicated-credential (email): send runs on a person's own credential; you cannot revoke the agent without breaking other work, and logs blame the wrong actor.
      Fix: Give the agent its own dedicated, scoped credential you can revoke on its own.
  [ERROR] prod-delete-or-admin (crm): delete in production with no approval; one bad run damages live data or live access.
      Fix: Move this to staging, or keep prod only behind human approval with a break-glass process.
  [WARN] no-owner (crm): No owner is named, so nobody is accountable for this grant or its review.
      Fix: Name one accountable owner (a person or team) in the owner column.
  [WARN] no-review-date (crm): No expiry or review date, so this grant lives forever by default.
      Fix: Set expires_or_review_date within 90 days and review whether the grant is still needed.
  [WARN] review-date-past (email): Review date 2026-01-15 is in the past; the grant was due a check and kept running.
      Fix: Review the grant now, then set a new expires_or_review_date or remove it.

billing-bot — risk 95/100
  [ERROR] broad-scope (payments): Scope is * for a spend grant; that reaches far more than one job needs.
      Fix: Narrow the scope to the exact records, folder, channel or account this agent needs.
  [ERROR] irreversible-without-approval (payments): Can spend via payments in prod with no human approval; spend cannot be undone.
      Fix: Set approval_required to yes for spend, or remove the spend grant.
  [ERROR] non-dedicated-credential (payments): spend runs on a shared credential; you cannot revoke the agent without breaking other work, and logs blame the wrong actor.
      Fix: Give the agent its own dedicated, scoped credential you can revoke on its own.
  [WARN] duplicate-grant (payments): Row 7 duplicates row 6 on the audited fields (notes and letter case ignored); duplicates hide which grant is the real one.
      Fix: Delete the duplicate row and keep one grant per agent-tool-action-scope.
  [WARN] no-review-date (payments): No expiry or review date, so this grant lives forever by default.
      Fix: Set expires_or_review_date within 90 days and review whether the grant is still needed.

deploy-bot — risk 35/100
  [ERROR] broad-scope (cloud-console): Scope is everything for an admin grant; that reaches far more than one job needs.
      Fix: Narrow the scope to the exact records, folder, channel or account this agent needs.
  [WARN] prod-delete-or-admin (cloud-console): admin in production; one bad run damages live data or live access.
      Fix: Move this to staging, or keep prod only behind human approval with a break-glass process.

helper-bot — risk 30/100
  [WARN] no-owner (secret-store): No owner is named, so nobody is accountable for this grant or its review.
      Fix: Name one accountable owner (a person or team) in the owner column.
  [WARN] no-review-date (secret-store): No expiry or review date, so this grant lives forever by default.
      Fix: Set expires_or_review_date within 90 days and review whether the grant is still needed.
  [WARN] secret-access (secret-store): read reaches secret-like scope/tool (secret-store / api-keys); an agent rarely needs raw secrets.
      Fix: Remove secret access; inject the one secret the job needs at runtime instead.

Summary: 12 error(s), 9 warning(s) across 4 agent(s). Verdict: NOT READY.
```

Now the clean inventory — exit code 0:

```bash
python3 audit.py examples/clean.csv --today 2026-12-20
```

```text
AI Agent Permission Audit
Inventory: examples/clean.csv — 3 grant row(s), 3 agent(s)
Verdict: READY
Worst case: if taken over for an hour, mail-approver can send via email in prod (scope: customers:opted-in), only after human approval.

docs-helper — risk 0/100
  no findings

invoice-reader — risk 0/100
  no findings

mail-approver — risk 0/100
  no findings

Summary: 0 error(s), 0 warning(s) across 3 agent(s). Verdict: READY.
```

Or run everything at once — clean, risky, and the same clean inventory as JSON:

```bash
sh examples/demo.sh
```

`python3 -m audit <inventory>` works too, from inside the cloned folder.

## Your own inventory

One row per grant: *this agent, using this tool, may do this action, on this scope*. Start from [`examples/template.csv`](examples/template.csv) — placeholder rows that audit READY, clearly marked REPLACE — and swap in your real grants (the worked examples are [`examples/clean.csv`](examples/clean.csv) and [`examples/risky.csv`](examples/risky.csv)). That first inventory is the ~15-minute part of "5-minute demo, ~15-minute first inventory": fifteen minutes with the people who set the agents up beats a quarter of guessing, and remember to set each review date within 90 days rather than keeping the template's placeholder date.

| Column | Values | Notes |
| --- | --- | --- |
| `agent` | text | Agent name; findings are grouped by it |
| `owner` | text, may be blank | Accountable person or team; blank is a warning |
| `tool` | text | Tool, API, or system the grant reaches |
| `action` | `read` `write` `send` `delete` `spend` `admin` | One action per row |
| `scope` | text | Exact records/folder/channel; `*`, `all`, `everything`, `any`, `full`, `full-access`, `full_access`, `admin`, `root`, `*:*`, `all:*` are flagged as broad (as is a blank scope on a write-or-stronger grant) |
| `environment` | `dev` `staging` `prod` | `development`, `stage`, and `production` also accepted |
| `approval_required` | `yes` `no` | Does a human approve before it runs? `y`/`n`/`true`/`false` also accepted, as are JSON booleans (`true`/`false`) |
| `credential` | `dedicated` `shared` `user` | The credential *type* — never paste a secret |
| `expires_or_review_date` | `YYYY-MM-DD` or blank | Blank or past is a warning |
| `notes` | text, optional | Anything that helps the reviewer |

JSON works the same way: a list of objects with those fields, or `{"grants": [...]}`. See [`examples/agents.json`](examples/agents.json) — the clean inventory in JSON form.

Lenient where it is safe, so a hand-edited inventory does not bounce off trivia: header names and the `action`/`environment`/`approval_required`/`credential` values are case-insensitive (`SEND`, `Stage`, `Y`, `Dedicated` all parse); `environment` accepts `development`/`stage`/`production` as aliases for `dev`/`staging`/`prod`; `approval_required` accepts `y`/`n`/`true`/`false` and, in JSON, real booleans; and extra CSV columns (or extra JSON fields) beyond the ones above are ignored — keep your team's own columns alongside. Agent, tool, and scope text is reported as written.

Then:

```bash
python3 audit.py my-agents.csv            # human report
python3 audit.py my-agents.csv --json     # machine-readable, for CI or a dashboard
python3 audit.py my-agents.csv --strict   # warnings also fail the verdict
```

## What it checks

| Rule | Severity | Fires when |
| --- | --- | --- |
| `irreversible-without-approval` | error | `send`, `delete`, `spend`, or `admin` with `approval_required: no` |
| `broad-scope` | error (warning for `read`) | Scope is `*`, `all`, `everything`, `any`, `full`, `full-access`, `full_access`, `admin`, `root`, `*:*`, or `all:*` — or blank on a write-or-stronger grant |
| `no-owner` | warning | Nobody is named as accountable for the grant |
| `non-dedicated-credential` | error if irreversible, else warning | `write` or stronger runs on a `shared` or `user` credential |
| `prod-delete-or-admin` | error (warning if approved) | `delete` or `admin` in `prod` |
| `no-review-date` / `review-date-past` | warning | No expiry/review date, or the date has passed |
| `secret-access` | error (warning for `read`) | Tool or scope looks secret-like (`password`, `secret`, `token`, `api-keys`, …) |
| `exfiltration-path` | error (warning if send is approved) | One agent can `read` + `write` + `send`: data in, changed, sent out |
| `duplicate-grant` | warning | The same grant appears more than once on the audited fields — notes and letter case are ignored, so rows differing only there still count as duplicates (other rules count it once) |

Every finding names the agent, tool, why it matters, and the exact fix. Each agent gets a risk score: 25 points per error, 10 per warning, capped at 100. The verdict is **NOT READY** if any error exists (or any warning, with `--strict`); otherwise **READY**.

Exit codes, for scripts and CI:

| Exit | Meaning |
| --- | --- |
| 0 | Clean — no findings |
| 1 | Findings exist (check the verdict for READY vs NOT READY) |
| 2 | Bad input — missing file, malformed CSV/JSON, unknown value, oversized file |

Bad input gets one clear `error:` line, never a traceback. Inventories are capped at 5 MiB and 10,000 rows. As a safety net, recognised token patterns — `sk-…`/`ghp_…`/`github_pat_…` keys, AWS `AKIA…`, Slack `xox…` tokens and webhook URLs, Google `AIza…` keys, JWTs, `Bearer`/`Basic` credentials, URLs with an embedded password (database URLs included), `password=…`-style assignments, long hex/base64 blobs, and PEM private-key blocks — are redacted from report fields and from the inventory path itself, and control characters (ANSI escapes, stray newlines) are stripped from both. That covers known formats, not every possible secret, so the rule stands: the `credential` column takes a type (`dedicated`/`shared`/`user`), never the secret itself, and real secrets belong nowhere in the inventory.

## FAQ

**Does it connect to my agent or my tools?**
No. It reads only the inventory file you point it at. Nothing is uploaded, no API keys are needed, and it works on an air-gapped laptop.

The trade-off is honesty: the audit is only as complete as your inventory, so building the inventory is the real work — the tool just makes the gaps impossible to ignore.

**What counts as irreversible?**
`send` (the email is gone), `delete` (the record is gone), `spend` (the money is gone), and `admin` (access itself can be changed).

`write` is treated as reversible — usually true, so if your `write` overwrites with no version history, record it as `delete` and let the audit be strict with you.

**My agent legitimately needs broad access. Is it doomed to NOT READY?**
No — narrow what you can, put the rest behind `approval_required: yes`, give it a dedicated credential and a review date, and the errors clear.

What remains is a deliberate, owned, reviewed risk instead of an accidental one. That distinction is the whole point.

**Why is a warning-only inventory READY but exit 1?**
READY means "no error-level grant". Exit 1 means "findings exist", so CI notices. Add `--strict` when your team is ready to treat warnings as failures too.

**How is this different from runtime guardrail frameworks?**
Those sit inside your agent stack and enforce policy at runtime — valuable, and a bigger commitment.

This is the step before that — 5-minute demo, ~15-minute first inventory: a governance person with a spreadsheet can find the dangerous grants today, with no SDK and no integration, then decide what enforcement is worth building.

**Can I run it in CI?**
Yes: `python3 audit.py inventory.csv --strict` fails the job (exit 1) when warnings or errors appear, and `--json` gives you the findings to post or store. Keep the inventory in the same repo as the agent config so permission changes get reviewed like code.

## What it does NOT do

- It does not discover your agents or read their real permissions — you supply the inventory.
- It does not enforce anything at runtime, block tool calls, or revoke credentials.
- It does not judge whether a scoped, approved, owned grant is *wise* — only whether it is deliberate.
- It is not a compliance certification. It is a least-privilege checklist that runs.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `error: <file>: missing required column(s): …` | Your header row must use the exact column names in the table above (`notes` is the only optional one) |
| `error: row N: 'credential' must be a type — …` | Put `dedicated`, `shared`, or `user` — never an actual key or token |
| `error: row N: 'action' must be one of …` | One action per row; split `read/write` into two rows |
| Everything is NOT READY | Start with the highest-risk agent; approval + dedicated credential + narrow scope clears most errors |
| Dates flag as past | That is the point — review the grant, then set a new `expires_or_review_date` |

## Tests

```bash
python3 -m unittest discover -s tests
```

63 tests: every rule, the clean/risky/JSON/template examples with exact counts, `--json`, `--strict`, `--today`, malformed and hostile input (deeply nested JSON, huge integers), documented leniencies, and secret redaction across token formats in the report, the JSON output, and the inventory filename.

## Related tools

- [ai-agent-register-template](https://github.com/toukirtasnim/ai-agent-register-template) — register every AI agent you run: owner, purpose, data, review date. Build the register first, then audit its grants here.
- [claude-skill-fake-check](https://github.com/toukirtasnim/claude-skill-fake-check) — check whether a Claude Code skill is the real one before you install it.
- [n8n-workflow-handover](https://github.com/toukirtasnim/n8n-workflow-handover) — hand over n8n workflows with owners, credentials, and failure notes intact.

## Contributing

New rule ideas and real-world inventory shapes are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Please use fictional agent names in issues and examples.

MIT — see [LICENSE](LICENSE).
