# Contributing

Thanks for helping make agent permissions harder to get wrong.

## Running the tests

No dependencies and no install step. You need Python 3.9 or newer:

```bash
python3 -m unittest discover -s tests
sh examples/demo.sh
```

All tests must pass, and the demo must exit 0.

## Adding or changing a rule

Rules live in `audit_grants` in [`audit.py`](audit.py). A new rule needs:

1. A finding with severity (`error`/`warn`), agent, tool, a one-sentence
   *why*, and an *exact fix* a non-specialist can apply.
2. Tests in `tests/test_audit.py`: one where it fires, one where a
   similar-but-safe grant does not.
3. A row in the README rules table, and updated example counts if the
   shipped examples change (the tests assert exact counts on purpose).
4. A CHANGELOG entry.

Severity guide: `error` means "this grant can hurt you before a human
notices"; `warn` means "this grant is unowned, unreviewed, or wider than
it should be". When in doubt, warn — a tool that cries error on safe
setups gets ignored, and an ignored audit protects nobody.

## Reporting a wrong verdict

Open a bug report with the smallest inventory that reproduces it.
**Use fictional agent, tool, and owner names** — never paste a real
inventory, and never paste a credential value (the audit redacts
recognised token formats from its reports, but your issue tracker is
not the place to test that).
