"""Tests for audit.py — run: python3 -m unittest discover -s tests"""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import audit  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TODAY = date(2026, 12, 20)
HEADER = ("agent,owner,tool,action,scope,environment,"
          "approval_required,credential,expires_or_review_date,notes\n")
GOOD = ("bot,ops-team,crm,read,customers:eu,prod,no,dedicated,"
        "2027-06-30,\n")


def run_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = audit.main(args)
    return code, out.getvalue(), err.getvalue()


class InventoryCase(unittest.TestCase):
    def write(self, text, suffix=".csv"):
        tmp = tempfile.NamedTemporaryFile(
            "w", suffix=suffix, delete=False, encoding="utf-8")
        tmp.write(text)
        tmp.close()
        self.addCleanup(Path(tmp.name).unlink, missing_ok=True)
        return tmp.name

    def findings_for(self, body, today=TODAY):
        path = self.write(HEADER + body)
        grants = audit.load_inventory(path)
        findings, _unique = audit.audit_grants(grants, today)
        return findings

    def rules_for(self, body, today=TODAY):
        return [f.rule for f in self.findings_for(body, today)]


class TestExamples(InventoryCase):
    def test_clean_example_ready_exit_0(self):
        code, out, _ = run_cli([str(ROOT / "examples/clean.csv"),
                                "--today", "2026-12-20"])
        self.assertEqual(code, 0)
        self.assertIn("Verdict: READY", out)
        self.assertIn("0 error(s), 0 warning(s)", out)

    def test_risky_example_not_ready_exact_counts(self):
        code, out, _ = run_cli([str(ROOT / "examples/risky.csv"),
                                "--today", "2026-12-20"])
        self.assertEqual(code, 1)
        self.assertIn("Verdict: NOT READY", out)
        self.assertIn("12 error(s), 9 warning(s) across 4 agent(s)", out)
        self.assertIn("support-bot — risk 100/100", out)
        self.assertIn("billing-bot — risk 95/100", out)
        self.assertIn("deploy-bot — risk 35/100", out)
        self.assertIn("helper-bot — risk 30/100", out)
        self.assertIn("if taken over for an hour, support-bot can delete "
                      "via crm in prod (scope: *), with no human approval",
                      out)

    def test_json_example_matches_clean(self):
        code, out, _ = run_cli([str(ROOT / "examples/agents.json"),
                                "--today", "2026-12-20"])
        self.assertEqual(code, 0)
        self.assertIn("Verdict: READY", out)

    def test_risky_json_output_shape(self):
        code, out, _ = run_cli([str(ROOT / "examples/risky.csv"),
                                "--today", "2026-12-20", "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["verdict"], "NOT READY")
        self.assertEqual(payload["errors"], 12)
        self.assertEqual(payload["warnings"], 9)
        self.assertEqual(payload["grant_rows"], 8)
        self.assertEqual(payload["agents_checked"], 4)
        self.assertEqual(payload["agents"][0]["agent"], "support-bot")
        self.assertEqual(payload["agents"][0]["risk_score"], 100)
        finding = payload["agents"][0]["findings"][0]
        self.assertEqual(set(finding), {"severity", "agent", "tool",
                                        "rule", "why", "fix"})

    def test_template_example_audits_clean(self):
        code, out, _ = run_cli([str(ROOT / "examples/template.csv"),
                                "--today", "2026-12-20"])
        self.assertEqual(code, 0, out)
        self.assertIn("Verdict: READY", out)
        self.assertIn("3 grant row(s), 3 agent(s)", out)

    def test_module_invocation(self):
        proc = subprocess.run(
            [sys.executable, "-m", "audit", "examples/clean.csv",
             "--today", "2026-12-20"],
            cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Verdict: READY", proc.stdout)

    def test_help_exits_0(self):
        proc = subprocess.run([sys.executable, "audit.py", "--help"],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--strict", proc.stdout)


class TestRules(InventoryCase):
    def test_good_grant_no_findings(self):
        self.assertEqual(self.findings_for(GOOD), [])

    def test_irreversible_without_approval_each_action(self):
        for action in ("send", "delete", "spend", "admin"):
            body = (f"bot,ops,crm,{action},customers,dev,no,dedicated,"
                    f"2027-06-30,\n")
            rules = self.rules_for(body)
            self.assertIn("irreversible-without-approval", rules, action)

    def test_irreversible_with_approval_ok(self):
        body = "bot,ops,email,send,customers,prod,yes,dedicated,2027-06-30,\n"
        self.assertNotIn("irreversible-without-approval",
                         self.rules_for(body))

    def test_write_without_approval_is_not_irreversible(self):
        body = "bot,ops,crm,write,customers,prod,no,dedicated,2027-06-30,\n"
        self.assertEqual(self.findings_for(body), [])

    def test_broad_scope_tokens(self):
        for scope in ("*", "all", "everything", "ALL"):
            body = (f"bot,ops,crm,write,{scope},dev,no,dedicated,"
                    f"2027-06-30,\n")
            finding = [f for f in self.findings_for(body)
                       if f.rule == "broad-scope"]
            self.assertEqual(len(finding), 1, scope)
            self.assertEqual(finding[0].severity, "error", scope)

    def test_broad_scope_read_is_warning(self):
        body = "bot,ops,crm,read,*,dev,no,dedicated,2027-06-30,\n"
        finding = self.findings_for(body)
        self.assertEqual([(f.rule, f.severity) for f in finding],
                         [("broad-scope", "warn")])

    def test_blank_scope_write_plus_is_broad_blank_read_is_not(self):
        write = "bot,ops,crm,write,,dev,no,dedicated,2027-06-30,\n"
        read = "bot,ops,crm,read,,dev,no,dedicated,2027-06-30,\n"
        self.assertIn("broad-scope", self.rules_for(write))
        self.assertNotIn("broad-scope", self.rules_for(read))

    def test_no_owner(self):
        body = "bot,,crm,read,customers,dev,no,dedicated,2027-06-30,\n"
        self.assertEqual(self.rules_for(body), ["no-owner"])

    def test_shared_and_user_credential_write_plus(self):
        for cred in ("shared", "user"):
            body = (f"bot,ops,crm,write,customers,dev,no,{cred},"
                    f"2027-06-30,\n")
            finding = self.findings_for(body)
            self.assertEqual([(f.rule, f.severity) for f in finding],
                             [("non-dedicated-credential", "warn")], cred)

    def test_shared_credential_read_only_ok(self):
        body = "bot,ops,crm,read,customers,dev,no,shared,2027-06-30,\n"
        self.assertEqual(self.findings_for(body), [])

    def test_prod_delete_admin_severity_by_approval(self):
        no = "bot,ops,crm,delete,customers,prod,no,dedicated,2027-06-30,\n"
        yes = "bot,ops,crm,admin,customers,prod,yes,dedicated,2027-06-30,\n"
        staging = ("bot,ops,crm,delete,customers,staging,yes,dedicated,"
                   "2027-06-30,\n")
        sev = {f.rule: f.severity for f in self.findings_for(no)}
        self.assertEqual(sev["prod-delete-or-admin"], "error")
        sev = {f.rule: f.severity for f in self.findings_for(yes)}
        self.assertEqual(sev["prod-delete-or-admin"], "warn")
        self.assertNotIn("prod-delete-or-admin", self.rules_for(staging))

    def test_no_review_date(self):
        body = "bot,ops,crm,read,customers,dev,no,dedicated,,\n"
        self.assertEqual(self.rules_for(body), ["no-review-date"])

    def test_past_review_date_uses_today_override(self):
        body = "bot,ops,crm,read,customers,dev,no,dedicated,2026-12-19,\n"
        self.assertEqual(self.rules_for(body), ["review-date-past"])
        # Same row audited a year earlier is not past due.
        self.assertEqual(self.rules_for(body, today=date(2025, 12, 20)), [])

    def test_review_date_today_is_not_past(self):
        body = "bot,ops,crm,read,customers,dev,no,dedicated,2026-12-20,\n"
        self.assertEqual(self.findings_for(body), [])

    def test_secret_like_tool_and_scope(self):
        for tool, scope in (("secret-store", "prod"), ("vault", "api-keys"),
                            ("password-manager", "team"),
                            ("config", "auth-token")):
            body = (f"bot,ops,{tool},read,{scope},dev,no,dedicated,"
                    f"2027-06-30,\n")
            self.assertIn("secret-access", self.rules_for(body),
                          (tool, scope))

    def test_secret_like_write_is_error_and_monkey_is_not_secret(self):
        body = "bot,ops,vault,write,api-keys,dev,no,dedicated,2027-06-30,\n"
        sev = {f.rule: f.severity for f in self.findings_for(body)}
        self.assertEqual(sev["secret-access"], "error")
        monkey = ("bot,ops,monkey-survey,read,keyboard-layouts,dev,no,"
                  "dedicated,2027-06-30,\n")
        self.assertEqual(self.findings_for(monkey), [])

    def test_exfiltration_path(self):
        body = ("bot,ops,crm,read,customers,dev,no,dedicated,2027-06-30,\n"
                "bot,ops,crm,write,customers,dev,no,dedicated,2027-06-30,\n"
                "bot,ops,email,send,customers,dev,no,dedicated,"
                "2027-06-30,\n")
        rules = self.rules_for(body)
        self.assertIn("exfiltration-path", rules)
        sev = {f.rule: f.severity for f in self.findings_for(body)}
        self.assertEqual(sev["exfiltration-path"], "error")

    def test_exfiltration_path_approved_send_is_warning(self):
        body = ("bot,ops,crm,read,customers,dev,no,dedicated,2027-06-30,\n"
                "bot,ops,crm,write,customers,dev,no,dedicated,2027-06-30,\n"
                "bot,ops,email,send,customers,dev,yes,dedicated,"
                "2027-06-30,\n")
        finding = self.findings_for(body)
        self.assertEqual([(f.rule, f.severity) for f in finding],
                         [("exfiltration-path", "warn")])

    def test_exfiltration_needs_all_three_on_same_agent(self):
        body = ("bot-a,ops,crm,read,customers,dev,no,dedicated,"
                "2027-06-30,\n"
                "bot-a,ops,crm,write,customers,dev,no,dedicated,"
                "2027-06-30,\n"
                "bot-b,ops,email,send,customers,dev,yes,dedicated,"
                "2027-06-30,\n")
        self.assertNotIn("exfiltration-path", self.rules_for(body))

    def test_duplicate_grant_flagged_once_not_double_counted(self):
        body = ("bot,ops,payments,spend,*,prod,no,shared,,\n"
                "bot,ops,payments,spend,*,prod,no,shared,,\n"
                "bot,ops,payments,spend,*,prod,no,shared,,\n")
        rules = self.rules_for(body)
        self.assertEqual(rules.count("duplicate-grant"), 2)
        dup = [f for f in self.findings_for(body)
               if f.rule == "duplicate-grant"][0]
        self.assertIn("on the audited fields (notes and letter case "
                      "ignored)", dup.why)
        self.assertNotIn("exactly", dup.why)
        self.assertEqual(rules.count("broad-scope"), 1)
        self.assertEqual(rules.count("irreversible-without-approval"), 1)

    def test_every_finding_has_why_and_fix(self):
        path = str(ROOT / "examples/risky.csv")
        grants = audit.load_inventory(path)
        findings, _ = audit.audit_grants(grants, TODAY)
        for f in findings:
            self.assertTrue(f.why.strip(), f.rule)
            self.assertTrue(f.fix.strip(), f.rule)
            self.assertIn(f.severity, ("error", "warn"))


class TestVerdictAndExitCodes(InventoryCase):
    WARN_ONLY = "bot,,crm,read,customers,dev,no,dedicated,2027-06-30,\n"

    def test_warnings_only_ready_but_exit_1(self):
        path = self.write(HEADER + self.WARN_ONLY)
        code, out, _ = run_cli([path, "--today", "2026-12-20"])
        self.assertEqual(code, 1)
        self.assertIn("Verdict: READY", out)
        self.assertIn("fix the warnings", out)

    def test_strict_warnings_fail_verdict(self):
        path = self.write(HEADER + self.WARN_ONLY)
        code, out, _ = run_cli([path, "--today", "2026-12-20", "--strict"])
        self.assertEqual(code, 1)
        self.assertIn("Verdict: NOT READY", out)

    def test_strict_clean_still_exit_0(self):
        code, out, _ = run_cli([str(ROOT / "examples/clean.csv"),
                                "--today", "2026-12-20", "--strict"])
        self.assertEqual(code, 0)
        self.assertIn("Verdict: READY", out)

    def test_risk_score_weights_and_cap(self):
        class F:
            def __init__(self, severity):
                self.severity = severity
        self.assertEqual(audit.risk_score([]), 0)
        self.assertEqual(audit.risk_score([F("warn")]), 10)
        self.assertEqual(audit.risk_score([F("error"), F("warn")]), 35)
        self.assertEqual(audit.risk_score([F("error")] * 10), 100)


class TestBadInput(InventoryCase):
    def assert_bad(self, path, *extra):
        code, out, err = run_cli([path, *extra])
        self.assertEqual(code, 2, (out, err))
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err)
        return err

    def test_missing_file(self):
        self.assert_bad("/nonexistent/inventory.csv")

    def test_directory_as_input(self):
        self.assert_bad(str(ROOT / "examples"))

    def test_empty_file(self):
        self.assert_bad(self.write(""))

    def test_header_only_no_rows(self):
        self.assert_bad(self.write(HEADER))

    def test_missing_column(self):
        self.assert_bad(self.write("agent,tool,action\nbot,crm,read\n"))

    def test_unknown_action_environment_approval(self):
        for body in (
                "bot,ops,crm,execute,customers,dev,no,dedicated,"
                "2027-06-30,\n",
                "bot,ops,crm,read,customers,moon,no,dedicated,"
                "2027-06-30,\n",
                "bot,ops,crm,read,customers,dev,maybe,dedicated,"
                "2027-06-30,\n"):
            self.assert_bad(self.write(HEADER + body))

    def test_blank_agent_or_tool(self):
        for body in (",ops,crm,read,customers,dev,no,dedicated,"
                     "2027-06-30,\n",
                     "bot,ops,,read,customers,dev,no,dedicated,"
                     "2027-06-30,\n"):
            self.assert_bad(self.write(HEADER + body))

    def test_bad_review_date_format(self):
        for value in ("30-06-2027", "2027-13-01", "next week"):
            body = (f"bot,ops,crm,read,customers,dev,no,dedicated,"
                    f"{value},\n")
            self.assert_bad(self.write(HEADER + body))

    def test_ragged_csv_row(self):
        self.assert_bad(self.write(HEADER + "bot,ops,crm,read\n"))

    def test_malformed_json(self):
        self.assert_bad(self.write("{not json", suffix=".json"))

    def test_deeply_nested_json_is_bad_input_not_traceback(self):
        self.assert_bad(self.write("[" * 10000 + "]" * 10000,
                                   suffix=".json"))

    def test_huge_int_json_is_bad_input_not_traceback(self):
        self.assert_bad(self.write("[" + "9" * 5000 + "]",
                                   suffix=".json"))

    def test_json_wrong_shape(self):
        self.assert_bad(self.write('{"agent": "bot"}', suffix=".json"))
        self.assert_bad(self.write('[["bot"]]', suffix=".json"))
        self.assert_bad(self.write('[{"agent": "bot"}]', suffix=".json"))

    def test_json_grants_wrapper_and_bool_approval(self):
        payload = {"grants": [{
            "agent": "bot", "owner": "ops", "tool": "email",
            "action": "send", "scope": "customers", "environment": "prod",
            "approval_required": True, "credential": "dedicated",
            "expires_or_review_date": "2027-06-30"}]}
        path = self.write(json.dumps(payload), suffix=".json")
        code, out, _ = run_cli([path, "--today", "2026-12-20"])
        self.assertEqual(code, 0, out)

    def test_bad_today_flag(self):
        code, _out, err = run_cli([str(ROOT / "examples/clean.csv"),
                                   "--today", "20-12-2026"])
        self.assertEqual(code, 2)
        self.assertIn("--today", err)

    def test_oversized_field_rejected(self):
        body = ("bot,ops,crm,read," + "x" * 501 +
                ",dev,no,dedicated,2027-06-30,\n")
        self.assert_bad(self.write(HEADER + body))

    def test_too_many_rows_rejected(self):
        body = GOOD * (audit.MAX_ROWS + 1)
        err = self.assert_bad(self.write(HEADER + body))
        self.assertIn("rows", err)


class TestDocumentedLeniencies(InventoryCase):
    def test_case_aliases_and_extra_column(self):
        # Headers/values are case-insensitive, `stage` aliases staging,
        # approval accepts y, and extra CSV columns are ignored.
        text = ("Agent,OWNER,Tool,ACTION,Scope,Environment,"
                "Approval_Required,Credential,Expires_Or_Review_Date,"
                "Notes,team\n"
                "bot,ops,email,SEND,customers,stage,Y,Dedicated,"
                "2027-06-30,,growth\n")
        code, out, err = run_cli([self.write(text),
                                  "--today", "2026-12-20"])
        self.assertEqual(code, 0, out + err)
        self.assertIn("Verdict: READY", out)


class TestRedaction(InventoryCase):
    # Assembled at runtime so secret scanners do not flag this fake.
    SECRET = "sk-" + "live-1234567890abcdef"

    def test_secret_in_credential_column_never_echoed(self):
        body = (f"bot,ops,crm,read,customers,dev,no,{self.SECRET},"
                f"2027-06-30,\n")
        path = self.write(HEADER + body)
        code, out, err = run_cli([path])
        self.assertEqual(code, 2)
        self.assertNotIn(self.SECRET, out + err)
        self.assertIn("never the secret itself", err)

    def test_secret_in_scope_redacted_in_report_and_json(self):
        body = (f"bot,ops,vault,read,token={self.SECRET},dev,no,"
                f"dedicated,2027-06-30,\n")
        path = self.write(HEADER + body)
        for extra in ([], ["--json"]):
            code, out, err = run_cli([path, "--today", "2026-12-20",
                                      *extra])
            self.assertEqual(code, 1)
            self.assertNotIn(self.SECRET, out + err)
            self.assertIn("[redacted]", out)

    def test_redact_patterns(self):
        self.assertEqual(audit.redact("key is " + "ghp_" +
                                      "1234567890abcd ok"),
                         "key is [redacted] ok")
        self.assertEqual(audit.redact("plain scope customers:eu"),
                         "plain scope customers:eu")

    def assert_format_redacted(self, secret, *also_absent):
        """Secret sits in scope, which the worst-case line echoes, so
        both the text and JSON reports must show [redacted] instead."""
        grant = {"agent": "bot", "owner": "ops", "tool": "vault",
                 "action": "delete", "scope": secret,
                 "environment": "prod", "approval_required": "yes",
                 "credential": "dedicated",
                 "expires_or_review_date": "2027-06-30"}
        path = self.write(json.dumps([grant]), suffix=".json")
        for extra in ([], ["--json"]):
            code, out, err = run_cli([path, "--today", "2026-12-20",
                                      *extra])
            self.assertEqual(code, 1, out + err)
            self.assertNotIn(secret, out + err)
            for fragment in also_absent:
                self.assertNotIn(fragment, out + err)
            self.assertIn("[redacted]", out)

    # Fake secrets below are assembled at runtime so secret scanners
    # do not flag the test fixtures.
    def test_jwt_redacted_in_text_and_json(self):
        jwt = ("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "."
               + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "."
               + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV")
        self.assert_format_redacted(jwt, jwt.split(".")[2])

    def test_github_pat_redacted_in_text_and_json(self):
        pat = "github_" + "pat_11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ"
        self.assert_format_redacted(pat)

    def test_google_api_key_redacted_in_text_and_json(self):
        key = "AI" + "zaSyA1234567890abcdefghijklmnopqrstu"
        self.assert_format_redacted(key)

    def test_slack_webhook_redacted_in_text_and_json(self):
        hook = ("https://hooks." + "slack.com/services/T00000000/"
                "B00000000/XXXXXXXXXXXXXXXXXXXXXXXX")
        self.assert_format_redacted(hook, "T00000000/B00000000")

    def test_database_url_password_redacted_in_text_and_json(self):
        url = "postgres://agent:" + "hunter2secret" + "@db.example.com/prod"
        self.assert_format_redacted(url, "hunter2secret")

    def test_password_only_url_redacted_in_text_and_json(self):
        for url in ("redis://:" + "hunter2secret" + "@cache:6379/0",
                    "amqp://:" + "hunter2secret" + "@mq/vh",
                    "postgres://:" + "hunter2secret" + "@db/prod"):
            self.assert_format_redacted(url, "hunter2secret")

    def test_basic_auth_redacted_in_text_and_json(self):
        basic = "Basic " + "dXNlcjpwYXNzd29yZA=="
        self.assert_format_redacted(basic, "dXNlcjpwYXNzd29yZA==")

    def test_private_key_block_redacted_in_text_and_json(self):
        block = ("-----BEGIN " + "PRIVATE KEY-----\n"
                 "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"
                 "-----END " + "PRIVATE KEY-----")
        self.assert_format_redacted(block, "MIIEvQIBADANBgkqhkiG")

    def test_control_chars_stripped_from_report_and_json(self):
        grant = {"agent": "evil\x1b[31m\nFAKE LINE", "owner": "",
                 "tool": "crm", "action": "read", "scope": "customers",
                 "environment": "dev", "approval_required": "no",
                 "credential": "dedicated",
                 "expires_or_review_date": "2027-06-30"}
        path = self.write(json.dumps([grant]), suffix=".json")
        for extra in ([], ["--json"]):
            code, out, err = run_cli([path, "--today", "2026-12-20",
                                      *extra])
            self.assertEqual(code, 1)
            self.assertNotIn("\x1b", out + err)
            self.assertNotIn("\nFAKE LINE", out + err)

    def test_token_in_inventory_filename_redacted(self):
        token = "sk-" + "live-1234567890abcdef"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / (token + ".csv")
            path.write_text(HEADER + GOOD, encoding="utf-8")
            for extra in ([], ["--json"]):
                code, out, err = run_cli([str(path),
                                          "--today", "2026-12-20",
                                          *extra])
                self.assertEqual(code, 0, out + err)
                self.assertNotIn(token, out + err)
                self.assertIn("[redacted].csv", out)
            # Bad-input errors name the file too; same redaction.
            path.write_text("agent,tool\nbot,crm\n", encoding="utf-8")
            code, out, err = run_cli([str(path)])
            self.assertEqual(code, 2)
            self.assertNotIn(token, out + err)
            self.assertIn("[redacted].csv", err)


if __name__ == "__main__":
    unittest.main()
