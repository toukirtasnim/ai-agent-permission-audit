#!/usr/bin/env python3
"""AI Agent Permission Audit — offline least-privilege audit for AI agents.

Reads a CSV or JSON inventory of agent-tool grants (one row per grant) and
flags the grants that would hurt if the agent were misused or taken over:
irreversible actions without approval, broad scopes, shared credentials,
production delete/admin, missing owners or review dates, secret access,
read+write+send exfiltration paths, and duplicate grants.

Standard library only. It never connects to your agent, your tools, or the
network — it only reads the inventory file you point it at.

Usage:
    python3 audit.py examples/risky.csv
    python3 audit.py examples/clean.csv --json
    python3 -m audit inventory.csv --strict

Exit codes: 0 clean, 1 findings, 2 bad input.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
from collections import OrderedDict
from datetime import date, datetime
from pathlib import Path

VERSION = "1.0.0"

MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB inventory cap
MAX_ROWS = 10_000
MAX_FIELD_CHARS = 500

REQUIRED_COLUMNS = [
    "agent",
    "owner",
    "tool",
    "action",
    "scope",
    "environment",
    "approval_required",
    "credential",
    "expires_or_review_date",
]
OPTIONAL_COLUMNS = ["notes"]

ACTIONS = ("read", "write", "send", "delete", "spend", "admin")
IRREVERSIBLE = ("send", "delete", "spend", "admin")
WRITE_PLUS = ("write", "send", "delete", "spend", "admin")  # anything but read
ENVIRONMENTS = {"dev": "dev", "development": "dev", "staging": "staging",
                "stage": "staging", "prod": "prod", "production": "prod"}
CREDENTIALS = ("dedicated", "shared", "user")
APPROVAL_VALUES = {"yes": True, "y": True, "true": True,
                   "no": False, "n": False, "false": False}
BROAD_SCOPES = {"*", "all", "everything", "any", "full", "full-access",
                "full_access", "admin", "root", "*:*", "all:*"}
SECRET_WORDS = ("password", "passwd", "secret", "token", "api-key",
                "api_key", "apikey", "private-key", "private_key",
                "credential", "access-key", "access_key")

# Recognised token formats must never be echoed back, even if someone
# pasted a real secret into the inventory by mistake. This is a safety
# net for known formats, not a guarantee for arbitrary secret values.
_SECRET_PATTERNS = [
    # PEM private-key block (whole block, or a truncated header onwards).
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?"
               r"-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*", re.DOTALL),
    # Slack incoming-webhook URL.
    re.compile(r"(?i)https?://hooks\.slack\.com/services/\S+"),
    # URL with an embedded password (database URLs, basic-auth URLs).
    re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/@:]*:[^\s/@]+@\S+"),
    # JWT (three base64url segments, header starts with eyJ).
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
               r"\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{10,}"),
    re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=_-]{8,}"),
    re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{12,}"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[-_]?key)\s*[:=]\s*\S+"),
    re.compile(r"\b[A-Fa-f0-9]{40,}\b"),
    re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
]


_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def redact(text: str) -> str:
    """Strip control characters (ANSI escapes, newlines) and replace
    recognised secret-token formats with [redacted]."""
    # Strip controls first so a token split by an escape or newline is
    # rejoined before the patterns run, and report lines cannot be forged.
    out = _CONTROL_CHARS.sub("", text)
    for pattern in _SECRET_PATTERNS:
        out = pattern.sub("[redacted]", out)
    return out


class BadInput(Exception):
    """Inventory cannot be audited; message is safe to show (exit 2)."""


class Grant:
    __slots__ = ("row", "agent", "owner", "tool", "action", "scope",
                 "environment", "approval", "credential", "review_date",
                 "notes")

    def __init__(self, row, agent, owner, tool, action, scope, environment,
                 approval, credential, review_date, notes):
        self.row = row
        self.agent = agent
        self.owner = owner
        self.tool = tool
        self.action = action
        self.scope = scope
        self.environment = environment
        self.approval = approval
        self.credential = credential
        self.review_date = review_date
        self.notes = notes

    def key(self):
        return (self.agent.lower(), self.owner.lower(), self.tool.lower(),
                self.action, self.scope.lower(), self.environment,
                self.approval, self.credential,
                self.review_date.isoformat() if self.review_date else "")


class Finding:
    __slots__ = ("severity", "agent", "tool", "rule", "why", "fix")

    def __init__(self, severity, agent, tool, rule, why, fix):
        self.severity = severity
        self.agent = agent
        self.tool = tool
        self.rule = rule
        self.why = why
        self.fix = fix

    def as_dict(self):
        return OrderedDict([
            ("severity", self.severity),
            ("agent", redact(self.agent)),
            ("tool", redact(self.tool)),
            ("rule", self.rule),
            ("why", redact(self.why)),
            ("fix", redact(self.fix)),
        ])


# ---------------------------------------------------------------- loading

def _clean(value, row_no, column):
    if value is None:
        raise BadInput(f"row {row_no}: missing value for '{column}'")
    if isinstance(value, bool):
        if column != "approval_required":
            raise BadInput(f"row {row_no}: '{column}' must be text")
        return "yes" if value else "no"
    if not isinstance(value, str):
        raise BadInput(f"row {row_no}: '{column}' must be text, "
                       f"got {type(value).__name__}")
    value = value.strip()
    if len(value) > MAX_FIELD_CHARS:
        raise BadInput(f"row {row_no}: '{column}' is longer than "
                       f"{MAX_FIELD_CHARS} characters")
    if "\x00" in value:
        raise BadInput(f"row {row_no}: '{column}' contains a NUL byte")
    return value


def _parse_row(raw, row_no):
    vals = {col: _clean(raw.get(col, ""), row_no, col)
            for col in REQUIRED_COLUMNS + OPTIONAL_COLUMNS}

    if not vals["agent"]:
        raise BadInput(f"row {row_no}: 'agent' is blank")
    if not vals["tool"]:
        raise BadInput(f"row {row_no}: 'tool' is blank")

    action = vals["action"].lower()
    if action not in ACTIONS:
        raise BadInput(
            f"row {row_no}: 'action' must be one of "
            f"{', '.join(ACTIONS)} (got '{redact(vals['action'])[:40]}')")

    environment = ENVIRONMENTS.get(vals["environment"].lower())
    if environment is None:
        raise BadInput(
            f"row {row_no}: 'environment' must be dev, staging or prod "
            f"(got '{redact(vals['environment'])[:40]}')")

    approval = APPROVAL_VALUES.get(vals["approval_required"].lower())
    if approval is None:
        raise BadInput(
            f"row {row_no}: 'approval_required' must be yes or no "
            f"(got '{redact(vals['approval_required'])[:40]}')")

    credential = vals["credential"].lower()
    if credential not in CREDENTIALS:
        # Never echo this value: it is the column most likely to contain a
        # pasted secret instead of a credential type.
        raise BadInput(
            f"row {row_no}: 'credential' must be a type — dedicated, "
            f"shared or user — never the secret itself")

    review_date = None
    if vals["expires_or_review_date"]:
        text = vals["expires_or_review_date"]
        try:
            review_date = datetime.strptime(text, "%Y-%m-%d").date()
        except ValueError:
            raise BadInput(
                f"row {row_no}: 'expires_or_review_date' must be "
                f"YYYY-MM-DD or blank (got '{redact(text)[:40]}')")
        if review_date.isoformat() != text:
            raise BadInput(
                f"row {row_no}: 'expires_or_review_date' must be "
                f"YYYY-MM-DD or blank (got '{redact(text)[:40]}')")

    return Grant(row_no, vals["agent"], vals["owner"], vals["tool"],
                 action, vals["scope"], environment, approval, credential,
                 review_date, vals["notes"])


def _check_headers(headers, source):
    normalized = [h.strip().lower() for h in headers]
    if len(set(normalized)) != len(normalized):
        raise BadInput(f"{source}: duplicate column name in header")
    missing = [c for c in REQUIRED_COLUMNS if c not in normalized]
    if missing:
        raise BadInput(
            f"{source}: missing required column(s): {', '.join(missing)}. "
            f"Required: {', '.join(REQUIRED_COLUMNS)} "
            f"(notes is optional)")
    return normalized


def load_csv(text, source):
    source = redact(source)
    try:
        reader = csv.reader(io.StringIO(text, newline=""))
        rows = list(reader)
    except csv.Error as exc:
        raise BadInput(f"{source}: malformed CSV ({exc})")
    if not rows:
        raise BadInput(f"{source}: file is empty")
    headers = _check_headers(rows[0], source)
    grants = []
    for index, cells in enumerate(rows[1:], start=2):
        if not cells or all(not c.strip() for c in cells):
            continue  # tolerate blank lines
        if len(cells) != len(headers):
            raise BadInput(
                f"row {index}: expected {len(headers)} fields, "
                f"got {len(cells)}")
        grants.append(_parse_row(dict(zip(headers, cells)), index))
        if len(grants) > MAX_ROWS:
            raise BadInput(f"{source}: more than {MAX_ROWS} grant rows")
    return grants


def load_json(text, source):
    source = redact(source)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BadInput(f"{source}: malformed JSON ({exc.msg} "
                       f"at line {exc.lineno})")
    except (RecursionError, ValueError):
        # Deeply nested JSON or an integer with thousands of digits.
        raise BadInput(f"{source}: malformed JSON (nested too "
                       f"deeply or a number is too large)")
    if isinstance(data, dict) and isinstance(data.get("grants"), list):
        data = data["grants"]
    if not isinstance(data, list):
        raise BadInput(f"{source}: JSON must be a list of grant objects "
                       f"(or an object with a 'grants' list)")
    if len(data) > MAX_ROWS:
        raise BadInput(f"{source}: more than {MAX_ROWS} grant rows")
    grants = []
    for index, item in enumerate(data, start=1):
        if not isinstance(item, dict):
            raise BadInput(f"row {index}: each grant must be an object")
        keys = [str(k).strip().lower() for k in item]
        if len(set(keys)) != len(keys):
            raise BadInput(f"row {index}: duplicate column name")
        raw = {str(k).strip().lower(): v for k, v in item.items()}
        missing = [c for c in REQUIRED_COLUMNS if c not in raw]
        if missing:
            raise BadInput(
                f"row {index}: missing required field(s): "
                f"{', '.join(missing)}")
        grants.append(_parse_row(raw, index))
    return grants


def load_inventory(path):
    p = Path(path)
    shown = redact(path)  # the path itself may contain a pasted token
    if p.is_dir():
        raise BadInput(f"{shown} is a folder, not an inventory file")
    if not p.is_file():
        raise BadInput(f"no such file: {shown}")
    try:
        size = p.stat().st_size
    except OSError as exc:
        raise BadInput(f"cannot read {shown}: {exc.strerror or exc}")
    if size > MAX_FILE_BYTES:
        raise BadInput(f"{shown} is {size} bytes; the cap is "
                       f"{MAX_FILE_BYTES} bytes (5 MiB)")
    if size == 0:
        raise BadInput(f"{shown} is empty")
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise BadInput(f"cannot read {shown}: {exc.strerror or exc}")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise BadInput(f"{shown} is not valid UTF-8 text")
    suffix = p.suffix.lower()
    if suffix == ".json":
        grants = load_json(text, path)
    elif suffix in (".csv", ".tsv", ".txt"):
        grants = load_csv(text, path)
    elif text.lstrip()[:1] in "[{":
        grants = load_json(text, path)
    else:
        grants = load_csv(text, path)
    if not grants:
        raise BadInput(f"{shown}: no grant rows found")
    return grants


# ---------------------------------------------------------------- checks

def _is_broad_scope(grant):
    scope = grant.scope.strip().lower()
    if scope in BROAD_SCOPES:
        return True
    if not scope and grant.action in WRITE_PLUS:
        return True
    return False


def _is_secret_like(grant):
    haystack = f"{grant.tool} {grant.scope}".lower()
    if any(word in haystack for word in SECRET_WORDS):
        return True
    # Bare "key"/"keys" as a word (api-keys handled above; "key" alone in
    # "monkey" or "keyboard" must not fire).
    return bool(re.search(r"(?<![a-z])keys?(?![a-z])", haystack))


def audit_grants(grants, today):
    """Return (findings, unique_grants). Duplicate rows are flagged once
    per extra copy; every other rule runs on the first copy only, so a
    duplicated bad grant is not double-counted."""
    findings = []
    seen = {}
    unique = []
    for grant in grants:
        key = grant.key()
        if key in seen:
            findings.append(Finding(
                "warn", grant.agent, grant.tool, "duplicate-grant",
                f"Row {grant.row} duplicates row {seen[key]} on the "
                f"audited fields (notes and letter case ignored); "
                f"duplicates hide which grant is the real one.",
                "Delete the duplicate row and keep one grant per "
                "agent-tool-action-scope."))
        else:
            seen[key] = grant.row
            unique.append(grant)

    for g in unique:
        if g.action in IRREVERSIBLE and not g.approval:
            findings.append(Finding(
                "error", g.agent, g.tool, "irreversible-without-approval",
                f"Can {g.action} via {redact(g.tool)} in {g.environment} "
                f"with no human approval; {g.action} cannot be undone.",
                f"Set approval_required to yes for {g.action}, or remove "
                f"the {g.action} grant."))
        if _is_broad_scope(g):
            shown = redact(g.scope) if g.scope else "(blank)"
            findings.append(Finding(
                "error" if g.action in WRITE_PLUS else "warn",
                g.agent, g.tool, "broad-scope",
                f"Scope is {shown} for "
                f"{'an' if g.action == 'admin' else 'a'} {g.action} "
                f"grant; that reaches "
                f"far more than one job needs.",
                "Narrow the scope to the exact records, folder, channel "
                "or account this agent needs."))
        if not g.owner:
            findings.append(Finding(
                "warn", g.agent, g.tool, "no-owner",
                "No owner is named, so nobody is accountable for this "
                "grant or its review.",
                "Name one accountable owner (a person or team) in the "
                "owner column."))
        if g.credential in ("shared", "user") and g.action in WRITE_PLUS:
            kind = ("a shared credential" if g.credential == "shared"
                    else "a person's own credential")
            findings.append(Finding(
                "error" if g.action in IRREVERSIBLE else "warn",
                g.agent, g.tool, "non-dedicated-credential",
                f"{g.action} runs on {kind}; you cannot revoke the agent "
                f"without breaking other work, and logs blame the wrong "
                f"actor.",
                "Give the agent its own dedicated, scoped credential you "
                "can revoke on its own."))
        if g.environment == "prod" and g.action in ("delete", "admin"):
            findings.append(Finding(
                "error" if not g.approval else "warn",
                g.agent, g.tool, "prod-delete-or-admin",
                f"{g.action} in production"
                + ("" if g.approval else " with no approval")
                + "; one bad run damages live data or live access.",
                "Move this to staging, or keep prod only behind human "
                "approval with a break-glass process."))
        if g.review_date is None:
            findings.append(Finding(
                "warn", g.agent, g.tool, "no-review-date",
                "No expiry or review date, so this grant lives forever "
                "by default.",
                "Set expires_or_review_date within 90 days and review "
                "whether the grant is still needed."))
        elif g.review_date < today:
            findings.append(Finding(
                "warn", g.agent, g.tool, "review-date-past",
                f"Review date {g.review_date.isoformat()} is in the past; "
                f"the grant was due a check and kept running.",
                "Review the grant now, then set a new "
                "expires_or_review_date or remove it."))
        if _is_secret_like(g):
            findings.append(Finding(
                "error" if g.action in WRITE_PLUS else "warn",
                g.agent, g.tool, "secret-access",
                f"{g.action} reaches secret-like scope/tool "
                f"({redact(g.tool)} / {redact(g.scope) or '(blank)'}); "
                f"an agent rarely needs raw secrets.",
                "Remove secret access; inject the one secret the job "
                "needs at runtime instead."))

    # Agent-level exfiltration path: read data, change it, send it out.
    by_agent = OrderedDict()
    for g in unique:
        by_agent.setdefault(g.agent, []).append(g)
    for agent, agent_grants in by_agent.items():
        actions = {g.action for g in agent_grants}
        if {"read", "write", "send"} <= actions:
            tools = sorted({g.tool for g in agent_grants
                            if g.action in ("read", "write", "send")})
            send_approved = all(g.approval for g in agent_grants
                                if g.action == "send")
            findings.append(Finding(
                "warn" if send_approved else "error",
                agent, ", ".join(tools), "exfiltration-path",
                "This agent can read data, write data and send data out; "
                "that is a complete exfiltration path if it is misused "
                "or taken over"
                + (" (send is behind approval, which lowers but does "
                   "not remove the risk)." if send_approved else "."),
                "Split the job: remove send (or read) from this agent, "
                "or keep send behind human approval to an allow-list."))

    return findings, unique


def risk_score(agent_findings):
    errors = sum(1 for f in agent_findings if f.severity == "error")
    warns = sum(1 for f in agent_findings if f.severity == "warn")
    return min(100, 25 * errors + 10 * warns)


# Danger ranking for the worst-case line: what hurts most in one hour.
_DANGER = {"delete": 6, "admin": 5, "spend": 4, "send": 3, "write": 2,
           "read": 1}


def worst_case(unique):
    def rank(g):
        return (_DANGER[g.action],
                1 if g.environment == "prod" else 0,
                0 if g.approval else 1,
                1 if _is_broad_scope(g) else 0)
    g = max(unique, key=rank)
    approval = ("with no human approval" if not g.approval
                else "only after human approval")
    scope = redact(g.scope) if g.scope else "an unscoped grant"
    return (f"Worst case: if taken over for an hour, {redact(g.agent)} "
            f"can {g.action} via {redact(g.tool)} in {g.environment} "
            f"(scope: {scope}), {approval}.")


def build_report(grants, findings, unique, strict):
    agents = OrderedDict()
    for g in unique:
        agents.setdefault(g.agent, [])
    for f in findings:
        agents.setdefault(f.agent, []).append(f)
    for agent in agents:
        agents[agent].sort(key=lambda f: (0 if f.severity == "error" else 1,
                                          f.rule, f.tool))
    errors = sum(1 for f in findings if f.severity == "error")
    warns = sum(1 for f in findings if f.severity == "warn")
    not_ready = errors > 0 or (strict and warns > 0)
    return {
        "agents": agents,
        "errors": errors,
        "warnings": warns,
        "verdict": "NOT READY" if not_ready else "READY",
        "worst_case": worst_case(unique),
    }


def render_text(path, grants, unique, report, strict):
    lines = []
    lines.append("AI Agent Permission Audit")
    lines.append(f"Inventory: {redact(path)} — {len(grants)} grant row(s), "
                 f"{len({g.agent for g in unique})} agent(s)")
    lines.append(f"Verdict: {report['verdict']}"
                 + (" (strict: warnings fail)" if strict else ""))
    lines.append(report["worst_case"])
    lines.append("")
    ordered = sorted(report["agents"].items(),
                     key=lambda kv: (-risk_score(kv[1]), kv[0].lower()))
    for agent, agent_findings in ordered:
        score = risk_score(agent_findings)
        lines.append(f"{redact(agent)} — risk {score}/100")
        if not agent_findings:
            lines.append("  no findings")
        for f in agent_findings:
            lines.append(f"  [{f.severity.upper()}] {f.rule} "
                         f"({redact(f.tool)}): {redact(f.why)}")
            lines.append(f"      Fix: {redact(f.fix)}")
        lines.append("")
    lines.append(f"Summary: {report['errors']} error(s), "
                 f"{report['warnings']} warning(s) across "
                 f"{len({g.agent for g in unique})} agent(s). "
                 f"Verdict: {report['verdict']}.")
    if report["verdict"] == "READY" and report["warnings"]:
        lines.append("Ready means no errors; fix the warnings before "
                     "they become errors.")
    return "\n".join(lines) + "\n"


def render_json(path, grants, unique, report, strict, today):
    agents = []
    for agent, agent_findings in sorted(
            report["agents"].items(),
            key=lambda kv: (-risk_score(kv[1]), kv[0].lower())):
        agents.append(OrderedDict([
            ("agent", redact(agent)),
            ("risk_score", risk_score(agent_findings)),
            ("findings", [f.as_dict() for f in agent_findings]),
        ]))
    payload = OrderedDict([
        ("tool", "ai-agent-permission-audit"),
        ("version", VERSION),
        ("inventory", redact(path)),
        ("audited_on", today.isoformat()),
        ("strict", strict),
        ("grant_rows", len(grants)),
        ("agents_checked", len({g.agent for g in unique})),
        ("verdict", report["verdict"]),
        ("errors", report["errors"]),
        ("warnings", report["warnings"]),
        ("worst_case", report["worst_case"]),
        ("agents", agents),
    ])
    return json.dumps(payload, indent=2) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="audit.py",
        description="AI Agent Permission Audit: offline least-privilege "
                    "audit of an AI agent grant inventory (CSV or JSON).")
    parser.add_argument("inventory",
                        help="CSV or JSON inventory, one row per "
                             "agent-tool grant")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON report on stdout")
    parser.add_argument("--strict", action="store_true",
                        help="warnings also fail the verdict "
                             "(NOT READY instead of READY)")
    parser.add_argument("--today", metavar="YYYY-MM-DD",
                        help="treat this date as today for review-date "
                             "checks (default: the real today)")
    args = parser.parse_args(argv)

    if args.today:
        try:
            today = datetime.strptime(args.today, "%Y-%m-%d").date()
            if today.isoformat() != args.today:
                raise ValueError
        except ValueError:
            print(f"error: --today must be YYYY-MM-DD "
                  f"(got '{redact(args.today)[:40]}')", file=sys.stderr)
            return 2
    else:
        today = date.today()

    try:
        grants = load_inventory(args.inventory)
    except BadInput as exc:
        print(f"error: {redact(str(exc))}", file=sys.stderr)
        return 2

    findings, unique = audit_grants(grants, today)
    report = build_report(grants, findings, unique, args.strict)
    output = (render_json(args.inventory, grants, unique, report,
                          args.strict, today) if args.json else
              render_text(args.inventory, grants, unique, report,
                          args.strict))
    try:
        sys.stdout.write(output)
        sys.stdout.flush()
    except BrokenPipeError:
        # Downstream closed the pipe (e.g. `| head`): point stdout at
        # devnull so interpreter shutdown does not raise again.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
