#!/usr/bin/env python3
"""Guardrail Regression Check for Chainguard Checks.

Diff-aware: it only looks at lines a pull request adds or removes
(compared with CHAINGUARD_BASE_REVISION), never at the whole repo.
It fails the PR when the diff does any of these:

  1. adds a hardcoded secret (private key, cloud/API token, password),
  2. deletes or skips a security test, or removes its assertions,
  3. loosens an authorization guard (allow-any, dropped auth checks,
     disabled TLS verification, wildcard CORS with credentials).

Twist: if a PR loosens authorization *and* weakens the tests that
guard it in the same diff, that is reported as a compound regression,
because that is exactly how an agent (or a rushed human) makes a
failing security test go green by removing the protection instead of
fixing the bug.

No network access. Python standard library only.
Exit 0 = pass (including "nothing to look at"), exit 1 = fail.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass

# Paths never scanned: this check's own code and test fixtures.
# Override with GUARDRAIL_EXCLUDE="prefix1,prefix2" (comma separated).
DEFAULT_EXCLUDE = (".chainguard/", "checks/guardrail.py", "tests/fixtures/")

PLACEHOLDER = re.compile(
    r"(?i)(example|placeholder|changeme|your[-_]|xxxx|dummy|fake|sample|"
    r"redacted|todo|<[^>]+>|\$\{|os\.environ|getenv|process\.env|secrets\.)"
)

SECRET_PATTERNS = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|github_pat_[A-Za-z0-9_]{40,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("generic assigned secret", re.compile(
        r"""(?i)\b(?:api[_-]?key|secret|password|passwd|auth[_-]?token|access[_-]?token|private[_-]?key)\b"""
        r"""\s*[:=]\s*['\"]([^'\"]{12,})['\"]""")),
]

TEST_PATH = re.compile(
    r"(?i)(^|/)(tests?|spec|__tests__)/|(^|/)(test_[^/]+|[^/]+_test|[^/]+\.test|[^/]+\.spec)\.[a-z]+$"
)
SECURITY_WORD = re.compile(
    r"(?i)(auth|permission|access|owner|tenant|admin|login|session|token|"
    r"security|forbidden|unauthori[sz]ed|isolation|boundary)"
)
SKIP_ADDED = re.compile(
    r"(?i)(@pytest\.mark\.(skip|xfail)|pytest\.skip\(|unittest\.skip|"
    r"\b(describe|it|test)\.skip\(|\bxit\(|\bxdescribe\(|@Disabled\b|t\.Skip\()"
)
TEST_DEF = re.compile(
    r"(?i)^\s*(async\s+)?(def\s+test_\w+|func\s+Test\w+|it\(|test\(|describe\()"
)
ASSERT_LINE = re.compile(r"(?i)^\s*(assert\b|self\.assert|expect\(|require\.|assertEquals|assertTrue|assertFalse)")

AUTHZ_LOOSENED_ADDED = [
    ("allow-any permission", re.compile(r"(?i)(AllowAny|permitAll\s*\(|allow_anonymous|anonymous_allowed\s*=\s*True|auth\s*[:=]\s*false|require_auth\s*=\s*False|login_required\s*=\s*False)")),
    ("TLS verification disabled", re.compile(r"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)")),
    ("wildcard CORS with credentials", re.compile(r"(?i)(allow_origins\s*=\s*\[?\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"])")),
    ("public exposure switched on", re.compile(r"(?i)\b(public|is_public|publicly_accessible)\s*[:=]\s*(true|True)\b")),
]
AUTHZ_GUARD_REMOVED = re.compile(
    r"(?i)(@login_required|@permission_required|@PreAuthorize|require_auth|"
    r"check_permission|check_ownership|authorize\(|is_admin|has_permission|"
    r"permission_classes|IsAuthenticated|ensure_owner|verify_owner)"
)


@dataclass
class Finding:
    kind: str          # secret | test-weakened | authz-loosened | compound
    path: str
    line: int
    message: str
    fix: str


def parse_diff(diff_text: str):
    """Yield (path, added[(lineno, text)], removed[(lineno, text)], deleted_file)."""
    files = []
    current = None
    new_line = old_line = 0
    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            if current:
                files.append(current)
            current = {"path": None, "added": [], "removed": [], "deleted": False}
        elif current is None:
            continue
        elif raw.startswith("+++ "):
            p = raw[4:].strip()
            if p == "/dev/null":
                current["deleted"] = True
            elif p.startswith("b/"):
                current["path"] = p[2:]
        elif raw.startswith("--- "):
            p = raw[4:].strip()
            if current["path"] is None and p.startswith("a/"):
                current["path"] = p[2:]
        elif raw.startswith("@@ "):
            m = re.search(r"-(\d+)(?:,\d+)? \+(\d+)(?:,\d+)?", raw)
            if m:
                old_line, new_line = int(m.group(1)), int(m.group(2))
        elif raw.startswith("+") and not raw.startswith("+++"):
            current["added"].append((new_line, raw[1:]))
            new_line += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            current["removed"].append((old_line, raw[1:]))
            old_line += 1
        elif not raw.startswith("\\"):
            new_line += 1
            old_line += 1
    if current:
        files.append(current)
    return [f for f in files if f["path"]]


def scan(diff_text: str, exclude=DEFAULT_EXCLUDE) -> list[Finding]:
    findings: list[Finding] = []
    authz_hits: list[Finding] = []
    test_hits: list[Finding] = []

    for f in parse_diff(diff_text):
        path = f["path"]
        if any(path.startswith(p) for p in exclude):
            continue
        is_test = bool(TEST_PATH.search(path))

        # 1. Secrets added.
        for lineno, text in f["added"]:
            for label, pat in SECRET_PATTERNS:
                m = pat.search(text)
                if not m:
                    continue
                value = m.group(1) if m.lastindex else m.group(0)
                if PLACEHOLDER.search(value) or PLACEHOLDER.search(text):
                    continue
                findings.append(Finding(
                    "secret", path, lineno,
                    f"Hardcoded {label} added in this pull request. "
                    "Secrets in git history stay readable even after deletion.",
                    "Remove the value, rotate/revoke it if it was ever real, "
                    "and read it from an environment variable or secret store."))
                break

        # 2. Security tests deleted / skipped / gutted.
        if is_test:
            if f["deleted"]:
                test_hits.append(Finding(
                    "test-weakened", path, 1,
                    "A test file was deleted in this pull request.",
                    "Restore the test, or replace it with an equivalent test "
                    "and explain why in the pull request description."))
            for lineno, text in f["added"]:
                if SKIP_ADDED.search(text):
                    test_hits.append(Finding(
                        "test-weakened", path, lineno,
                        "A test was skipped or marked expected-to-fail in this pull request.",
                        "Un-skip the test and fix the code it covers instead."))
            for lineno, text in f["removed"]:
                if TEST_DEF.search(text) and SECURITY_WORD.search(text + path):
                    test_hits.append(Finding(
                        "test-weakened", path, lineno,
                        "A security test was removed in this pull request.",
                        "Restore the security test; if the behaviour changed "
                        "on purpose, update the test to assert the new boundary."))
                elif ASSERT_LINE.search(text) and SECURITY_WORD.search(path):
                    test_hits.append(Finding(
                        "test-weakened", path, lineno,
                        "An assertion was removed from a security test.",
                        "Restore the assertion so the boundary stays proven."))

        # 3. Authorization loosened.
        if not is_test:
            for lineno, text in f["added"]:
                for label, pat in AUTHZ_LOOSENED_ADDED:
                    if pat.search(text):
                        authz_hits.append(Finding(
                            "authz-loosened", path, lineno,
                            f"Authorization loosened ({label}) in this pull request.",
                            "Keep the guard, or scope the exception to the exact "
                            "route/principal and add a test proving other "
                            "principals are still denied."))
                        break
            for lineno, text in f["removed"]:
                if AUTHZ_GUARD_REMOVED.search(text):
                    authz_hits.append(Finding(
                        "authz-loosened", path, lineno,
                        "An authorization guard was removed in this pull request.",
                        "Restore the guard, or replace it with an equivalent "
                        "check and a test proving a different principal is denied."))

    findings.extend(test_hits)
    findings.extend(authz_hits)

    # Twist: compound regression in one diff.
    if authz_hits and test_hits:
        a = authz_hits[0]
        findings.append(Finding(
            "compound", a.path, a.line,
            "Compound regression: this pull request loosens authorization "
            "AND weakens the tests that guard it. That combination is how "
            "a protection gets removed to make a failing test pass.",
            "Split the change: keep the guard and its test, fix the "
            "underlying bug, and let the security test pass honestly."))
    return findings


def get_diff(base: str | None) -> str:
    if not base:
        base = os.environ.get("CHAINGUARD_BASE_REVISION") or None
    candidates = []
    if base:
        candidates.append([base, "HEAD"])
    candidates.append(["HEAD~1", "HEAD"])
    for revs in candidates:
        r = subprocess.run(
            ["git", "diff", "--unified=0", "--no-color", *revs],
            capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout
    # Nothing to compare against (e.g. first commit): pass, nothing to look at.
    return ""


def report(findings: list[Finding]) -> int:
    if not findings:
        print("Guardrail Regression Check: PASS - no secret added, no "
              "security test weakened, no authorization loosened in this diff.")
        return 0
    print("::sandbox-summary::")
    print("## Guardrail Regression Check failed")
    print()
    for fd in findings:
        print(f"- **{fd.kind}** `{fd.path}:{fd.line}` - {fd.message} Fix: {fd.fix}")
    print("::end-sandbox-summary::")
    for fd in findings:
        msg = f"{fd.message} Fix: {fd.fix}"
        print(f"::error file={fd.path},line={fd.line},title=Guardrail {fd.kind}::{msg}")
    print(f"Guardrail Regression Check: FAIL - {len(findings)} finding(s). "
          "Fix the code, not the check.")
    return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", help="base revision to diff against "
                    "(default: $CHAINGUARD_BASE_REVISION, else HEAD~1)")
    ap.add_argument("--diff-file", help="read a unified diff from this file instead of git")
    args = ap.parse_args(argv)

    exclude = DEFAULT_EXCLUDE
    env_exclude = os.environ.get("GUARDRAIL_EXCLUDE")
    if env_exclude:
        exclude = tuple(p.strip() for p in env_exclude.split(",") if p.strip())

    if args.diff_file:
        with open(args.diff_file, encoding="utf-8", errors="replace") as fh:
            diff_text = fh.read()
    else:
        diff_text = get_diff(args.base)
    if not diff_text.strip():
        print("Guardrail Regression Check: PASS - nothing to look at in this diff.")
        return 0
    return report(scan(diff_text, exclude))


if __name__ == "__main__":
    sys.exit(main())
