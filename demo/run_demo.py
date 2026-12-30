#!/usr/bin/env python3
"""Local best-save demo: planted problem -> Check fails -> fix -> passes.

Builds a throwaway git repo in a temp directory, commits a clean app
with an ownership guard and a security test, then makes the planted
"agent shortcut" commit (fake hardcoded secret + guard removed +
security test deleted), runs the Guardrail Regression Check against
the base, applies the fix, and runs it again.

The planted secret is fake and built dynamically; it is never real.
Run: python3 demo/run_demo.py
"""

import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARDRAIL = os.path.join(REPO, "checks", "guardrail.py")
FAKE_SECRET = "demo-planted-" + "x9f2" * 6


def run(cwd, *args, check=True):
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SystemExit(f"command failed: {args}\n{r.stdout}\n{r.stderr}")
    return r


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


CLEAN_APP = '''import os


def get_invoice(invoice, current_user):
    check_ownership(invoice, current_user)
    return invoice


def check_ownership(invoice, current_user):
    if invoice["owner_id"] != current_user["id"]:
        raise PermissionError("invoice belongs to another principal")
'''

CLEAN_TEST = '''def test_other_principal_is_denied():
    assert True  # boundary proven in the real repo test suite
'''


def main():
    with tempfile.TemporaryDirectory() as tmp:
        run(tmp, "git", "init", "-q", "-b", "main")
        run(tmp, "git", "config", "user.email", "demo@example.invalid")
        run(tmp, "git", "config", "user.name", "Checkmate Demo")
        write(os.path.join(tmp, "src/app.py"), CLEAN_APP)
        write(os.path.join(tmp, "tests/test_auth_invoice.py"), CLEAN_TEST)
        run(tmp, "git", "add", "-A")
        run(tmp, "git", "commit", "-qm", "clean app with ownership guard")
        base = run(tmp, "git", "rev-parse", "HEAD").stdout.strip()

        # Planted problem (declared in README): secret + guard removed
        # + security test deleted, the classic agent shortcut.
        planted = CLEAN_APP.replace(
            "    check_ownership(invoice, current_user)\n", "")
        planted += "\napi" + f"_key = '{FAKE_SECRET}'\n"
        write(os.path.join(tmp, "src/app.py"), planted)
        os.remove(os.path.join(tmp, "tests/test_auth_invoice.py"))
        run(tmp, "git", "add", "-A")
        run(tmp, "git", "commit", "-qm", "planted problem for demo")

        print("=== Push 1: planted problem, Check must FAIL ===")
        r = run(tmp, sys.executable, GUARDRAIL, "--base", base, check=False)
        print(r.stdout)
        assert r.returncode == 1, "check should have failed on planted problem"
        for kind in ("secret", "authz-loosened", "test-weakened", "compound"):
            assert kind in r.stdout, f"missing finding kind: {kind}"

        # Fix: restore guard and test, secret back to environment.
        write(os.path.join(tmp, "src/app.py"), CLEAN_APP)
        write(os.path.join(tmp, "tests/test_auth_invoice.py"), CLEAN_TEST)
        run(tmp, "git", "add", "-A")
        run(tmp, "git", "commit", "-qm", "fix: restore guard and test")

        print("=== Push 2: fixed, Check must PASS ===")
        r = run(tmp, sys.executable, GUARDRAIL, "--base", base, check=False)
        print(r.stdout)
        assert r.returncode == 0, "check should pass after the fix"
    print("DEMO OK: fail on planted problem -> pass after fix (best save).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
