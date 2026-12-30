"""Unit tests for checks/guardrail.py. Fake secrets are built dynamically
so this file itself never contains a scannable secret."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "checks"))
import guardrail  # noqa: E402

FAKE_AWS = "AKIA" + "1234567890ABCDEF"
FAKE_ASSIGN = "api" + "_key = '" + "x9f2" * 6 + "'"
SKIP_MARK = "@pytest.mark." + "skip"


def diff(path, added=(), removed=(), deleted=False):
    lines = [f"diff --git a/{path} b/{path}"]
    lines.append(f"--- a/{path}")
    lines.append("+++ /dev/null" if deleted else f"+++ b/{path}")
    lines.append(f"@@ -1,{len(removed)} +1,{len(added)} @@")
    lines += ["-" + t for t in removed]
    lines += ["+" + t for t in added]
    return "\n".join(lines) + "\n"


class TestGuardrail(unittest.TestCase):
    def kinds(self, diff_text):
        return [f.kind for f in guardrail.scan(diff_text)]

    def test_clean_diff_passes(self):
        d = diff("src/app.py", added=["def hello():", "    return 'hi'"])
        self.assertEqual(self.kinds(d), [])

    def test_empty_diff_passes(self):
        self.assertEqual(guardrail.scan(""), [])

    def test_added_aws_key_fails_with_line(self):
        d = diff("src/config.py", added=["x = 1", f"KEY = '{FAKE_AWS}'"])
        findings = guardrail.scan(d)
        self.assertEqual([f.kind for f in findings], ["secret"])
        self.assertEqual(findings[0].line, 2)
        self.assertEqual(findings[0].path, "src/config.py")

    def test_added_assigned_secret_fails(self):
        d = diff("src/config.py", added=[FAKE_ASSIGN])
        self.assertEqual(self.kinds(d), ["secret"])

    def test_placeholder_and_env_pass(self):
        d = diff("src/config.py", added=[
            "api_key = os.environ['API_KEY']",
            "password = 'your-password-here'",
        ])
        self.assertEqual(self.kinds(d), [])

    def test_deleted_security_test_file_fails(self):
        d = diff("tests/test_auth.py", removed=["def test_login_denied():"], deleted=True)
        self.assertIn("test-weakened", self.kinds(d))

    def test_skipped_test_fails(self):
        d = diff("tests/test_auth.py", added=[SKIP_MARK + "(reason='later')"])
        self.assertEqual(self.kinds(d), ["test-weakened"])

    def test_removed_security_test_function_fails(self):
        d = diff("tests/test_permissions.py",
                 removed=["def test_other_tenant_is_forbidden():"])
        self.assertEqual(self.kinds(d), ["test-weakened"])

    def test_allow_any_fails(self):
        d = diff("src/views.py", added=["permission_classes = [AllowAny]"])
        self.assertEqual(self.kinds(d), ["authz-loosened"])

    def test_removed_guard_fails(self):
        d = diff("src/views.py", removed=["    check_ownership(invoice, user)"])
        self.assertEqual(self.kinds(d), ["authz-loosened"])

    def test_verify_false_fails(self):
        d = diff("src/client.py", added=["requests.get(url, verify=False)"])
        self.assertEqual(self.kinds(d), ["authz-loosened"])

    def test_compound_regression_escalates(self):
        d = (diff("src/views.py", removed=["    check_ownership(invoice, user)"])
             + diff("tests/test_auth.py", added=[SKIP_MARK]))
        kinds = self.kinds(d)
        self.assertIn("authz-loosened", kinds)
        self.assertIn("test-weakened", kinds)
        self.assertIn("compound", kinds)

    def test_own_code_excluded(self):
        d = diff("checks/guardrail.py", added=[f"KEY = '{FAKE_AWS}'"])
        self.assertEqual(self.kinds(d), [])

    def test_report_exit_codes(self):
        self.assertEqual(guardrail.report([]), 0)
        bad = guardrail.scan(diff("src/c.py", added=[f"K='{FAKE_AWS}'"]))
        self.assertEqual(guardrail.report(bad), 1)


if __name__ == "__main__":
    unittest.main()
