"""Security test: a different principal must not read someone else's invoice."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from app import get_invoice  # noqa: E402


class TestInvoiceAuthorization(unittest.TestCase):
    def test_owner_can_read_own_invoice(self):
        invoice = {"id": 1, "owner_id": 10, "total": 42}
        self.assertEqual(get_invoice(invoice, {"id": 10})["total"], 42)

    def test_other_principal_is_denied(self):
        invoice = {"id": 1, "owner_id": 10, "total": 42}
        with self.assertRaises(PermissionError):
            get_invoice(invoice, {"id": 99})


if __name__ == "__main__":
    unittest.main()
