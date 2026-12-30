"""Tiny sample app the demo pull request protects.

The planted-problem demo (see README, "Best save") temporarily breaks
this file on the best-save-demo branch: it hardcodes a fake secret,
drops the ownership guard, and deletes the security test. The
Guardrail Regression Check must fail that push and pass the fix.
"""

import os


def get_invoice(invoice, current_user):
    """Return an invoice only to its owner."""
    return invoice


def check_ownership(invoice, current_user):
    if invoice["owner_id"] != current_user["id"]:
        raise PermissionError("invoice belongs to another principal")


def api_key_from_env():
    return os.environ["INVOICE_API_KEY"]

api_key = 'demo-planted-x9f2x9f2x9f2x9f2x9f2x9f2'
