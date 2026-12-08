import csv
import os
import tempfile
import unittest
from datetime import date

from credential_report_audit import audit_report, audit_user, parse_date, main

TODAY = date(2026, 12, 8)


def row(**kw):
    base = {
        "user": "alice", "password_enabled": "true",
        "password_last_changed": "2026-11-01T00:00:00+00:00",
        "mfa_active": "true",
        "access_key_1_active": "false", "access_key_1_last_rotated": "N/A",
        "access_key_1_last_used_date": "N/A",
        "access_key_2_active": "false", "access_key_2_last_rotated": "N/A",
        "access_key_2_last_used_date": "N/A",
    }
    base.update(kw)
    return base


class TestParsing(unittest.TestCase):
    def test_parse_iso_timestamp(self):
        self.assertEqual(parse_date("2026-01-05T00:00:00+00:00"), date(2026, 1, 5))

    def test_parse_na_returns_none(self):
        self.assertIsNone(parse_date("N/A"))


class TestUserFindings(unittest.TestCase):
    def test_console_without_mfa_is_high(self):
        fs = audit_user(row(mfa_active="false"), TODAY)
        self.assertTrue(any(f["severity"] == "high" and "MFA" in f["finding"] for f in fs))

    def test_console_with_mfa_clean(self):
        fs = audit_user(row(), TODAY)
        self.assertEqual(fs, [])

    def test_root_active_key_is_high(self):
        fs = audit_user(row(user="<root_account>", access_key_1_active="true",
                            access_key_1_last_rotated="2026-12-01"), TODAY)
        self.assertTrue(any("Root account" in f["finding"] for f in fs))

    def test_old_key_is_medium(self):
        fs = audit_user(row(access_key_1_active="true",
                            access_key_1_last_rotated="2026-01-01",
                            access_key_1_last_used_date="2026-12-01"), TODAY)
        self.assertTrue(any(f["severity"] == "medium" and "not rotated" in f["finding"] for f in fs))

    def test_fresh_key_is_clean(self):
        fs = audit_user(row(access_key_1_active="true",
                            access_key_1_last_rotated="2026-12-01",
                            access_key_1_last_used_date="2026-12-05"), TODAY)
        self.assertEqual(fs, [])

    def test_never_used_key_is_low(self):
        fs = audit_user(row(access_key_1_active="true",
                            access_key_1_last_rotated="2026-12-01",
                            access_key_1_last_used_date="N/A"), TODAY)
        self.assertTrue(any("no recorded use" in f["finding"] for f in fs))

    def test_old_password_is_low(self):
        fs = audit_user(row(password_last_changed="2025-01-01T00:00:00+00:00"), TODAY)
        self.assertTrue(any("password not rotated" in f["finding"] for f in fs))


class TestReportAndCli(unittest.TestCase):
    def test_example_has_expected_counts(self):
        path = os.path.join(os.path.dirname(__file__), "example.csv")
        with open(path, newline="") as fh:
            rows = list(csv.DictReader(fh))
        fs = audit_report(rows, TODAY)
        sev = [f["severity"] for f in fs]
        self.assertEqual(sev.count("high"), 2)   # alice no MFA, root key
        self.assertEqual(sev.count("medium"), 2)  # alice old key, deploy-bot old key
        self.assertEqual(sev.count("low"), 3)     # bob old pw, bob unused key, deploy-bot unused key
        self.assertEqual(len(rows), 5)

    def test_cli_exit_code_on_high(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(row().keys()))
            w.writeheader()
            w.writerow(row(mfa_active="false"))
            path = fh.name
        try:
            self.assertEqual(main([path, "--today", "2026-12-08"]), 1)
        finally:
            os.unlink(path)

    def test_cli_exit_code_clean(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(row().keys()))
            w.writeheader()
            w.writerow(row())
            path = fh.name
        try:
            self.assertEqual(main([path, "--today", "2026-12-08"]), 0)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
