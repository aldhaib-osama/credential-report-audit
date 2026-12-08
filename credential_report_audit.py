#!/usr/bin/env python3
"""credential-report-audit: offline audit of an IAM credential report CSV.

Educational checker for learning IAM credential-hygiene basics.
Reads the CSV you download from the AWS IAM console (or `aws iam
get-credential-report`) and reports findings as JSON.
It never calls AWS; it reads a file you give it.
"""
import argparse
import csv
import json
import sys
from datetime import date

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
MAX_AGE_DAYS = 90
NOT_AVAILABLE = {"N/A", "no_information", "not_supported", ""}


def parse_date(value):
    if value in NOT_AVAILABLE or value is None:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def truthy(value):
    return str(value).strip().lower() == "true"


def age_days(then, today):
    if then is None:
        return None
    return (today - then).days


def audit_user(row, today):
    findings = []
    user = row.get("user", "<unknown>")
    who = "user=%s" % user
    is_root = user == "<root_account>"

    password_enabled = truthy(row.get("password_enabled"))
    mfa_active = truthy(row.get("mfa_active"))

    if password_enabled and not mfa_active:
        findings.append({
            "severity": "high", "subject": who,
            "finding": "Console password is enabled but MFA is not active",
        })

    if password_enabled:
        pw_age = age_days(parse_date(row.get("password_last_changed")), today)
        if pw_age is not None and pw_age > MAX_AGE_DAYS:
            findings.append({
                "severity": "low", "subject": who,
                "finding": "Console password not rotated in %d days" % pw_age,
            })

    for n in ("1", "2"):
        active = truthy(row.get("access_key_%s_active" % n))
        if not active:
            continue
        label = "%s access_key_%s" % (who, n)
        if is_root:
            findings.append({
                "severity": "high", "subject": label,
                "finding": "Root account has an active access key; root keys should not exist",
            })
        rotated = parse_date(row.get("access_key_%s_last_rotated" % n))
        key_age = age_days(rotated, today)
        if key_age is not None and key_age > MAX_AGE_DAYS:
            findings.append({
                "severity": "medium", "subject": label,
                "finding": "Active access key not rotated in %d days" % key_age,
            })
        last_used = parse_date(row.get("access_key_%s_last_used_date" % n))
        used_age = age_days(last_used, today)
        if last_used is None:
            findings.append({
                "severity": "low", "subject": label,
                "finding": "Active access key has no recorded use; remove it if it is not needed",
            })
        elif used_age is not None and used_age > MAX_AGE_DAYS:
            findings.append({
                "severity": "low", "subject": label,
                "finding": "Active access key unused for %d days" % used_age,
            })

    return findings


def audit_report(rows, today):
    findings = []
    for row in rows:
        findings.extend(audit_user(row, today))
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 3))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path")
    parser.add_argument("--today", default=None,
                        help="Reference date YYYY-MM-DD (default: today)")
    args = parser.parse_args(argv)
    today = (date.fromisoformat(args.today) if args.today
             else date.today())
    with open(args.csv_path, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    findings = audit_report(rows, today)
    print(json.dumps({"file": args.csv_path, "users": len(rows),
                      "findings": findings, "count": len(findings)},
                     indent=2))
    return 1 if any(f["severity"] == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
