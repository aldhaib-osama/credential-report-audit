# credential-report-audit

Offline audit of an IAM credential report CSV, for learning IAM credential-hygiene basics.

You give it the CSV downloaded from the AWS IAM console (or `aws iam get-credential-report`). It reports findings as JSON: console users without MFA, root account access keys, access keys older than 90 days, keys with no recorded use, and stale console passwords, each with a severity and the user.

## What it is

- An offline educational checker. It reads one CSV file and prints findings.
- A first-pass review aid for credential hygiene across an account's users.

## What it is NOT

- Not a full IAM audit. It does not see policies, roles, SCPs, or external IdP sign-in.
- Not a safety certification. A clean run does not make an account safe.
- It never calls AWS; it reads a file you give it.

## Usage

```
python credential_report_audit.py example.csv
```

`example.csv` is fictional and intentionally bad so you can see every finding type. The 90-day thresholds measure from today; pass `--today YYYY-MM-DD` for a fixed reference date. Exit code is 1 when any high-severity finding exists, 0 otherwise, so it can sit in a pipeline.

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahoba's own review notes.]
