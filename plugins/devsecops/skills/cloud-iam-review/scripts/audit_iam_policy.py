#!/usr/bin/env python3
"""Flag over-permissive statements in AWS IAM policy documents. Stdlib only, read-only.

Usage: audit_iam_policy.py POLICY.json [...] [--json] [--fail-on LEVEL]   (- reads stdin)
Accepts identity, trust and resource policies, bare or wrapped as returned by
`aws iam get-policy-version`, `get-role-policy` and `get-role`.
Exit codes: 0 nothing at or above --fail-on, 1 findings, 2 bad input.

Judges one document at a time. SCPs, permission boundaries and explicit Deny statements
elsewhere can reduce the effective rights, so confirm with the IAM policy simulator.
"""
import argparse
import json
import re
import sys
from fnmatch import fnmatchcase

LEVELS = ["low", "medium", "high", "critical"]
ESCALATION = [
    "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:CreateAccessKey",
    "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:AttachUserPolicy",
    "iam:AttachGroupPolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy",
    "iam:PutRolePolicy", "iam:AddUserToGroup", "iam:UpdateAssumeRolePolicy", "iam:PassRole",
    "lambda:UpdateFunctionCode", "ssm:SendCommand", "ssm:StartSession", "sts:AssumeRole",
]
DATA = ["s3:GetObject", "secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt",
        "dynamodb:Scan"]


def as_list(value):
    return value if isinstance(value, list) else [] if value is None else [value]


def granted(actions, wanted):
    return [w for w in wanted if any(fnmatchcase(w.lower(), a.lower()) for a in actions)]


def find_policies(doc):
    """Yield every policy document nested in an AWS CLI response."""
    if isinstance(doc, dict):
        if "Statement" in doc:
            yield doc
        else:
            for value in doc.values():
                yield from find_policies(value)
    elif isinstance(doc, list):
        for value in doc:
            yield from find_policies(value)


def condition_values(statement, suffix):
    """Values of the condition keys ending with suffix, or None when there is no such key."""
    values = None
    for tests in (statement.get("Condition") or {}).values():
        for key, value in tests.items():
            if key.lower().endswith(suffix):
                values = (values or []) + as_list(value)
    return values


def check_trust(statement, add):
    principal = statement.get("Principal")
    if principal is None:
        return
    flat = [principal] if isinstance(principal, str) else [p for v in principal.values() for p in as_list(v)]
    conditioned = bool(statement.get("Condition"))
    if "*" in flat:
        add("medium" if conditioned else "critical", "public-principal",
            "Principal * " + ("relies entirely on its Condition, verify it" if conditioned
                              else "lets any AWS account in"))
    if any("token.actions.githubusercontent.com" in p for p in flat):
        subjects = condition_values(statement, "githubusercontent.com:sub")
        if subjects is None:
            add("critical", "oidc-no-subject", "any GitHub repository can assume this role: no sub condition")
        for s in subjects or []:
            if re.match(r"^(\*|repo:\*|repo:[^/]*\*[^/]*/)", s):
                add("critical", "oidc-wide-subject", f"sub '{s}' matches repositories of other owners")
            elif re.match(r"^repo:[^/]+/\*", s):
                add("high", "oidc-wide-subject", f"sub '{s}' matches every repository of the owner")
            elif s.endswith(":*"):
                add("medium", "oidc-wide-subject", f"sub '{s}' includes pull requests and every branch")
        if condition_values(statement, "githubusercontent.com:aud") is None:
            add("medium", "oidc-no-audience", "no aud condition")
    if any(re.match(r"^(arn:aws[\w-]*:iam::\d{12}:root|\d{12})$", p) for p in flat) and not conditioned:
        add("low", "account-wide-trust",
            "trusts a whole account without Condition; a third party should require sts:ExternalId")


def audit(policy, source):
    found = []
    for n, statement in enumerate(as_list(policy["Statement"])):
        if statement.get("Effect") != "Allow":
            continue

        def add(level, rule, message):
            found.append({"severity": level, "rule": rule, "source": source,
                          "statement": statement.get("Sid") or f"#{n}", "message": message})

        check_trust(statement, add)
        actions, resources = as_list(statement.get("Action")), as_list(statement.get("Resource"))
        everywhere = "*" in resources or "NotResource" in statement
        if "NotAction" in statement:
            add("high", "not-action", "Allow with NotAction grants every other action, including future ones")
        if "NotResource" in statement:
            add("high", "not-resource", "Allow with NotResource grants every other resource")
        if "Principal" in statement and not resources:
            continue  # trust policy
        if "*" in actions or "*:*" in actions:
            add("critical" if everywhere else "high", "admin",
                "every action allowed" + (" on every resource" if everywhere else ""))
            continue
        if not everywhere:
            continue
        escalation = granted(actions, ESCALATION)
        if escalation:
            guarded = bool(statement.get("Condition"))
            add("medium" if guarded else "high", "privilege-escalation",
                "on every resource: " + ", ".join(escalation)
                + (" (has a Condition, verify it)" if guarded else ""))
        data = granted(actions, DATA)
        if data:
            add("medium", "data-access", "on every resource: " + ", ".join(data))
        wide = [a for a in actions if a.endswith(":*")]
        if wide:
            add("medium", "service-wildcard", "on every resource: " + ", ".join(wide))
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("policies", nargs="+")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on", choices=LEVELS + ["never"], default="high")
    args = parser.parse_args()
    found = []
    for path in args.policies:
        try:
            if path == "-":
                doc = json.load(sys.stdin)
            else:
                with open(path, encoding="utf-8") as handle:
                    doc = json.load(handle)
        except (OSError, ValueError) as error:
            print(f"error: {path}: {error}", file=sys.stderr)
            return 2
        policies = list(find_policies(doc))
        if not policies:
            print(f"error: {path}: no policy document found", file=sys.stderr)
            return 2
        for policy in policies:
            found += audit(policy, path)
    found.sort(key=lambda f: -LEVELS.index(f["severity"]))
    if args.json:
        print(json.dumps(found, indent=2))
    else:
        for f in found:
            print(f"{f['severity'].upper():8} {f['source']} {f['statement']} [{f['rule']}] {f['message']}")
        print(f"{len(found)} finding(s)")
    if args.fail_on == "never":
        return 0
    limit = LEVELS.index(args.fail_on)
    return int(any(LEVELS.index(f["severity"]) >= limit for f in found))


if __name__ == "__main__":
    sys.exit(main())
