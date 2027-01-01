#!/usr/bin/env python3
"""Summarise the risky changes of a Terraform/OpenTofu JSON plan. Read-only, stdlib only.

Usage: terraform show -json tfplan | summarize_plan.py -
       summarize_plan.py plan.json [--json] [--fail-on medium|high|critical|never]
Exit codes: 0 nothing at or above --fail-on, 1 risky changes, 2 bad input.

Attribute values are never printed, only names and paths: JSON plans hold secrets in clear.
"""
import argparse
import json
import re
import sys

LEVELS = ["low", "medium", "high", "critical"]
STATEFUL = re.compile(
    r"^(aws_(db_|rds_|dynamodb_table$|s3_bucket$|efs_file_system$|ebs_volume$|elasticache_"
    r"|opensearch_domain$|redshift_|docdb_|neptune_|msk_cluster$|kms_key$|secretsmanager_secret$"
    r"|ecr_repository$|cognito_user_pool$|backup_vault$|route53_zone$|eks_cluster$)"
    r"|google_(sql_database|storage_bucket$|bigquery_(dataset|table)$|spanner_|bigtable_|redis_"
    r"|compute_disk$|kms_|secret_manager_secret$|dns_managed_zone$|filestore_|container_cluster$|firestore_)"
    r"|azurerm_(.*sql.*|storage_(account|container|share)$|cosmosdb_|redis_|key_vault"
    r"|managed_disk$|dns_zone$|kubernetes_cluster$|resource_group$)"
    r"|kubernetes_(persistent_volume|namespace)|random_(password|id|string)$|tls_private_key$)"
)
IAM = re.compile(r"(_iam_|^aws_iam|role_assignment|role_definition|_policy_attachment$|_bucket_policy$)")
OPEN = {"0.0.0.0/0", "::/0", "*", "Internet", "Any"}


def as_list(value):
    return value if isinstance(value, list) else [] if value is None else [value]


def ingress_rules(kind, after):
    """Yield (from_port, to_port) of every ingress rule open to the whole internet."""
    def is_open(*values):
        return any(v in OPEN for value in values for v in as_list(value))

    if kind in ("aws_security_group", "aws_default_security_group"):
        for rule in as_list(after.get("ingress")):
            if isinstance(rule, dict) and is_open(rule.get("cidr_blocks"), rule.get("ipv6_cidr_blocks")):
                yield rule.get("from_port"), rule.get("to_port")
    elif kind == "aws_security_group_rule" and after.get("type") == "ingress":
        if is_open(after.get("cidr_blocks"), after.get("ipv6_cidr_blocks")):
            yield after.get("from_port"), after.get("to_port")
    elif kind == "aws_vpc_security_group_ingress_rule":
        if is_open(after.get("cidr_ipv4"), after.get("cidr_ipv6")):
            yield after.get("from_port"), after.get("to_port")
    elif kind == "google_compute_firewall" and after.get("direction", "INGRESS") != "EGRESS":
        if is_open(after.get("source_ranges")):
            for allow in as_list(after.get("allow")):
                for port in as_list(allow.get("ports")) or [None]:
                    low, _, high = str(port).partition("-")
                    yield (low, high or low) if port else (None, None)
    elif kind == "azurerm_network_security_rule":
        if after.get("direction") == "Inbound" and after.get("access") == "Allow" and is_open(
                after.get("source_address_prefix"), after.get("source_address_prefixes")):
            for port in as_list(after.get("destination_port_ranges")) or [after.get("destination_port_range")]:
                low, _, high = str(port).partition("-")
                yield low, high or low


def wildcard_policy(after):
    for key in ("policy", "assume_role_policy", "inline_policy"):
        for raw in as_list(after.get(key)):
            raw = raw.get("policy") if isinstance(raw, dict) else raw
            try:
                statements = as_list(json.loads(raw).get("Statement"))
            except (TypeError, ValueError, AttributeError):
                continue
            for s in statements:
                if s.get("Effect") == "Allow" and ("*" in as_list(s.get("Action"))
                                                   or s.get("Principal") in ("*", {"AWS": "*"})):
                    return True
    return False


def review(plan):
    found, counts = [], {"create": 0, "update": 0, "replace": 0, "delete": 0, "forget": 0}

    def add(level, address, message):
        found.append({"severity": level, "address": address, "message": message})

    for rc in plan.get("resource_changes", []):
        if rc.get("mode") == "data":
            continue
        change, kind, address = rc["change"], rc["type"], rc["address"]
        actions = change.get("actions", [])
        action = ("replace" if "delete" in actions and "create" in actions else
                  next((a for a in counts if a in actions), None))
        if action is None:
            continue
        counts[action] += 1
        after = change.get("after") or {}

        if action in ("delete", "replace"):
            why = ""
            if action == "replace":
                paths = {".".join(map(str, p)) for p in change.get("replace_paths") or []}
                why = f" (forced by {', '.join(sorted(paths))})" if paths else ""
            if STATEFUL.match(kind):
                add("critical", address, f"{action} of a stateful resource: data loss or broken dependents{why}")
            else:
                add("medium", address, f"{action}{why}")
        elif action == "forget":
            add("medium", address, "removed from state but left running, no longer managed")
        if action == "delete":
            continue

        if IAM.search(kind):
            if wildcard_policy(after):
                add("high", address, "policy allows Action * or Principal *")
            else:
                add("medium", address, "permission change, review the exact grant")
        for low, high in ingress_rules(kind, after):
            web = str(low) == str(high) and str(low) in ("80", "443")
            ports = "all ports" if low in (None, "*", -1) else f"port {low}" if low == high else f"ports {low}-{high}"
            add("low" if web else "high", address, f"{ports} open to the internet")
        if after.get("publicly_accessible") is True:
            add("high", address, "publicly_accessible = true")
        if str(after.get("acl", "")).startswith("public"):
            add("high", address, "public ACL")
        if kind.endswith("public_access_block"):
            off = [k for k in ("block_public_acls", "block_public_policy", "ignore_public_acls",
                               "restrict_public_buckets") if after.get(k) is False]
            if off:
                add("high", address, "public access protection disabled: " + ", ".join(off))
        for key in ("storage_encrypted", "encrypted", "at_rest_encryption_enabled"):
            if after.get(key) is False:
                add("medium", address, f"{key} = false")
        before = change.get("before") or {}
        if before.get("deletion_protection") is True and after.get("deletion_protection") is False:
            add("high", address, "deletion protection is being turned off")

    found.sort(key=lambda f: (-LEVELS.index(f["severity"]), f["address"]))
    drift = [d["address"] for d in plan.get("resource_drift", [])]
    return counts, found, drift


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("plan", help="JSON plan file, or - for standard input")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on", choices=LEVELS + ["never"], default="high")
    args = parser.parse_args()
    try:
        if args.plan == "-":
            plan = json.load(sys.stdin)
        else:
            with open(args.plan, encoding="utf-8") as handle:
                plan = json.load(handle)
    except (OSError, ValueError) as error:
        print(f"error: {error} (expected the output of `terraform show -json`)", file=sys.stderr)
        return 2
    if not isinstance(plan, dict) or "format_version" not in plan or "planned_values" not in plan:
        print("error: not a JSON plan; a state file or `plan -json` log cannot be reviewed", file=sys.stderr)
        return 2
    if plan.get("errored"):
        print("error: the plan errored and is incomplete", file=sys.stderr)
        return 2

    counts, found, drift = review(plan)
    if args.json:
        print(json.dumps({"counts": counts, "findings": found, "drift": drift}, indent=2))
    else:
        print("Plan: " + ", ".join(f"{n} {name}" for name, n in counts.items()))
        for f in found:
            print(f"{f['severity'].upper():8} {f['address']}: {f['message']}")
        if drift:
            print(f"Changed outside Terraform: {', '.join(drift)}")
    if args.fail_on == "never":
        return 0
    limit = LEVELS.index(args.fail_on)
    return int(any(LEVELS.index(f["severity"]) >= limit for f in found))


if __name__ == "__main__":
    sys.exit(main())
