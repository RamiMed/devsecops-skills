#!/usr/bin/env python3
"""Inventory what a repository contains and which scanners are installed. Read-only, stdlib only.

Usage: detect_stack.py [ROOT] [--json]
Lists files by category, notable gaps, and the skill that covers each category.
Contents of .env and key files are never read, only their names are listed.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SKIP = {".git", "node_modules", "vendor", ".terraform", ".venv", "venv", "dist", "build",
        "target", "__pycache__", ".next", ".tox"}
LOCKS = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "uv.lock",
         "Pipfile.lock", "go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock", "gradle.lockfile"}
SKILLS = {
    "dockerfiles": "container-hardening", "compose": "container-hardening",
    "github_workflows": "cicd-pipelines", "gitlab_ci": "cicd-pipelines",
    "kubernetes": "kubernetes-manifests", "helm": "kubernetes-manifests",
    "terraform": "terraform-review", "lockfiles": "vulnerability-triage",
    "sensitive_names": "secrets-leaks",
}
TOOLS = ["trivy", "grype", "gitleaks", "trufflehog", "semgrep", "checkov", "hadolint", "actionlint",
         "zizmor", "kubeconform", "terraform", "tofu", "tflint", "shellcheck", "docker", "kubectl",
         "helm", "npm", "pip-audit", "govulncheck"]


def categorise(path, rel):
    name = path.name
    if re.match(r"^(Dockerfile|Containerfile)(\..+)?$|.+\.Dockerfile$", name):
        return "dockerfiles"
    if re.match(r"^(docker-)?compose(\..+)?\.ya?ml$", name):
        return "compose"
    if rel.startswith(".github/workflows/") and name.endswith((".yml", ".yaml")):
        return "github_workflows"
    if name == ".gitlab-ci.yml":
        return "gitlab_ci"
    if name == "Chart.yaml":
        return "helm"
    if name.endswith((".tf", ".tofu")):
        return "terraform"
    if name in LOCKS:
        return "lockfiles"
    if (re.match(r"^\.env(\..+)?$", name) and not re.search(r"(example|sample|template|dist)$", name)) \
            or name in ("id_rsa", "id_ed25519", "credentials.json", "kubeconfig", "terraform.tfstate") \
            or name.endswith((".pem", ".p12", ".pfx", ".key")):
        return "sensitive_names"
    if name.endswith((".yml", ".yaml")):
        try:
            head = path.read_text(encoding="utf-8", errors="replace")[:20000]
        except OSError:
            return None
        if re.search(r"^apiVersion:", head, re.M) and re.search(r"^kind:", head, re.M):
            return "kubernetes"
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    root = Path(args.root)
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    files, names = {}, {}
    for folder, dirs, entries in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for entry in sorted(entries):
            path = Path(folder) / entry
            rel = path.relative_to(root).as_posix()
            names.setdefault(entry, []).append(rel)
            category = categorise(path, rel)
            if category:
                files.setdefault(category, []).append(rel)

    gaps = []
    if "package.json" in names and not {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"} & set(names):
        gaps.append("package.json without a lockfile: builds are not reproducible or auditable")
    if "dockerfiles" in files and not any(n.endswith(".dockerignore") for n in names):
        gaps.append("no .dockerignore: .git and .env files can end up in images")
    if "terraform" in files and ".terraform.lock.hcl" not in names:
        gaps.append("no .terraform.lock.hcl: providers are not pinned")
    if not {"dependabot.yml", "dependabot.yaml", "renovate.json", ".renovaterc", "renovate.json5",
            ".renovaterc.json"} & set(names):
        gaps.append("no Dependabot or Renovate configuration")
    if "SECURITY.md" not in names:
        gaps.append("no SECURITY.md: no channel to report a vulnerability")
    if files.get("sensitive_names"):
        try:
            tracked = subprocess.run(
                ["git", "-C", str(root), "ls-files", "--", *files["sensitive_names"]],
                capture_output=True, text=True, timeout=20, check=True).stdout.split("\n")
            tracked = [t for t in tracked if t]
        except (OSError, subprocess.SubprocessError):
            tracked = []
        if tracked:
            gaps.append("sensitive file names tracked by Git: " + ", ".join(tracked))

    report = {"root": str(root), "files": files, "gaps": gaps,
              "skills": sorted({SKILLS[c] for c in files}),
              "tools": {t: shutil.which(t) is not None for t in TOOLS}}
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    for category, found in files.items():
        more = f" ... +{len(found) - 8}" if len(found) > 8 else ""
        print(f"{category} ({len(found)}) -> {SKILLS[category]}: {', '.join(found[:8])}{more}")
    for gap in gaps:
        print(f"GAP {gap}")
    print("installed: " + (", ".join(t for t, ok in report["tools"].items() if ok) or "none"))
    print("missing:   " + ", ".join(t for t, ok in report["tools"].items() if not ok))
    return 0


if __name__ == "__main__":
    sys.exit(main())
