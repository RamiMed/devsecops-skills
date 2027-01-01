#!/usr/bin/env python3
"""Static security audit of GitHub Actions workflows. Standard library only, read-only.

Usage: audit_workflows.py [PATH ...] [--json] [--fail-on low|medium|high|critical|never]
PATH is a repository root, a directory of workflows or a file (default: current directory).
Exit codes: 0 nothing at or above --fail-on, 1 findings, 2 bad input.

Works line by line, so flow-style YAML (`{uses: x}`) and composite actions in other
repositories are not analysed. Complement with actionlint or zizmor when available.
"""
import argparse
import json
import re
import sys
from pathlib import Path

LEVELS = ["low", "medium", "high", "critical"]
SHA = re.compile(r"^[0-9a-f]{40}$")
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*['\"]?([^'\"\s#]+)")
BLOCK = re.compile(r"^(\s*(?:-\s+)?)(run|script):\s*(.*)$")
UNTRUSTED = re.compile(
    r"\$\{\{[^}]*(github\.head_ref"
    r"|github\.event\.(?:issue|pull_request|discussion)\.(?:title|body)"
    r"|github\.event\.(?:comment|review|review_comment)\.body"
    r"|github\.event\.pull_request\.head\.(?:ref|label|repo\.default_branch)"
    r"|github\.event\.workflow_run\.(?:head_branch|display_title|head_commit\.message)"
    r"|github\.event\.head_commit\.(?:message|author\.(?:name|email))"
    r"|github\.event\.commits[^}]*?\.(?:message|author\.(?:name|email)))[^}]*\}\}"
)
HEAD_REF = re.compile(
    r"(?:ref|repository):.*(?:github\.event\.pull_request\.head\.|github\.head_ref"
    r"|github\.event\.workflow_run\.head_|refs/pull/)"
)
SHELL_CHECKOUT = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|pull)\b.*\bpull/")
PIPE_SHELL = re.compile(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")


def indent(line):
    return len(line) - len(line.lstrip(" "))


def strip_comment(line):
    return "" if line.lstrip().startswith("#") else re.sub(r"\s#.*$", "", line)


def section(lines, key):
    """Return (index, line) pairs of a top-level key, including its own line."""
    out, inside = [], False
    for i, line in enumerate(lines):
        if line.strip() and indent(line) == 0:
            inside = re.match(rf"^['\"]?{key}['\"]?\s*:", line) is not None
        if inside:
            out.append((i, line))
    return out


def split_jobs(lines):
    body = section(lines, "jobs")[1:]
    first = next((indent(l) for _, l in body if l.strip()), None)
    jobs = []
    for i, line in body:
        if line.strip() and indent(line) == first and line.rstrip().endswith(":"):
            jobs.append((line.strip().rstrip(":"), i, []))
        elif jobs:
            jobs[-1][2].append((i, line))
    return jobs


def audit(path):
    raw = path.read_text(encoding="utf-8", errors="replace").splitlines()
    lines = [strip_comment(l) for l in raw]
    found = []

    def add(level, rule, index, message):
        found.append({"severity": level, "rule": rule, "file": str(path),
                      "line": index + 1, "message": message})

    triggers = " ".join(l for _, l in section(lines, "on"))
    privileged = re.search(r"\b(pull_request_target|workflow_run)\b", triggers)
    from_pr = re.search(r"\bpull_request\b(?!_)", triggers) or privileged

    block_indent = None
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        if block_indent is not None and indent(line) <= block_indent:
            block_indent = None
        match = BLOCK.match(line)
        if match and block_indent is None:
            block_indent = len(match.group(1))
        if block_indent is not None:
            # The raw line: '#' inside a shell command is not always a comment.
            hit = UNTRUSTED.search(raw[i])
            if hit:
                add("critical" if privileged else "high", "script-injection", i,
                    f"{hit.group(1)} is attacker-controlled and expanded into a script; "
                    "pass it through env: and quote the variable")
            if privileged and SHELL_CHECKOUT.search(line):
                add("critical", "untrusted-checkout", i,
                    f"{privileged.group(1)} fetches code from the pull request in a script, "
                    "which bypasses the protection of actions/checkout")
            if PIPE_SHELL.search(line):
                add("medium", "remote-script", i,
                    "a downloaded script is executed without checksum verification")

        match = USES.match(line)
        if match and not match.group(1).startswith("./"):
            ref = match.group(1)
            if ref.startswith("docker://"):
                if "@sha256:" not in ref:
                    add("medium", "unpinned-action", i, f"{ref} is not pinned by digest")
            else:
                name, _, version = ref.partition("@")
                if not SHA.match(version):
                    first_party = name.split("/")[0] in ("actions", "github")
                    add("medium" if first_party else "high", "unpinned-action", i,
                        f"{ref} uses a mutable ref; pin the full commit SHA")
        if re.match(r"^\s*permissions:\s*['\"]?write-all", line):
            add("high", "write-all", i, "GITHUB_TOKEN has write access to everything")
        if re.match(r"^\s*secrets:\s*inherit\b", line):
            add("medium", "secrets-inherit", i,
                "every secret is passed to the reusable workflow; pass only those needed")
        if privileged and HEAD_REF.search(line):
            add("high", "untrusted-checkout", i,
                f"{privileged.group(1)} checks out code from the pull request while holding "
                "secrets; only recent actions/checkout releases refuse forks by default")
        if privileged and re.match(r"^\s*allow-unsafe-pr-checkout:\s*['\"]?true", line):
            add("critical", "untrusted-checkout", i,
                f"{privileged.group(1)} explicitly accepts code from forks while holding secrets")
        if from_pr and re.match(r"^\s*runs-on:.*self-hosted", line):
            add("high", "self-hosted-pr", i,
                "pull request code runs on a self-hosted runner; unsafe if forks can open PRs")

    if not section(lines, "permissions"):
        bare = [name for name, _, body in split_jobs(lines)
                if not any(re.match(r"^\s+permissions:", l) for _, l in body)]
        if bare:
            add("medium", "default-permissions", 0,
                "no permissions: block for " + ", ".join(bare)
                + "; the token falls back to the repository default")
    return found


def collect(paths):
    files = []
    for p in map(Path, paths):
        if p.is_file():
            files.append(p)
            continue
        if not p.is_dir():
            print(f"error: {p} does not exist", file=sys.stderr)
            raise SystemExit(2)
        base = p / ".github" / "workflows"
        base = base if base.is_dir() else p
        files += sorted(f for f in base.iterdir() if f.suffix in (".yml", ".yaml"))
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on", choices=LEVELS + ["never"], default="high")
    args = parser.parse_args()

    files = collect(args.paths)
    if not files:
        print("error: no workflow file found", file=sys.stderr)
        return 2
    found = [f for path in files for f in audit(path)]
    found.sort(key=lambda f: (-LEVELS.index(f["severity"]), f["file"], f["line"]))

    if args.json:
        print(json.dumps({"files": len(files), "findings": found}, indent=2))
    else:
        for f in found:
            print(f"{f['severity'].upper():8} {f['file']}:{f['line']} [{f['rule']}] {f['message']}")
        print(f"{len(files)} workflow(s), {len(found)} finding(s)")
    if args.fail_on == "never":
        return 0
    limit = LEVELS.index(args.fail_on)
    return int(any(LEVELS.index(f["severity"]) >= limit for f in found))


if __name__ == "__main__":
    sys.exit(main())
