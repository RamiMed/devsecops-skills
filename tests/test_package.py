"""Run with: python3 -m unittest discover -s tests   (standard library only)"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins/devsecops"
SKILLS = PLUGIN / "skills"


def run(*command, stdin=None, env=None):
    return subprocess.run([str(c) for c in command], input=stdin, capture_output=True, text=True,
                          env={**os.environ, **(env or {})}, timeout=60)


def script(path, *args, **kwargs):
    return run(sys.executable, SKILLS / path, *args, **kwargs)


class Temp(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.dir = Path(holder.name)

    def write(self, name, content):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content))
        return path


class Structure(unittest.TestCase):
    def test_skills(self):
        for folder in SKILLS.iterdir():
            with self.subTest(folder.name):
                text = (folder / "SKILL.md").read_text()
                front = re.match(r"---\nname: (.+)\ndescription: (\".+\")\nlicense: MIT\n---\n", text)
                self.assertTrue(front)
                self.assertEqual(front[1], folder.name)
                self.assertLessEqual(len(json.loads(front[2])), 1024)
                self.assertLess(text.count("\n"), 500)
                self.assertIn(f"${folder.name} ", (folder / "agents/openai.yaml").read_text())
                # Every bundled file is mentioned, every mentioned file exists.
                named = set(re.findall(r"\b((?:scripts|references|assets)/[\w.-]+\w)", text))
                real = {p.relative_to(folder).as_posix() for p in folder.rglob("*")
                        if p.is_file() and p.parent.name in ("scripts", "references", "assets")}
                self.assertEqual(named, real)

    def test_manifests_agree(self):
        load = lambda p: json.loads((ROOT / p).read_text())
        claude = load("plugins/devsecops/.claude-plugin/plugin.json")
        codex = load("plugins/devsecops/.codex-plugin/plugin.json")
        for key in ("name", "version", "description"):
            self.assertEqual(claude[key], codex[key])
        for market in (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json"):
            self.assertEqual(load(market)["plugins"][0]["name"], claude["name"])


class Workflows(Temp):
    def rules(self, text):
        path = self.write("w.yml", text)
        result = script("cicd-pipelines/scripts/audit_workflows.py", path, "--json")
        self.assertIn(result.returncode, (0, 1), result.stderr)
        return {(f["rule"], f["severity"]) for f in json.loads(result.stdout)["findings"]}

    def test_bad(self):
        rules = self.rules("""
on:
  pull_request_target:
jobs:
  a:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: true
      - uses: evil/action@main
      - name: x
        run: |
          echo "${{ github.event.pull_request.title }}"
          curl -s https://example.com/i.sh | sudo bash
  b:
    uses: o/r/.github/workflows/x.yml@v1
    secrets: inherit
""")
        self.assertEqual(rules, {
            ("unpinned-action", "medium"), ("unpinned-action", "high"), ("untrusted-checkout", "critical"),
            ("untrusted-checkout", "high"),
            ("script-injection", "critical"), ("remote-script", "medium"), ("secrets-inherit", "medium"),
            ("self-hosted-pr", "high"), ("default-permissions", "medium")})

    def test_shell_checkout(self):
        text = "on: %s\npermissions: {}\njobs:\n  a:\n    steps:\n      - run: gh pr checkout 1\n"
        self.assertEqual(self.rules(text % "pull_request_target"), {("untrusted-checkout", "critical")})
        self.assertEqual(self.rules(text % "pull_request"), set())

    def test_good(self):
        self.assertEqual(self.rules("""
on: [pull_request]
permissions: {contents: read}
jobs:
  a:
    runs-on: ubuntu-24.04
    steps:
      # - uses: evil/action@main
      - uses: ./local
      - uses: actions/checkout@%s # v4
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
      - run: echo done
        env:
          REF: ${{ github.head_ref }}
""" % ("a" * 40)), set())

    def test_templates_and_errors(self):
        for asset in (SKILLS / "cicd-pipelines/assets").glob("github-*.yml"):
            self.assertEqual(script("cicd-pipelines/scripts/audit_workflows.py", asset, "--fail-on", "low").returncode, 0)
        self.assertEqual(script("cicd-pipelines/scripts/audit_workflows.py", self.dir).returncode, 2)
        self.assertEqual(script("cicd-pipelines/scripts/audit_workflows.py", self.dir / "no").returncode, 2)


class Terraform(Temp):
    TOOL = "terraform-review/scripts/summarize_plan.py"

    def review(self, *changes):
        plan = {"format_version": "1.2", "planned_values": {}, "resource_changes": [
            {"address": f"{kind}.x", "mode": "managed", "type": kind,
             "change": {"actions": actions, "before": before, "after": after, **extra}}
            for kind, actions, before, after, extra in changes]}
        result = script(self.TOOL, "-", "--json", stdin=json.dumps(plan))
        self.assertIn(result.returncode, (0, 1), result.stderr)
        return result.returncode, json.loads(result.stdout)

    def test_risks(self):
        code, out = self.review(
            ("aws_db_instance", ["delete", "create"], {"password": "hunter2"},
             {"password": "hunter2", "publicly_accessible": True, "storage_encrypted": False},
             {"replace_paths": [["identifier"]]}),
            ("aws_security_group", ["create"], None,
             {"ingress": [{"cidr_blocks": ["0.0.0.0/0"], "from_port": 22, "to_port": 22}]}, {}),
            ("google_compute_firewall", ["create"], None,
             {"source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["443"]}]}, {}),
            ("aws_iam_policy", ["create"], None,
             {"policy": '{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}'}, {}),
            ("null_resource", ["no-op"], {}, {}, {}))
        self.assertEqual(code, 1)
        self.assertNotIn("hunter2", json.dumps(out))
        got = {(f["address"], f["severity"]) for f in out["findings"]}
        self.assertEqual(got, {("aws_db_instance.x", "critical"), ("aws_db_instance.x", "high"),
                               ("aws_db_instance.x", "medium"), ("aws_security_group.x", "high"),
                               ("google_compute_firewall.x", "low"), ("aws_iam_policy.x", "high")})
        self.assertIn("identifier", out["findings"][0]["message"])

    def test_safe_and_errors(self):
        self.assertEqual(self.review(("aws_instance", ["create"], None, {}, {}))[0], 0)
        self.assertEqual(script(self.TOOL, "-", stdin='{"version": 4}').returncode, 2)
        self.assertEqual(script(self.TOOL, "-", stdin="nope").returncode, 2)


class Vulnerabilities(Temp):
    TOOL = "vulnerability-triage/scripts/triage_vulns.py"

    def test_merge_and_priority(self):
        def vuln(i, sev):
            return {"VulnerabilityID": i, "PkgName": "p", "InstalledVersion": "1", "FixedVersion": "2", "Severity": sev}
        trivy = self.write("t.json", {"SchemaVersion": 2, "Results": [{"Target": "a", "Vulnerabilities": [
            vuln("CVE-1", "LOW"), vuln("CVE-2", "HIGH"), vuln("CVE-3", "HIGH"), vuln("CVE-4", "CRITICAL")]}, {"Target": "b"}]})
        grype = self.write("g.json", {"matches": [{
            "vulnerability": {"id": "GHSA-x", "severity": "High", "fix": {"versions": ["2"]}},
            "relatedVulnerabilities": [{"id": "CVE-2"}], "artifact": {"name": "p", "version": "1"}}]})
        npm = self.write("n.json", {"auditReportVersion": 2, "vulnerabilities": {"q": {
            "fixAvailable": True, "via": ["p", {"url": "https://github.com/advisories/GHSA-y", "severity": "moderate", "range": "<2"}]}}})
        kev = self.write("k.json", {"vulnerabilities": [{"cveID": "CVE-1"}]})
        epss = self.write("e.csv", "#model\ncve,epss,percentile\nCVE-2,0.5,0.9\n")
        result = script(self.TOOL, trivy, grype, npm, "--kev", kev, "--epss", epss, "--json")
        self.assertEqual(result.returncode, 1, result.stderr)
        got = {v["id"]: v["priority"] for v in json.loads(result.stdout)["vulnerabilities"]}
        self.assertEqual(got, {"CVE-1": "P0", "CVE-2": "P1", "CVE-4": "P1", "CVE-3": "P2", "GHSA-y": "P3"})

    def test_errors(self):
        self.assertEqual(script(self.TOOL, self.write("x.json", {"a": 1})).returncode, 2)


class Iam(Temp):
    TOOL = "cloud-iam-review/scripts/audit_iam_policy.py"

    def rules(self, statement):
        result = script(self.TOOL, "-", "--json", stdin=json.dumps({"Role": {"Doc": {"Statement": statement}}}))
        self.assertIn(result.returncode, (0, 1), result.stderr)
        return {(f["rule"], f["severity"]) for f in json.loads(result.stdout)}

    def test_identity(self):
        allow = {"Effect": "Allow", "Resource": "*"}
        self.assertEqual(self.rules({**allow, "Action": "*"}), {("admin", "critical")})
        self.assertEqual(self.rules({**allow, "Action": "iam:Pass*"}), {("privilege-escalation", "high")})
        self.assertEqual(self.rules({**allow, "Action": "S3:get*"}), {("data-access", "medium")})
        self.assertEqual(self.rules({**allow, "Action": ["ec2:DescribeInstances"]}), set())
        self.assertEqual(self.rules({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}), set())
        self.assertEqual(self.rules({"Effect": "Deny", "Action": "*", "Resource": "*"}), set())

    def test_github_trust(self):
        key = "token.actions.githubusercontent.com"

        def trust(**condition):
            return self.rules([{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                                "Principal": {"Federated": f"arn:aws:iam::123456789012:oidc-provider/{key}"},
                                "Condition": {"StringLike": {f"{key}:{k}": v for k, v in condition.items()}}}])
        self.assertEqual(trust(aud="a"), {("oidc-no-subject", "critical")})
        self.assertEqual(trust(aud="a", sub="repo:*"), {("oidc-wide-subject", "critical")})
        self.assertEqual(trust(aud="a", sub="repo:me/*"), {("oidc-wide-subject", "high")})
        self.assertEqual(trust(aud="a", sub="repo:me/app:*"), {("oidc-wide-subject", "medium")})
        self.assertEqual(trust(aud="a", sub="repo:me/app:environment:prod"), set())

    def test_errors(self):
        self.assertEqual(script(self.TOOL, "-", stdin="{}").returncode, 2)


class Slo(unittest.TestCase):
    def test_numbers(self):
        out = script("observability-slo/scripts/slo_calc.py", "--slo", "99.9").stdout
        for text in ("43.2 minutes", "burn rate 14.4 over 1h and 5m: error ratio > 1.4400%",
                     "burn rate 6 over 6h", "burn rate 1 over 3d"):
            self.assertIn(text, out)
        self.assertIn("never fire", script("observability-slo/scripts/slo_calc.py", "--slo", "90").stdout)
        self.assertEqual(script("observability-slo/scripts/slo_calc.py", "--slo", "100").returncode, 2)


class Inventory(Temp):
    def test_detect(self):
        self.write("Dockerfile", "FROM scratch")
        self.write("k8s/a.yaml", "apiVersion: v1\nkind: Pod\n")
        self.write("main.tf", "")
        self.write("package.json", "{}")
        self.write(".env", "TOKEN=do-not-print")
        self.write(".env.example", "")
        self.write("node_modules/x/Dockerfile", "")
        run("git", "init", "-q", self.dir)
        run("git", "-C", self.dir, "add", "-f", ".env")
        result = script("devsecops-audit/scripts/detect_stack.py", self.dir, "--json")
        self.assertNotIn("do-not-print", result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["files"], {"sensitive_names": [".env"], "dockerfiles": ["Dockerfile"],
                                           "kubernetes": ["k8s/a.yaml"], "terraform": ["main.tf"]})
        gaps = " ".join(report["gaps"])
        for text in ("without a lockfile", ".dockerignore", ".terraform.lock.hcl", "tracked by Git: .env"):
            self.assertIn(text, gaps)
        for name in report["skills"]:
            self.assertTrue((SKILLS / name).is_dir())


class Shell(Temp):
    def test_kubectl_is_read_only(self):
        log = self.dir / "calls"
        stub = self.write("bin/kubectl", f"""#!/bin/sh
echo "$@" >> {log}
case "$*" in *"get pods"*"-o name"*) echo pod/web-1;; *"top pods"*) exit 1;; esac
""")
        stub.chmod(0o755)
        out = self.dir / "out"
        result = run(SKILLS / "kubernetes-troubleshooting/scripts/collect_diagnostics.sh", "-n", "shop", "-c", "ctx",
                     "-o", out, env={"PATH": f"{stub.parent}:{os.environ['PATH']}"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((out / "logs/web-1.log").exists())
        for call in log.read_text().splitlines():
            self.assertTrue(call.startswith("--context ctx "), call)
            verb = re.sub(r"^--context ctx --request-timeout=20s (-n shop )?", "", call).split()[0]
            self.assertIn(verb, ("get", "describe", "logs", "top", "rollout", "version"))
            self.assertNotRegex(call, r"\bsecrets?\b")

    @unittest.skipUnless(shutil.which("gitleaks"), "gitleaks is not installed")
    def test_secret_scan(self):
        tool = SKILLS / "secrets-leaks/scripts/scan_secrets.sh"
        git = lambda *a: run("git", "-C", self.dir, "-c", "user.name=t", "-c", "user.email=t@example.com", *a)
        git("init", "-q")
        self.write("a.txt", "hello")
        git("add", "."), git("commit", "-qm", "a")
        self.assertEqual(run(tool, "history", self.dir).returncode, 0)
        # Built at run time so that this file does not contain a token.
        token = "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
        self.write("b.txt", f"token = {token}")
        git("add", ".")
        self.assertEqual(run(tool, "staged", self.dir).returncode, 1)
        git("commit", "-qm", "b"), git("rm", "-q", "b.txt"), git("commit", "-qm", "c")
        self.assertEqual(run(tool, "files", self.dir).returncode, 0)
        result = run(tool, "history", self.dir)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(token, result.stdout + result.stderr)
        self.assertEqual(run(tool, "history", self.dir / "no").returncode, 2)


class Install(Temp):
    def install(self, *args):
        return run(ROOT / "install.sh", *args, env={"HOME": str(self.dir), "CLAUDE_CONFIG_DIR": ""})

    def test_cycle(self):
        total = len(list(SKILLS.iterdir()))
        claude, codex = self.dir / ".claude/skills", self.dir / ".agents/skills"
        self.assertEqual(self.install("--dry-run").returncode, 0)
        self.assertFalse(claude.exists())
        for mode in ((), (), ("--link",), ()):
            self.assertEqual(self.install(*mode).returncode, 0)
            for dest in (claude, codex):
                self.assertEqual(len(list(dest.glob("*/SKILL.md"))), total)
        self.assertEqual(self.install("--uninstall").returncode, 0)
        self.assertEqual(list(claude.iterdir()) + list(codex.iterdir()), [])
        self.assertEqual(len(list(SKILLS.iterdir())), total)

    def test_keeps_foreign_skill(self):
        mine = self.write(".claude/skills/threat-modeling/SKILL.md", "mine")
        self.assertEqual(self.install("--target", "claude").returncode, 1)
        self.install("--uninstall")
        self.assertEqual(mine.read_text(), "mine")

    def test_project_and_errors(self):
        (self.dir / "repo").mkdir()
        self.assertEqual(self.install("--project", self.dir / "repo", "--target", "codex", "--only", "secrets-leaks").returncode, 0)
        self.assertEqual([p.name for p in (self.dir / "repo/.agents/skills").iterdir()], ["secrets-leaks"])
        self.assertEqual(self.install("--only", "../x").returncode, 2)
        self.assertEqual(self.install("--target").returncode, 2)


if __name__ == "__main__":
    unittest.main()
