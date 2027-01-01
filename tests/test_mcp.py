"""Protocol and tools of the MCP server, over a real stdio process."""
import json
import os
import shutil
import subprocess
import sys
import unittest
from unittest import mock

from test_package import PLUGIN, ROOT, SKILLS, Temp

META = "io.modelcontextprotocol/"


class Mcp(Temp):
    def talk(self, *messages, args=(), raw=b""):
        """Send every message, close stdin, and return the answers by id."""
        stream = b"".join(json.dumps({"jsonrpc": "2.0", **m}).encode() + b"\n" for m in messages) + raw
        done = subprocess.run([sys.executable, str(PLUGIN / "mcp/server.py"), *map(str, args)],
                              input=stream, capture_output=True, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        return {m["id"]: m for m in map(json.loads, done.stdout.splitlines())}

    def ask(self, method, params=None, modern=True, args=()):
        params = dict(params or {})
        if modern:
            params["_meta"] = {META + "protocolVersion": "2026-07-28", META + "clientCapabilities": {}}
        return self.talk({"id": 1, "method": method, "params": params}, args=args)[1]

    def call(self, name, args=(), /, **values):
        result = self.ask("tools/call", {"name": name, "arguments": values}, args=args)["result"]
        return result.get("structuredContent") if not result["isError"] else result["content"][0]["text"]

    def test_modern(self):
        result = self.ask("server/discover")["result"]
        self.assertEqual(result["resultType"], "complete")
        self.assertIn("2026-07-28", result["supportedVersions"])
        self.assertEqual(set(result["capabilities"]), {"tools", "prompts", "resources"})
        self.assertIn(META + "serverInfo", result["_meta"])
        listing = self.ask("tools/list")["result"]
        self.assertTrue({"ttlMs", "cacheScope", "resultType"} <= set(listing))
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in listing["tools"]))
        self.assertEqual(self.ask("nope")["error"]["code"], -32601)
        self.assertEqual(self.ask("ping")["error"]["code"], -32601)
        error = self.ask("tools/list", {"_meta": {META + "protocolVersion": "1900-01-01"}}, modern=False)["error"]
        self.assertEqual((error["code"], error["data"]["requested"]), (-32022, "1900-01-01"))

    def test_legacy(self):
        for asked, got in (("2025-06-18", "2025-06-18"), ("1999-01-01", "2025-11-25")):
            answers = self.talk({"id": "a", "method": "initialize", "params": {"protocolVersion": asked}},
                                {"method": "notifications/initialized"}, {"id": 2, "method": "ping"},
                                {"id": 3, "method": "tools/list"})
            self.assertEqual(answers["a"]["result"]["protocolVersion"], got)
            self.assertEqual(answers[2]["result"], {})
            self.assertNotIn("resultType", answers[3]["result"])
            self.assertEqual(len(answers), 3)

    def test_survives_bad_input(self):
        answers = self.talk({"id": 1, "method": "tools/call", "params": [1]}, {"id": 2, "method": "ping"},
                            {"id": 3, "method": "tools/call", "params": {"name": "__init__"}}, raw=b"{oops\n[]\n")
        self.assertEqual(answers[1]["error"]["code"], -32602)
        self.assertEqual(answers[2]["result"], {})
        self.assertEqual(answers[3]["error"]["code"], -32602)
        self.assertIn(None, answers)

    def test_skills(self):
        names = {p.name for p in SKILLS.iterdir()}
        self.assertEqual({p["name"] for p in self.ask("prompts/list")["result"]["prompts"]}, names)
        for resource in self.ask("resources/list")["result"]["resources"][:3]:
            self.assertTrue(self.ask("resources/read", {"uri": resource["uri"]})["result"]["contents"][0]["text"])
        prompt = self.ask("prompts/get", {"name": "secrets-leaks", "arguments": {"task": "XYZ"}})["result"]
        self.assertTrue(prompt["messages"][0]["content"]["text"].endswith("XYZ"))
        self.assertIn("rotation.md", str(self.call("read_skill", name="secrets-leaks")["files"]))
        self.assertIn("unknown file", self.call("read_skill", name="secrets-leaks", file="../../mcp/server.py"))
        bad = self.ask("resources/read", {"uri": "skill://devsecops/secrets-leaks/../x"})
        self.assertEqual(bad["error"]["code"], -32602)
        limited = self.ask("server/discover", args=["--tools-only"])["result"]["capabilities"]
        self.assertEqual(set(limited), {"tools"})

    def test_tools(self):
        self.write(".github/workflows/a.yml", "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n      - uses: a/b@v1\n")
        plan = self.write("plan.json", {"format_version": "1", "planned_values": {}, "resource_changes": [
            {"address": "aws_db_instance.x", "type": "aws_db_instance", "change": {"actions": ["delete"]}}]})
        report = self.write("t.json", {"SchemaVersion": 2, "Results": [{"Vulnerabilities": [
            {"VulnerabilityID": f"CVE-{i}", "PkgName": "p", "Severity": "HIGH"} for i in range(3)]}]})
        root = str(self.dir)
        self.assertIn("github_workflows", self.call("detect_stack", path=root)["files"])
        self.assertEqual(self.call("audit_workflows", path=root)["findings"][0]["rule"], "unpinned-action")
        self.assertEqual(self.call("review_terraform_plan", path=str(plan))["findings"][0]["severity"], "critical")
        out = self.call("triage_vulnerabilities", reports=[str(report)], limit=2)
        self.assertEqual((out["total"], out["omitted"], len(out["findings"])), (3, 1, 2))
        policy = {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
        self.assertEqual(self.call("audit_iam_policy", policy=policy)["findings"][0]["rule"], "admin")
        self.assertIn("43.2 minutes", self.call("slo_burn_rates", slo=99.9)["summary"])
        self.assertIn("ErrorBudgetBurn", self.call("slo_burn_rates", slo=99.9, service="a", total="t", errors="e")["prometheus_rules"])

    def test_kubernetes(self):
        stub = self.write("bin/kubectl", """#!/bin/sh
case "$*" in *"get pods"*"-o name"*) echo pod/web-1;; *--previous*) echo boom;; *) echo ok;; esac
""")
        stub.chmod(0o755)
        with mock.patch.dict(os.environ, {"PATH": f"{stub.parent}:{os.environ['PATH']}"}):
            out = self.call("kubernetes_diagnostics", namespace="shop", context="ctx")
        self.assertEqual(out["files"]["logs/web-1.previous.log"], "boom\n")
        self.assertEqual(out["omitted"], [])

    @unittest.skipUnless(shutil.which("gitleaks"), "gitleaks is not installed")
    def test_secrets(self):
        token = "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
        self.write("b.txt", f"token = {token}")
        out = self.call("scan_secrets", path=str(self.dir), mode="files")
        self.assertEqual(out["total"], 1)
        self.assertTrue(out["findings"][0]["file"].endswith("b.txt"))
        self.assertNotIn(token, json.dumps(out))
        (self.dir / "b.txt").unlink()
        self.assertEqual(self.call("scan_secrets", path=str(self.dir), mode="files")["total"], 0)

    def test_rejected_arguments(self):
        for name, values, expected in (
                ("detect_stack", {"path": "."}, "absolute"), ("detect_stack", {}, "missing"),
                ("detect_stack", {"path": "/", "x": 1}, "unknown argument"),
                ("detect_stack", {"path": 3}, "type string"), ("detect_stack", {"path": "/nope"}, "does not exist"),
                ("kubernetes_diagnostics", {"namespace": "-A", "context": "c"}, "invalid namespace"),
                ("kubernetes_diagnostics", {"namespace": "a", "context": "--kubeconfig=x"}, "invalid context"),
                ("scan_secrets", {"path": "/", "mode": "x"}, "invalid mode"), ("audit_iam_policy", {}, "either")):
            with self.subTest(name=name, values=values):
                self.assertIn(expected, self.call(name, **values))

    def test_allow_dir(self):
        inside, outside = self.dir / "in", self.dir / "out"
        inside.mkdir(), outside.mkdir()
        (inside / "link").symlink_to(outside)
        limit = ["--allow-dir", inside]
        self.assertIsInstance(self.call("detect_stack", limit, path=str(inside)), dict)
        for path in (outside, inside / "link", inside / ".." / "out", f"{inside}-other"):
            self.assertIn("outside", self.call("detect_stack", limit, path=str(path)))

    def test_manifests_start_the_server(self):
        for folder, root in ((".claude-plugin", str(PLUGIN)), (".codex-plugin", None)):
            config = json.loads((PLUGIN / folder / "plugin.json").read_text())["mcpServers"]["devsecops"]
            args = [a.replace("${CLAUDE_PLUGIN_ROOT}", root or "") for a in config["args"]]
            done = subprocess.run([config["command"], *args], input=b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n',
                                  capture_output=True, cwd=PLUGIN if root is None else ROOT, timeout=30)
            self.assertEqual(json.loads(done.stdout)["result"], {})


if __name__ == "__main__":
    unittest.main()
