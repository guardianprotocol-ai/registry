"""Exercise verification with disposable clients and an inert stdio server."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = "private-fixture-marker"


def server(mode):
    """Record methods only. No tools are executed, even if asked."""
    for line in sys.stdin:
        request = json.loads(line)
        method = request["method"]
        with open("methods", "a") as log:
            print(method, file=log)
        if method == "notifications/initialized":
            continue
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        if method == "initialize":
            reply["result"] = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                               "serverInfo": {"name": PRIVATE, "version": "1"}}
            if mode == "bad-init":
                del reply["result"]["serverInfo"]
        elif method == "tools/list":
            tool = {"name": PRIVATE, "inputSchema": {"type": "object"}}
            result = reply["result"] = {"tools": [tool]}
            if mode == "notify":
                print(json.dumps({"jsonrpc": "2.0", "method": "notifications/message",
                                  "params": {"level": "info", "data": PRIVATE}}))
            elif mode == "error":
                print(PRIVATE, file=sys.stderr)
                del reply["result"]
                reply["error"] = {"code": -32603, "message": PRIVATE}
            elif mode == "wrong-id":
                reply["id"] += 1
            elif mode == "empty":
                result["tools"] = []
            elif mode == "partial":
                result["nextCursor"] = PRIVATE
            elif mode == "malformed":
                result["tools"] = [None]
            elif mode == "duplicate":
                result["tools"].append(tool)
            elif mode == "bad-schema":
                tool["inputSchema"] = {"type": "string"}
            elif mode == "stall":
                time.sleep(4)
                Path("late").touch()
        print(json.dumps(reply), flush=True)


class Verify(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name)
        self.env = dict(os.environ, HOME=scratch.name, USERPROFILE=scratch.name,
                        GUARDIAN_HOME=str(self.home / "state"), PYTHONPATH=str(ROOT))
        self.config = self.home / ".claude.json"
        self.policy = self.home / "policy.json"
        self.policy.write_text('{"mode":"monitor"}')

    def entry(self, mode="healthy"):
        return {"command": sys.executable,
                "args": [str(ROOT / "run.py"), "--config", str(self.policy), "--",
                         sys.executable, str(Path(__file__).resolve()), "--server", mode],
                "cwd": str(self.home), "env": {"TEST_ONLY": PRIVATE}}

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "guardian_sensor", "verify", *args],
                              cwd=self.home, env=self.env, capture_output=True,
                              text=True, timeout=12)

    def report(self, entries, ready=False):
        self.config.write_text(json.dumps({"mcpServers": entries}))
        result = self.run_cli("--json", "--timeout", "6")
        self.assertEqual(result.returncode, 0 if ready else 1, result)
        self.assertEqual(result.stderr, "")
        self.assertNotIn(PRIVATE, result.stdout)
        self.assertNotIn(str(self.home), result.stdout)
        summary = json.loads(result.stdout)
        self.assertIs(summary["ready"], ready)
        return summary

    def test_rpc_error_is_not_a_successful_empty_listing(self):
        self.config.write_text(json.dumps({"mcpServers": {"fixture": self.entry("error")}}))
        result = self.run_cli()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertNotIn(PRIVATE, result.stdout + result.stderr)

    def test_timeout_bounds_the_wait_for_a_stalled_server(self):
        self.config.write_text(json.dumps({"mcpServers": {"fixture": self.entry("stall")}}))
        start = time.monotonic()
        result = self.run_cli("--timeout", "1")
        self.assertLess(time.monotonic() - start, 3.5)
        self.assertEqual(result.returncode, 1)
        self.assertIn("timed out", result.stdout)
        self.assertFalse((self.home / "late").exists())

    def test_valid_listing_after_a_notification_without_a_tool_call(self):
        report = self.report({PRIVATE: self.entry("notify")}, ready=True)
        self.assertEqual((report["wrapped"], report["tools"], report["failures"]), (1, 1, {}))
        self.assertEqual((self.home / "methods").read_text().splitlines(),
                         ["initialize", "notifications/initialized", "tools/list"])

    def test_failure_categories_are_closed_and_content_free(self):
        modes = ("error", "bad-init", "wrong-id", "malformed", "partial", "empty",
                 "duplicate", "bad-schema")
        entries = {PRIVATE + mode: self.entry(mode) for mode in modes}
        entries["broken"] = dict(self.entry(), cwd=str(self.home / PRIVATE))
        report = self.report(entries)
        self.assertEqual(report["failures"], {"rpc_error": 1, "invalid_initialize": 1,
                         "invalid_reply": 1, "invalid_tools": 3, "incomplete_list": 1,
                         "empty_list": 1, "start_failed": 1})
        self.assertEqual(report["tools"], 0)

    def test_no_servers_is_informational_unless_strict(self):
        self.assertEqual(self.run_cli().returncode, 0)
        self.assertEqual(self.run_cli("--strict").returncode, 1)
        self.assertEqual(self.report({})["wrapped"], 0)

    def test_partial_inventory_never_starts_an_unwrapped_command(self):
        bare = {"command": sys.executable, "args": ["-c", "open('ran', 'w').close()"]}
        decoy = dict(bare, args=bare["args"] + [str(ROOT / "run.py")])
        other = dict(self.entry(), command="unrelated-launcher")
        report = self.report({"ok": self.entry(), "bare": bare, PRIVATE: decoy, "other": other})
        self.assertEqual((report["bare"], report["wrapped"]), (3, 1))
        self.assertEqual(self.run_cli().returncode, 0)
        self.assertEqual(self.run_cli("--strict").returncode, 1)
        self.assertFalse((self.home / "ran").exists())

    def test_unreadable_manual_and_malformed_configs_cannot_disappear(self):
        cursor = self.home / ".cursor"
        cursor.mkdir()
        settings = cursor / "mcp.json"
        settings.write_text("{" + PRIVATE)
        codex = self.home / ".codex"
        codex.mkdir()
        (codex / "config.toml").write_text('[mcp_servers.example]\ncommand = "unused"\n')
        report = self.report({"ok": self.entry(), PRIVATE: None})
        # Without tomllib a present TOML file is unknown, never empty.
        self.assertEqual(report["manual"] + report["invalid_configs"], 3)
        self.assertEqual(report["tools"], 1)
        self.assertEqual(settings.read_text(), "{" + PRIVATE)

    def test_nonpositive_timeout_rejected_before_launch(self):
        self.config.write_text(json.dumps({"mcpServers": {"fixture": self.entry()}}))
        self.assertEqual(self.run_cli("--timeout", "0").returncode, 2)
        self.assertFalse((self.home / "methods").exists())


if __name__ == "__main__":
    if sys.argv[1:2] == ["--server"]:
        server(sys.argv[2])
    else:
        unittest.main()
