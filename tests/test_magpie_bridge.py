#!/usr/bin/env python3
"""Unit tests for official/magpie-bridge (offline-safe, zero private auth reads)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "plugins" / "magpie-bridge"
sys.path.insert(0, str(PLUGIN_DIR))

import bridge  # noqa: E402


class TestMagpieBridge(unittest.TestCase):
    def test_redact_strips_user_email_and_secrets(self) -> None:
        raw = [
            {
                "provider": "grok",
                "name": "Grok",
                "kind": "subscription",
                "user": "alice@example.com",
                "api_key": "secret-123",
                "windows": [{"name": "7 days", "used": 10, "remaining": 90, "resetsAt": "2027-01-01T00:00:00Z"}],
            }
        ]
        md = bridge._format_quota_markdown(json.dumps(raw))
        self.assertIn("Grok", md)
        self.assertIn("90", md)
        self.assertNotIn("alice@example.com", md)
        self.assertNotIn("secret-123", md)

    def test_parse_tools_listing(self) -> None:
        sample = (
            "web-search\n"
            "  web_search           Search the web\n"
            "                       --query <text> (required)\n"
            "  web_fetch            Fetch a page\n"
            "settings\n"
            "  get_config           Show routing groups\n"
        )
        tools = bridge._parse_tools_listing(sample)
        names = [t["name"] for t in tools]
        self.assertEqual(names, ["web_search", "web_fetch", "get_config"])
        self.assertEqual(tools[0]["category"], "web-search")

    def test_discover_always_sets_shared_gateway_and_unobservable_model(self) -> None:
        with mock.patch.object(bridge, "_find_magpie_bin", return_value="/usr/local/bin/magpie"), \
             mock.patch.object(bridge, "_run_magpie", return_value=(0, "web-search\n  web_search  Search\n", "")):
            res = bridge._handle_discover()
        targets = res["targets"]
        ids = {t["id"] for t in targets}
        self.assertIn("default", ids)
        self.assertIn("quota", ids)
        self.assertIn("tool:web_search", ids)
        for t in targets:
            self.assertEqual(t["quota_isolation"], "shared_gateway")
            self.assertFalse(t["resolved_model_observable"])

    def test_stdio_rpc_conformance_dry_run_and_cancel(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "plugin/discover", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "plugin/dispatch",
                "params": {"run_id": "conformance-1", "target": "default", "prompt": "Conformance dry-run ping"},
            },
            {"jsonrpc": "2.0", "id": 4, "method": "plugin/cancel", "params": {"run_id": "conformance-1"}},
        ]
        stdin_blob = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(PLUGIN_DIR / "bridge.py")],
            input=stdin_blob,
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        msgs = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        by_id = {m["id"]: m["result"] for m in msgs if "id" in m}
        self.assertEqual(by_id[1]["protocol_version"], "2.0")
        self.assertTrue(len(by_id[2]["targets"]) >= 1)
        self.assertEqual(by_id[3]["status"], "completed")
        self.assertFalse(by_id[3]["usage"]["resolved_model_observable"])
        self.assertTrue(by_id[4]["cancelled"])

    def test_argument_injection_and_web_fetch_url_guards(self) -> None:
        with mock.patch.object(bridge, "_find_magpie_bin", return_value="/usr/local/bin/magpie"):
            with self.assertRaises(ValueError):
                bridge._handle_dispatch({"run_id": "r1", "target": "tool:web_fetch", "prompt": "--model=evil"})
            with self.assertRaises(ValueError):
                bridge._handle_dispatch({"run_id": "r2", "target": "tool:custom_tool", "prompt": "--flag=1"})


if __name__ == "__main__":
    unittest.main()
