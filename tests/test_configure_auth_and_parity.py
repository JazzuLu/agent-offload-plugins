#!/usr/bin/env python3
"""Issue #18 tests: plugin/configure_auth, credentials.json fallback, top-level checkpoint_token & network allowlist parity."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlparse

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGINS_DIR = REPO_ROOT / "plugins"


def _rpc(plugin_dir: pathlib.Path, reqs: list[dict], *, data_dir: pathlib.Path) -> list[dict]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "AO_PLUGIN_DATA_DIR": str(data_dir),
    }
    payload = "\n".join(json.dumps(r, ensure_ascii=False) for r in reqs) + "\n"
    proc = subprocess.run(
        [sys.executable, str(plugin_dir / "server.py")],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
        encoding="utf-8",
    )
    if proc.returncode != 0:
        raise AssertionError(f"{plugin_dir.name} exited {proc.returncode}: {proc.stderr}")
    return [json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip() and '"id"' in ln]


class TestPluginParityAndConfigureAuth(unittest.TestCase):
    def test_all_four_plugins_configure_auth_and_credentials_fallback(self) -> None:
        cases = [
            ("gemini-app", {"GEMINI_API_KEY": "gm_test_key_123"}),
            ("websearch", {"TAVILY_API_KEY": "tvly_test_key_123"}),
            ("muse", {"MUSE_NODE_ID": "linux-a1b2c3", "MUSE_SDK_TOKEN": "mgst_tok", "MUSE_REFRESH_TOKEN": "rt_123"}),
            ("grok-bot", {"GROK_BOT_ACCESS_TOKEN": "eyJ_test_tok", "GROK_BOT_REFRESH_TOKEN": "rt_grok"}),
        ]
        for name, fields in cases:
            with self.subTest(plugin=name), tempfile.TemporaryDirectory() as td:
                pdir = PLUGINS_DIR / name
                ddir = pathlib.Path(td)
                manifest = json.loads((pdir / "ao-plugin.json").read_text(encoding="utf-8"))
                net_allow = {h.strip().lower() for h in manifest["trust"]["permissions"].get("network", [])}

                # 1. Unauthenticated dispatch -> needs_input with top-level checkpoint_token & allowlisted action_url
                r1 = _rpc(
                    pdir,
                    [
                        {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
                        {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"prompt": "test"}},
                    ],
                    data_dir=ddir,
                )
                self.assertEqual(r1[0]["result"]["auth_status"], "needs_login")
                disp = r1[1]["result"]
                self.assertEqual(disp["status"], "needs_input")
                self.assertTrue(isinstance(disp.get("checkpoint_token"), str) and disp["checkpoint_token"])
                action_url = (disp.get("input_request") or {}).get("action_url")
                if action_url:
                    host = (urlparse(action_url).hostname or "").lower()
                    self.assertIn(host, net_allow, f"{name} action_url host {host!r} missing from trust.permissions.network")

                # 2. plugin/configure_auth writes credentials.json (no env vars!)
                r2 = _rpc(
                    pdir,
                    [
                        {"jsonrpc": "2.0", "id": 1, "method": "plugin/configure_auth", "params": {"fields": fields}},
                        {"jsonrpc": "2.0", "id": 2, "method": "plugin/handshake", "params": {}},
                    ],
                    data_dir=ddir,
                )
                self.assertTrue(r2[0]["result"]["ok"])
                self.assertTrue((ddir / "credentials.json").is_file())
                if name != "grok-bot":
                    self.assertEqual(r2[1]["result"]["auth_status"], "authenticated")
                else:
                    # grok-bot handshake may attempt online quota check; verify credentials.json saved
                    saved = json.loads((ddir / "credentials.json").read_text(encoding="utf-8"))
                    self.assertEqual(saved.get("accessToken"), "eyJ_test_tok")


if __name__ == "__main__":
    unittest.main()
