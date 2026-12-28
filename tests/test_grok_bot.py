#!/usr/bin/env python3
"""Unit tests for official/grok-bot (mocked local xAI Responses API + needs_input auth/resume)."""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "plugins" / "grok-bot"
sys.path.insert(0, str(PLUGIN_DIR))

import server as grok_server  # noqa: E402


class _MockXaiHandler(http.server.BaseHTTPRequestHandler):
    received_payloads: list[dict] = []
    status_code: int = 200

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length)
        payload = json.loads(raw.decode("utf-8"))
        self.__class__.received_payloads.append(payload)

        if self.__class__.status_code != 200:
            self.send_response(self.__class__.status_code)
            self.end_headers()
            self.wfile.write(b'{"error": "simulated"}')
            return

        resp_id = "resp_turn_2" if payload.get("previous_response_id") else "resp_turn_1"
        reply = {
            "id": resp_id,
            "model": payload.get("model", "grok-4"),
            "output_text": f"Deep research findings for: {payload.get('input')}",
            "output": [
                {
                    "type": "message",
                    "content": [
                        {
                            "type": "output_text",
                            "text": f"Deep research findings for: {payload.get('input')}",
                            "annotations": [
                                {"type": "url_citation", "title": "Official Spec", "url": "https://example.com/spec"}
                            ],
                        }
                    ],
                }
            ],
            "usage": {"input_tokens": 120, "output_tokens": 45},
        }
        encoded = json.dumps(reply).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class TestGrokBot(unittest.TestCase):
    def test_validate_api_base_blocks_remote_http_and_credentials(self) -> None:
        self.assertEqual(grok_server._validate_api_base("https://api.x.ai/v1/"), "https://api.x.ai/v1")
        self.assertEqual(grok_server._validate_api_base("http://127.0.0.1:9999/v1"), "http://127.0.0.1:9999/v1")
        with self.assertRaises(ValueError):
            grok_server._validate_api_base("http://api.x.ai/v1")
        with self.assertRaises(ValueError):
            grok_server._validate_api_base("https://user:pass@api.x.ai/v1")

    def test_missing_key_returns_honest_needs_input_auth_login(self) -> None:
        env = {"PATH": os.environ.get("PATH", ""), "SystemRoot": os.environ.get("SystemRoot", "")}
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"run_id": "r1", "prompt": "Check news"}},
            {"jsonrpc": "2.0", "id": 3, "method": "plugin/cancel", "params": {"run_id": "r1"}},
        ]
        proc = subprocess.run(
            [sys.executable, str(PLUGIN_DIR / "server.py")],
            input="\n".join(json.dumps(r) for r in requests) + "\n",
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=True,
        )
        msgs = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        by_id = {m["id"]: m["result"] for m in msgs if "id" in m}
        self.assertEqual(by_id[1]["auth_status"], "needs_login")
        self.assertEqual(by_id[2]["status"], "needs_input")
        self.assertEqual(by_id[2]["input_request"]["kind"], "auth_login")
        self.assertEqual(by_id[2]["input_request"]["action_url"], "https://console.x.ai/")
        self.assertTrue(by_id[3]["cancelled"])

    def test_live_mock_dispatch_and_multi_turn_resume_with_citations(self) -> None:
        _MockXaiHandler.received_payloads = []
        _MockXaiHandler.status_code = 200
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockXaiHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "SystemRoot": os.environ.get("SystemRoot", ""),
                    "XAI_API_KEY": "xai-test-secret-never-echo",
                    "GROK_BOT_API_BASE": f"http://127.0.0.1:{port}/v1",
                    "AO_PLUGIN_DATA_DIR": td,
                }
                requests = [
                    {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "plugin/dispatch",
                        "params": {"run_id": "r1", "target": "default", "prompt": "Research AI agents"},
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "plugin/resume",
                        "params": {
                            "run_id": "r2",
                            "target": "grok-x-search",
                            "remote_session_id": "resp_turn_1",
                            "user_input": "Focus on X posts",
                        },
                    },
                ]
                proc = subprocess.run(
                    [sys.executable, str(PLUGIN_DIR / "server.py")],
                    input="\n".join(json.dumps(r) for r in requests) + "\n",
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=10,
                    check=True,
                )
                self.assertNotIn("xai-test-secret-never-echo", proc.stdout + proc.stderr)
                msgs = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
                by_id = {m["id"]: m["result"] for m in msgs if "id" in m}
                self.assertEqual(by_id[1]["auth_status"], "authenticated")
                self.assertEqual(by_id[2]["status"], "completed")
                self.assertEqual(by_id[2]["remote_session_id"], "resp_turn_1")
                self.assertEqual(by_id[2]["citations"][0]["url"], "https://example.com/spec")
                self.assertEqual(by_id[3]["remote_session_id"], "resp_turn_2")
                self.assertEqual(_MockXaiHandler.received_payloads[1]["previous_response_id"], "resp_turn_1")
                self.assertTrue((pathlib.Path(td) / "sessions.json").is_file())
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_http_401_and_429_map_to_auth_login_and_availability_error(self) -> None:
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockXaiHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            env = {
                "PATH": os.environ.get("PATH", ""),
                "SystemRoot": os.environ.get("SystemRoot", ""),
                "XAI_API_KEY": "xai-invalid-key",
                "GROK_BOT_API_BASE": f"http://127.0.0.1:{port}/v1",
            }
            _MockXaiHandler.status_code = 401
            req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "plugin/dispatch", "params": {"run_id": "r1", "prompt": "hi"}}) + "\n"
            p1 = subprocess.run([sys.executable, str(PLUGIN_DIR / "server.py")], input=req, capture_output=True, text=True, env=env, timeout=10, check=True)
            res1 = [json.loads(l) for l in p1.stdout.splitlines() if l.strip() and "id" in json.loads(l)][0]["result"]
            self.assertEqual(res1["status"], "needs_input")
            self.assertEqual(res1["input_request"]["kind"], "auth_login")

            _MockXaiHandler.status_code = 429
            p2 = subprocess.run([sys.executable, str(PLUGIN_DIR / "server.py")], input=req, capture_output=True, text=True, env=env, timeout=10, check=True)
            err2 = [json.loads(l) for l in p2.stdout.splitlines() if l.strip() and "id" in json.loads(l)][0]["error"]
            self.assertEqual(err2["data"]["category"], "availability")
        finally:
            _MockXaiHandler.status_code = 200
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
