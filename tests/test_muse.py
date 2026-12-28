#!/usr/bin/env python3
"""Unit tests for official/muse (mocked Meta Model API + multi-turn resume + auth_login)."""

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
PLUGIN_DIR = REPO_ROOT / "plugins" / "muse"
sys.path.insert(0, str(PLUGIN_DIR))

import server as muse_server  # noqa: E402


class _MockMetaHandler(http.server.BaseHTTPRequestHandler):
    received_payloads: list[dict] = []
    status_code: int = 200

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        self.__class__.received_payloads.append(payload)

        if self.__class__.status_code != 200:
            self.send_response(self.__class__.status_code)
            self.end_headers()
            self.wfile.write(b'{"error": "simulated"}')
            return

        rid = "muse_resp_2" if payload.get("previous_response_id") else "muse_resp_1"
        reply = {
            "id": rid,
            "model": payload.get("model", "muse-spark"),
            "output_text": f"Muse research brief: {payload.get('input')}",
            "citations": [{"title": "Meta Dev", "url": "https://dev.meta.ai/docs"}],
            "usage": {"input_tokens": 110, "output_tokens": 55},
        }
        raw = json.dumps(reply).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TestMusePlugin(unittest.TestCase):
    def test_validate_api_base_blocks_remote_http_and_credentials(self) -> None:
        self.assertEqual(muse_server._validate_api_base("https://api.meta.ai/v1/"), "https://api.meta.ai/v1")
        self.assertEqual(muse_server._validate_api_base("http://127.0.0.1:7777/v1"), "http://127.0.0.1:7777/v1")
        with self.assertRaises(ValueError):
            muse_server._validate_api_base("http://api.meta.ai/v1")
        with self.assertRaises(ValueError):
            muse_server._validate_api_base("https://user:pass@api.meta.ai/v1")

    def test_missing_key_returns_honest_needs_input_auth_login(self) -> None:
        env = {"PATH": os.environ.get("PATH", ""), "SystemRoot": os.environ.get("SystemRoot", "")}
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"run_id": "r1", "prompt": "Check docs"}},
            {"jsonrpc": "2.0", "id": 3, "method": "plugin/cancel", "params": {"run_id": "r1"}},
        ]
        proc = subprocess.run(
            [sys.executable, str(PLUGIN_DIR / "server.py")],
            input="\n".join(json.dumps(r) for r in reqs) + "\n",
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
        self.assertEqual(by_id[2]["input_request"]["action_url"], "https://dev.meta.ai/")
        self.assertTrue(by_id[3]["cancelled"])

    def test_live_mock_dispatch_resume_and_401_429_mapping(self) -> None:
        _MockMetaHandler.received_payloads = []
        _MockMetaHandler.status_code = 200
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockMetaHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "SystemRoot": os.environ.get("SystemRoot", ""),
                    "MODEL_API_KEY": "meta-secret-never-echo",
                    "MUSE_API_BASE": f"http://127.0.0.1:{port}/v1",
                    "AO_PLUGIN_DATA_DIR": td,
                }
                reqs = [
                    {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"run_id": "r1", "target": "default", "prompt": "Research OSS"}},
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "plugin/resume",
                        "params": {"run_id": "r2", "target": "muse-wonder", "remote_session_id": "muse_resp_1", "user_input": "Expand"},
                    },
                ]
                proc = subprocess.run(
                    [sys.executable, str(PLUGIN_DIR / "server.py")],
                    input="\n".join(json.dumps(r) for r in reqs) + "\n",
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=10,
                    check=True,
                )
                self.assertNotIn("meta-secret-never-echo", proc.stdout + proc.stderr)
                msgs = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
                by_id = {m["id"]: m["result"] for m in msgs if "id" in m}
                self.assertEqual(by_id[1]["auth_status"], "authenticated")
                self.assertEqual(by_id[2]["status"], "completed")
                self.assertEqual(by_id[2]["citations"][0]["url"], "https://dev.meta.ai/docs")
                self.assertEqual(by_id[3]["remote_session_id"], "muse_resp_2")
                self.assertEqual(_MockMetaHandler.received_payloads[1]["previous_response_id"], "muse_resp_1")
                self.assertEqual(_MockMetaHandler.received_payloads[1]["model"], "muse-wonder-1.0")
                self.assertTrue((pathlib.Path(td) / "sessions.json").is_file())

                _MockMetaHandler.status_code = 401
                req = json.dumps({"jsonrpc": "2.0", "id": 4, "method": "plugin/dispatch", "params": {"run_id": "r4", "prompt": "hi"}}) + "\n"
                p401 = subprocess.run([sys.executable, str(PLUGIN_DIR / "server.py")], input=req, capture_output=True, text=True, env=env, timeout=10, check=True)
                res401 = [json.loads(l) for l in p401.stdout.splitlines() if l.strip() and "id" in json.loads(l)][0]["result"]
                self.assertEqual(res401["input_request"]["kind"], "auth_login")

                _MockMetaHandler.status_code = 429
                p429 = subprocess.run([sys.executable, str(PLUGIN_DIR / "server.py")], input=req, capture_output=True, text=True, env=env, timeout=10, check=True)
                err429 = [json.loads(l) for l in p429.stdout.splitlines() if l.strip() and "id" in json.loads(l)][0]["error"]
                self.assertEqual(err429["data"]["category"], "availability")
        finally:
            _MockMetaHandler.status_code = 200
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
