#!/usr/bin/env python3
"""Unit tests for official/gemini-app (mocked Gemini Interactions API + async polling + resume)."""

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
PLUGIN_DIR = REPO_ROOT / "plugins" / "gemini-app"
sys.path.insert(0, str(PLUGIN_DIR))

import server as gemini_server  # noqa: E402


class _MockInteractionsHandler(http.server.BaseHTTPRequestHandler):
    posts: list[dict] = []
    poll_count: int = 0
    status_code: int = 200
    headers_seen: list[str] = []

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_POST(self) -> None:  # noqa: N802
        self.__class__.headers_seen.append(self.headers.get("x-goog-api-key") or "")
        length = int(self.headers.get("Content-Length") or "0")
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        self.__class__.posts.append(payload)

        if self.__class__.status_code != 200:
            self.send_response(self.__class__.status_code)
            self.end_headers()
            self.wfile.write(b'{"error": {"message": "simulated"}}')
            return

        if payload.get("previous_interaction_id"):
            reply = {
                "id": "int_turn_2",
                "status": "completed",
                "agent": payload.get("agent") or payload.get("model"),
                "outputs": [{"text": f"Follow-up findings: {payload.get('input')}"}],
                "usage": {"total_input_tokens": 90, "total_output_tokens": 30},
            }
        else:
            # First call returns async in_progress so we test real polling
            reply = {"id": "int_turn_1", "status": "in_progress"}

        raw = json.dumps(reply).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        self.__class__.poll_count += 1
        reply = {
            "id": "int_turn_1",
            "status": "completed",
            "agent": "deep-research-pro-preview-12-2025",
            "outputs": [
                {
                    "text": "Deep research synthesis report.",
                    "citations": [{"web": {"title": "Gemini Docs", "uri": "https://ai.google.dev/gemini-api/docs"}}],
                }
            ],
            "usage": {"total_input_tokens": 200, "total_output_tokens": 80},
        }
        raw = json.dumps(reply).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TestGeminiApp(unittest.TestCase):
    def test_validate_api_base_blocks_remote_http_and_credentials(self) -> None:
        self.assertEqual(
            gemini_server._validate_api_base("https://generativelanguage.googleapis.com/v1beta/"),
            "https://generativelanguage.googleapis.com/v1beta",
        )
        self.assertEqual(gemini_server._validate_api_base("http://127.0.0.1:8888/v1beta"), "http://127.0.0.1:8888/v1beta")
        with self.assertRaises(ValueError):
            gemini_server._validate_api_base("http://generativelanguage.googleapis.com/v1beta")
        with self.assertRaises(ValueError):
            gemini_server._validate_api_base("https://u:p@generativelanguage.googleapis.com/v1beta")

    def test_missing_key_returns_honest_needs_input_auth_login(self) -> None:
        env = {"PATH": os.environ.get("PATH", ""), "SystemRoot": os.environ.get("SystemRoot", "")}
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"run_id": "r1", "prompt": "Research"}},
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
        self.assertEqual(by_id[2]["input_request"]["action_url"], "https://aistudio.google.com/apikey")
        self.assertTrue(by_id[3]["cancelled"])

    def test_async_polling_citations_resume_and_error_mapping(self) -> None:
        _MockInteractionsHandler.posts = []
        _MockInteractionsHandler.poll_count = 0
        _MockInteractionsHandler.status_code = 200
        _MockInteractionsHandler.headers_seen = []

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockInteractionsHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "SystemRoot": os.environ.get("SystemRoot", ""),
                    "GEMINI_API_KEY": "gemini-secret-never-echo",
                    "GEMINI_APP_API_BASE": f"http://127.0.0.1:{port}/v1beta",
                    "AO_PLUGIN_DATA_DIR": td,
                }
                reqs = [
                    {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"run_id": "r1", "prompt": "Analyze MCP"}},
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "plugin/resume",
                        "params": {"run_id": "r2", "remote_session_id": "int_turn_1", "user_input": "Add benchmarks"},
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
                self.assertNotIn("gemini-secret-never-echo", proc.stdout + proc.stderr)
                msgs = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
                by_id = {m["id"]: m["result"] for m in msgs if "id" in m}
                self.assertEqual(by_id[1]["auth_status"], "authenticated")
                self.assertEqual(by_id[2]["status"], "completed")
                self.assertGreaterEqual(_MockInteractionsHandler.poll_count, 1)
                self.assertEqual(by_id[2]["citations"][0]["url"], "https://ai.google.dev/gemini-api/docs")
                self.assertEqual(by_id[3]["remote_session_id"], "int_turn_2")
                self.assertEqual(_MockInteractionsHandler.posts[1]["previous_interaction_id"], "int_turn_1")
                self.assertEqual(_MockInteractionsHandler.headers_seen[0], "gemini-secret-never-echo")
                self.assertTrue((pathlib.Path(td) / "sessions.json").is_file())

                # HTTP 429 -> availability error
                _MockInteractionsHandler.status_code = 429
                req429 = json.dumps({"jsonrpc": "2.0", "id": 4, "method": "plugin/dispatch", "params": {"run_id": "r4", "prompt": "hi"}}) + "\n"
                p429 = subprocess.run([sys.executable, str(PLUGIN_DIR / "server.py")], input=req429, capture_output=True, text=True, env=env, timeout=10, check=True)
                err429 = [json.loads(l) for l in p429.stdout.splitlines() if l.strip() and "id" in json.loads(l)][0]["error"]
                self.assertEqual(err429["data"]["category"], "availability")
        finally:
            _MockInteractionsHandler.status_code = 200
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
