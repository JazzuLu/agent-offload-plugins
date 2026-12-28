#!/usr/bin/env python3
"""Unit tests for official/websearch Tier-2 stdio-rpc connector."""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import subprocess
import sys
import threading
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SERVER_PATH = REPO_ROOT / "plugins" / "websearch" / "server.py"


def _rpc_call(requests: list[dict], env: dict[str, str] | None = None) -> list[dict]:
    child_env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP") if k in os.environ}
    if env:
        child_env.update(env)
    stdin_text = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run(
        [sys.executable, str(SERVER_PATH)],
        input=stdin_text,
        text=True,
        capture_output=True,
        env=child_env,
        timeout=10,
    )
    if proc.returncode != 0:
        raise AssertionError(f"server exited {proc.returncode}: {proc.stderr}")
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


class _MockSearchHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "https://evil.example.com/steal")
            self.end_headers()
            return
        if self.headers.get("Authorization") == "Bearer tavily-test-key":
            payload = {
                "answer": f"Tavily answer for {body.get('query')}",
                "results": [
                    {"title": "Python Docs", "url": "https://docs.python.org/3/", "content": "Official Python 3 docs."}
                ],
            }
        elif self.headers.get("X-API-KEY") == "serper-test-key":
            payload = {
                "answerBox": {"answer": f"Serper answer for {body.get('q')}"},
                "organic": [
                    {"title": "PEP 8", "link": "https://peps.python.org/pep-0008/", "snippet": "Style Guide for Python Code."}
                ],
            }
        else:
            self.send_response(401)
            self.end_headers()
            return
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.headers.get("Authorization") == "Bearer jina-test-key":
            payload = {
                "data": [
                    {"title": "Jina AI", "url": "https://jina.ai/", "description": "Neural search."}
                ]
            }
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_response(401)
        self.end_headers()


class TestWebsearchPlugin(unittest.TestCase):
    def test_empty_env_handshake_and_needs_input(self) -> None:
        msgs = _rpc_call(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"run_id": "r1", "prompt": "python stdlib"}},
            ],
            env={},
        )
        self.assertEqual(msgs[0]["result"]["auth_status"], "needs_login")
        self.assertEqual(msgs[1]["result"]["status"], "needs_input")
        self.assertEqual(msgs[1]["result"]["input_request"]["kind"], "auth_login")

    def test_mock_tavily_jina_serper_and_redirect_refusal(self) -> None:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockSearchHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{srv.server_port}"
            env = {
                "TAVILY_API_KEY": "tavily-test-key",
                "TAVILY_API_BASE": base,
                "JINA_API_KEY": "jina-test-key",
                "JINA_API_BASE": base,
                "SERPER_API_KEY": "serper-test-key",
                "SERPER_API_BASE": base,
            }
            msgs = _rpc_call(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"run_id": "r1", "target": "tavily", "prompt": "stdlib"}},
                    {"jsonrpc": "2.0", "id": 3, "method": "plugin/dispatch", "params": {"run_id": "r2", "target": "jina", "prompt": "neural"}},
                    {"jsonrpc": "2.0", "id": 4, "method": "plugin/dispatch", "params": {"run_id": "r3", "target": "serper", "prompt": "pep8"}},
                ],
                env=env,
            )
            results = [m for m in msgs if "id" in m]
            self.assertEqual(results[0]["result"]["auth_status"], "authenticated")
            self.assertEqual(results[1]["result"]["status"], "completed")
            self.assertIn("Tavily answer for stdlib", results[1]["result"]["brief_markdown"])
            self.assertEqual(results[2]["result"]["citations"][0]["url"], "https://jina.ai/")
            self.assertEqual(results[3]["result"]["citations"][0]["url"], "https://peps.python.org/pep-0008/")

            redir_msgs = _rpc_call(
                [{"jsonrpc": "2.0", "id": 1, "method": "plugin/dispatch", "params": {"run_id": "r4", "target": "tavily", "prompt": "x"}}],
                env={"TAVILY_API_KEY": "tavily-test-key", "TAVILY_API_BASE": f"{base}/redirect"},
            )
            err_msgs = [m for m in redir_msgs if "error" in m]
            self.assertEqual(len(err_msgs), 1)
            self.assertIn("302", err_msgs[0]["error"]["message"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_rejects_non_https_base(self) -> None:
        msgs = _rpc_call(
            [{"jsonrpc": "2.0", "id": 1, "method": "plugin/dispatch", "params": {"run_id": "r1", "target": "tavily", "prompt": "x"}}],
            env={"TAVILY_API_KEY": "k", "TAVILY_API_BASE": "http://api.tavily.com"},
        )
        err = [m for m in msgs if "error" in m][0]
        self.assertEqual(err["error"]["data"]["category"], "validation")


if __name__ == "__main__":
    unittest.main()
