#!/usr/bin/env python3
"""Unit tests for official/grok-bot v0.2.0 (Cloud PKCE/Connect + sand-host Gateway + Routine Webhook)."""

from __future__ import annotations

import base64
import http.server
import importlib.util
import io
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "plugins" / "grok-bot"
sys.path.insert(0, str(PLUGIN_DIR))

import cloud_client as cc  # noqa: E402
import gateway_client as gc  # noqa: E402


def _b64_entry(obj: dict) -> str:
    return base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")


def _connect_frame(obj: dict, flags: int = 0) -> bytes:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return struct.pack(">BI", flags, len(raw)) + raw


class _MockGrokBotServer(http.server.BaseHTTPRequestHandler):
    poll_ready: bool = False
    forced_status: int | None = None
    watch_returns_reply: bool = True
    watch_hang_first_stream: bool = False
    agent_status_busy: bool = False
    agent_status_detail: str = "Checking live docs"
    send_status_code: int = 2  # 2=accepted, 1=not-found, 3=rejected, 4=pending
    settlement_outcome: object = None
    settlement_at_ms: int = 0
    sent_messages: list[dict] = []
    webhook_payloads: list[dict] = []
    gateway_messages: list[dict] = []
    seen_auth_headers: list[str] = []
    status_poll_count: int = 0

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _write_json(self, status: int, obj: object) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/health":
            self._write_json(200, {"ok": True})
            return
        if parsed.path == "/auth/poll":
            if not self.__class__.poll_ready:
                self._write_json(404, {"error": "pending"})
                return
            self._write_json(
                200,
                {
                    "accessToken": "gb-secret-token-never-echo",
                    "refreshToken": "gb-refresh-never-echo",
                    "selectedTeamId": 42,
                },
            )
            return
        self._write_json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length else b""
        auth = self.headers.get("Authorization") or ""
        if auth:
            self.__class__.seen_auth_headers.append(auth)

        if self.__class__.forced_status is not None and not self.path.startswith("/auth/"):
            self._write_json(self.__class__.forced_status, {"error": "forced"})
            return

        if self.path == "/aiserver.v1.DashboardService/GetMe":
            self._write_json(200, {"userId": "u-1", "email": "alice@example.com"})
            return
        if self.path == "/aiserver.v1.DashboardService/GetSandUsageStatus":
            self._write_json(
                200,
                {
                    "grokPlanLabel": "SuperGrok",
                    "usagePercent": 12.5,
                    "hasAvailableUsage": True,
                    "nextResetTimestampUtc": "2027-01-08T00:00:00Z",
                },
            )
            return
        if self.path == "/aiserver.v1.GrokBotService/EnsureSandBox":
            self._write_json(200, {"runState": 3})
            return
        if self.path == "/aiserver.v1.GrokBotService/ListGrokBotAgents":
            self._write_json(
                200,
                {
                    "agents": [
                        {
                            "agentId": "bot-alpha-1",
                            "name": "Research Teammate",
                            "description": "Cloud web & X research bot",
                            "role": "research",
                            "kind": "1",
                            "viewerSessionId": "sess-1",
                        },
                        {
                            "agentId": "room-99",
                            "name": "Team Room",
                            "kind": "GROK_BOT_AGENT_KIND_ROOM",
                            "viewerSessionId": "sess-room",
                        },
                    ]
                },
            )
            return
        if self.path == "/aiserver.v1.GrokBotService/GetGrokBotSendStatus":
            self._write_json(200, {"status": self.__class__.send_status_code})
            return
        if self.path == "/aiserver.v1.GrokBotService/ListGrokBotAgentStatuses":
            self.__class__.status_poll_count += 1
            busy = self.__class__.agent_status_busy
            live_obj: dict = {
                "agentId": "bot-alpha-1",
                "isRunning": busy,
                "hasRunningSubagents": busy,
                "updatedAtMs": str(int(__import__("time").time() * 1000)),
                "staleAfterMs": "90000",
                "activity": {"kind": "tool", "tool": "SetStatus", "detail": self.__class__.agent_status_detail},
            }
            if self.__class__.settlement_outcome is not None:
                live_obj["lastTurnSettlement"] = {
                    "outcome": self.__class__.settlement_outcome,
                    "settledAtMs": str(self.__class__.settlement_at_ms),
                }
            self._write_json(
                200,
                {
                    "statuses": [
                        {
                            "agentId": "bot-alpha-1",
                            "isRunning": busy,
                            "live": live_obj,
                            "client": {"lastMessagePreview": "working..."},
                        }
                    ]
                },
            )
            return
        if self.path == "/aiserver.v1.GrokBotService/ListGrokBotTranscriptEntries":
            self._write_json(200, {"generation": 1, "entries": [{"seq": "10", "updatedSeq": "10"}]})
            return
        if self.path == "/aiserver.v1.GrokBotService/SendGrokBotUserMessage":
            payload = json.loads(raw.decode("utf-8"))
            self.__class__.sent_messages.append(payload)
            self._write_json(200, {"delivery": 1, "dispatched": True})
            return
        if self.path == "/aiserver.v1.GrokBotService/WatchGrokBotTranscripts":
            # Parse incoming Connect frame
            flags, flen = struct.unpack(">BI", raw[:5])
            assert flags == 0
            req_body = json.loads(raw[5 : 5 + flen].decode("utf-8"))
            cursor = req_body["cursors"][0]
            bot_id = cursor["agentId"]
            session_id = cursor["sessionId"]
            last_msg = self.__class__.sent_messages[-1] if self.__class__.sent_messages else {}
            sent_mid = last_msg.get("messageId", "m-0")
            sent_text = last_msg.get("text", "")

            if self.__class__.watch_hang_first_stream:
                self.__class__.watch_hang_first_stream = False
                # Hold stream briefly to trigger a staged probe slice
                import time as _t

                self.send_response(200)
                self.send_header("Content-Type", "application/connect+json")
                self.end_headers()
                self.wfile.write(_connect_frame({"connected": {"serverTimeMs": "1000"}}))
                self.wfile.flush()
                _t.sleep(1.2)
                return

            frames = [
                _connect_frame({"connected": {"serverTimeMs": "1000"}}),
                _connect_frame({"boxState": {"snapshot": True, "state": {"runState": "running"}}}),
                _connect_frame(
                    {
                        "agentState": {
                            "snapshot": False,
                            "live": [
                                {
                                    "agentId": bot_id,
                                    "sessionId": session_id,
                                    "isRunning": True,
                                    "activity": {"detail": self.__class__.agent_status_detail},
                                }
                            ],
                        }
                    }
                ),
            ]
            if self.__class__.watch_returns_reply:
                frames.extend(
                    [
                        _connect_frame({"computerActions": {"actions": [{"agentId": bot_id, "kind": "browser"}]}}),
                        _connect_frame(
                            {
                                "rows": {
                                    "agentId": bot_id,
                                    "sessionId": session_id,
                                    "generation": 1,
                                    "entries": [
                                        {
                                            "seq": "11",
                                            "updatedSeq": "11",
                                            "entryId": sent_mid,
                                            "body": _b64_entry(
                                                {
                                                    "kind": "send-message",
                                                    "id": sent_mid,
                                                    "role": "user",
                                                    "message": {"type": "text", "content": sent_text},
                                                }
                                            ),
                                        },
                                        {
                                            "seq": "12",
                                            "updatedSeq": "12",
                                            "entryId": "reply-1",
                                            "body": _b64_entry(
                                                {
                                                    "kind": "send-message",
                                                    "id": "reply-1",
                                                    "message": {
                                                        "type": "text",
                                                        "content": f"Cloud Bot completed: {sent_text}",
                                                    },
                                                }
                                            ),
                                        },
                                    ],
                                }
                            }
                        ),
                        _connect_frame(
                            {
                                "agentState": {
                                    "snapshot": False,
                                    "live": [
                                        {
                                            "agentId": bot_id,
                                            "sessionId": session_id,
                                            "isRunning": False,
                                            "isComposingMessage": False,
                                            "hasRunningSubagents": False,
                                        }
                                    ],
                                }
                            }
                        ),
                    ]
                )
            frames.append(_connect_frame({}, flags=2))
            blob = b"".join(frames)
            self.send_response(200)
            self.send_header("Content-Type", "application/connect+json")
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)
            return

        # Mode B: sand-host HTTP Gateway endpoints
        if self.path == "/api/listAgents":
            self._write_json(200, [{"id": "gw-bot-1", "name": "Local Sand Bot", "isGroup": False}])
            return
        if self.path == "/api/sendMessage":
            payload = json.loads(raw.decode("utf-8"))
            self.__class__.gateway_messages.append(payload)
            self._write_json(200, {"reply": f"Gateway reply for: {payload.get('message')}"})
            return

        # Mode C: Routine Webhook & Bridge endpoints
        if self.path == "/automations/webhook/test":
            payload = json.loads(raw.decode("utf-8"))
            self.__class__.webhook_payloads.append(payload)
            self._write_json(200, {"ok": True, "run_id": "wh-run-7"})
            return
        if self.path == "/bridge/ask":
            payload = json.loads(raw.decode("utf-8"))
            self.__class__.webhook_payloads.append(payload)
            self._write_json(200, {"answer_text": f"Bridge sync answer: {payload.get('prompt')}", "run_id": "br-9"})
            return

        self._write_json(404, {"error": f"unknown path {self.path}"})


def _run_rpc(requests: list[dict], env: dict[str, str]) -> tuple[list[dict], list[dict], str]:
    proc = subprocess.run(
        [sys.executable, str(PLUGIN_DIR / "server.py")],
        input="\n".join(json.dumps(r) for r in requests) + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=15,
        check=True,
    )
    responses: list[dict] = []
    notifications: list[dict] = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        msg = json.loads(line)
        if "id" in msg:
            responses.append(msg)
        else:
            notifications.append(msg)
    return responses, notifications, proc.stdout + proc.stderr


class TestGrokBotV02(unittest.TestCase):
    def setUp(self) -> None:
        _MockGrokBotServer.poll_ready = False
        _MockGrokBotServer.forced_status = None
        _MockGrokBotServer.watch_returns_reply = True
        _MockGrokBotServer.watch_hang_first_stream = False
        _MockGrokBotServer.agent_status_busy = False
        _MockGrokBotServer.agent_status_detail = "Checking live docs"
        _MockGrokBotServer.send_status_code = 2
        _MockGrokBotServer.settlement_outcome = None
        _MockGrokBotServer.settlement_at_ms = 0
        _MockGrokBotServer.sent_messages = []
        _MockGrokBotServer.webhook_payloads = []
        _MockGrokBotServer.gateway_messages = []
        _MockGrokBotServer.seen_auth_headers = []
        _MockGrokBotServer.status_poll_count = 0
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGrokBotServer)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _base_env(self, extra: dict[str, str]) -> dict[str, str]:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "SystemRoot": os.environ.get("SystemRoot", ""),
        }
        env.update(extra)
        return env

    def test_url_validators_enforce_security_boundaries(self) -> None:
        self.assertEqual(cc.validate_api_origin(None), "https://api2.cursor.sh")
        self.assertEqual(cc.validate_api_origin("https://api2.cursor.sh/"), "https://api2.cursor.sh")
        self.assertEqual(cc.validate_api_origin("http://127.0.0.1:9999"), "http://127.0.0.1:9999")
        with self.assertRaises(ValueError):
            cc.validate_api_origin("https://evil.example.com")
        with self.assertRaises(ValueError):
            cc.validate_api_origin("http://api2.cursor.sh")
        with self.assertRaises(ValueError):
            cc.validate_api_origin("https://user:pass@api2.cursor.sh")

        self.assertEqual(gc.validate_gateway_url("http://my-bot.tailnet.ts.net:1340/"), "http://my-bot.tailnet.ts.net:1340")
        self.assertEqual(gc.validate_gateway_url("http://10.0.0.5:1340"), "http://10.0.0.5:1340")
        self.assertEqual(gc.validate_gateway_url("http://100.86.143.89:1340"), "http://100.86.143.89:1340")
        with self.assertRaises(ValueError):
            gc.validate_gateway_url("http://public.example.com:1340")
        with self.assertRaises(ValueError):
            gc.validate_gateway_url("https://169.254.169.254/latest/meta-data")
        with self.assertRaises(ValueError):
            gc.validate_gateway_url("http://169.254.169.254/latest/meta-data")
        with self.assertRaises(ValueError):
            gc.validate_webhook_url("http://api2.cursor.sh/automations/webhook/abc")
        with self.assertRaises(ValueError):
            gc.validate_webhook_url("https://169.254.169.254/hook")
        with self.assertRaises(ValueError):
            gc.validate_webhook_url("https://127.0.0.1/hook")

    def test_connect_json_frame_codec(self) -> None:
        raw = cc.encode_connect_frame({"hello": "world"}) + _connect_frame({}, flags=2)
        frames = list(cc.iter_connect_frames(io.BytesIO(raw)))
        self.assertEqual(frames, [{"hello": "world"}])

        err_stream = io.BytesIO(_connect_frame({"error": {"message": "boom"}}, flags=2))
        with self.assertRaises(cc.CloudError):
            list(cc.iter_connect_frames(err_stream))

        compressed = io.BytesIO(struct.pack(">BI", 1, 2) + b"{}")
        with self.assertRaises(cc.CloudError):
            list(cc.iter_connect_frames(compressed))

    def test_mode_a_pkce_needs_input_then_resume_saves_creds_and_executes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = self._base_env(
                {
                    "AO_PLUGIN_DATA_DIR": td,
                    "GROK_BOT_API_ORIGIN": f"http://127.0.0.1:{self.port}",
                }
            )
            # Step 1: unauthenticated handshake + dispatch -> returns PKCE auth_login link
            resps, _, _ = _run_rpc(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"run_id": "r1", "prompt": "Audit competitors"}},
                    {"jsonrpc": "2.0", "id": 3, "method": "plugin/cancel", "params": {"run_id": "r1"}},
                ],
                env,
            )
            by_id = {r["id"]: r["result"] for r in resps}
            self.assertEqual(by_id[1]["auth_status"], "needs_login")
            self.assertEqual(by_id[2]["status"], "needs_input")
            self.assertEqual(by_id[2]["input_request"]["kind"], "auth_login")
            self.assertIn("https://cursor.com/loginDeepControl?", by_id[2]["input_request"]["action_url"])
            self.assertIn("redirectTarget=sand", by_id[2]["input_request"]["action_url"])
            checkpoint = by_id[2]["checkpoint_token"]
            self.assertTrue(by_id[3]["cancelled"])

            # Step 2: resume while browser login is still pending (404) -> remains needs_input
            resps_pending, _, _ = _run_rpc(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "plugin/resume",
                        "params": {"run_id": "r2", "checkpoint_token": checkpoint, "confirmed": True},
                    }
                ],
                env,
            )
            self.assertEqual(resps_pending[0]["result"]["status"], "needs_input")

            # Step 3: browser login finishes -> resume saves 0600 credentials and executes original prompt
            _MockGrokBotServer.poll_ready = True
            resps_done, notifs, combined = _run_rpc(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "plugin/resume",
                        "params": {"run_id": "r3", "checkpoint_token": checkpoint, "confirmed": True},
                    },
                    {"jsonrpc": "2.0", "id": 2, "method": "plugin/handshake", "params": {}},
                    {"jsonrpc": "2.0", "id": 3, "method": "plugin/discover", "params": {}},
                ],
                env,
            )
            self.assertNotIn("gb-secret-token-never-echo", combined)
            self.assertNotIn("gb-refresh-never-echo", combined)

            done_by_id = {r["id"]: r["result"] for r in resps_done}
            self.assertEqual(done_by_id[1]["status"], "completed")
            self.assertEqual(done_by_id[1]["brief_markdown"], "Cloud Bot completed: Audit competitors")
            self.assertEqual(done_by_id[1]["remote_session_id"], "bot-alpha-1::sess-1")
            self.assertEqual(done_by_id[1]["quota_hint"]["plan"], "SuperGrok")
            self.assertEqual(done_by_id[1]["quota_hint"]["usage_percent"], 12.5)
            self.assertTrue(any(n.get("method") == "plugin/progress" for n in notifs))

            # Handshake now authenticated with independent weekly quota; discover lists non-room bot only
            self.assertEqual(done_by_id[2]["auth_status"], "authenticated")
            self.assertEqual(done_by_id[2]["quota_hint"]["remaining_percent"], 87.5)
            target_ids = [t["id"] for t in done_by_id[3]["targets"]]
            self.assertIn("default", target_ids)
            self.assertIn("bot.bot-alpha-1", target_ids)
            self.assertNotIn("bot.room-99", target_ids)

            cred_file = pathlib.Path(td) / "credentials.json"
            self.assertTrue(cred_file.is_file())
            if os.name != "nt":
                self.assertEqual(cred_file.stat().st_mode & 0o777, 0o600)

    def test_mode_a_watch_pending_resume_and_401_429_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = self._base_env(
                {
                    "AO_PLUGIN_DATA_DIR": td,
                    "GROK_BOT_API_ORIGIN": f"http://127.0.0.1:{self.port}",
                    "GROK_BOT_ACCESS_TOKEN": "gb-secret-token-never-echo",
                }
            )
            # First dispatch finishes stream without a reply -> returns needs_input(clarification)
            _MockGrokBotServer.watch_returns_reply = False
            resps1, _, _ = _run_rpc(
                [{"jsonrpc": "2.0", "id": 1, "method": "plugin/dispatch", "params": {"run_id": "r1", "prompt": "Long task"}}],
                env,
            )
            self.assertEqual(resps1[0]["result"]["status"], "needs_input")
            self.assertEqual(resps1[0]["result"]["input_request"]["kind"], "clarification")
            ck = resps1[0]["result"]["checkpoint_token"]

            # Resume once reply arrives -> completes without resending message
            _MockGrokBotServer.watch_returns_reply = True
            prev_sent_count = len(_MockGrokBotServer.sent_messages)
            resps2, _, _ = _run_rpc(
                [{"jsonrpc": "2.0", "id": 1, "method": "plugin/resume", "params": {"run_id": "r2", "checkpoint_token": ck}}],
                env,
            )
            self.assertEqual(len(_MockGrokBotServer.sent_messages), prev_sent_count)
            self.assertEqual(resps2[0]["result"]["status"], "completed")
            self.assertEqual(resps2[0]["result"]["brief_markdown"], "Cloud Bot completed: Long task")

            # HTTP 401 -> needs_input(auth_login)
            _MockGrokBotServer.forced_status = 401
            resps401, _, _ = _run_rpc(
                [{"jsonrpc": "2.0", "id": 1, "method": "plugin/dispatch", "params": {"run_id": "r3", "prompt": "hi"}}],
                env,
            )
            self.assertEqual(resps401[0]["result"]["status"], "needs_input")
            self.assertEqual(resps401[0]["result"]["input_request"]["kind"], "auth_login")

            # HTTP 429 -> JSON-RPC -32021 availability error
            _MockGrokBotServer.forced_status = 429
            resps429, _, _ = _run_rpc(
                [{"jsonrpc": "2.0", "id": 1, "method": "plugin/dispatch", "params": {"run_id": "r4", "prompt": "hi"}}],
                env,
            )
            self.assertEqual(resps429[0]["error"]["code"], -32021)
            self.assertEqual(resps429[0]["error"]["data"]["category"], "availability")

    def test_mode_b_sand_host_gateway(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = self._base_env(
                {
                    "AO_PLUGIN_DATA_DIR": td,
                    "GROKBOT_GATEWAY_URL": f"http://127.0.0.1:{self.port}",
                    "SAND_GATEWAY_TOKEN": "gw-secret-never-echo",
                }
            )
            resps, _, combined = _run_rpc(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "plugin/discover", "params": {}},
                    {"jsonrpc": "2.0", "id": 3, "method": "plugin/dispatch", "params": {"run_id": "g1", "prompt": "Check inbox"}},
                ],
                env,
            )
            self.assertNotIn("gw-secret-never-echo", combined)
            by_id = {r["id"]: r["result"] for r in resps}
            self.assertEqual(by_id[1]["auth_status"], "authenticated")
            self.assertIn("bot.gw-bot-1", [t["id"] for t in by_id[2]["targets"]])
            self.assertEqual(by_id[3]["status"], "completed")
            self.assertEqual(by_id[3]["brief_markdown"], "Gateway reply for: Check inbox")

    def test_mode_c_official_routine_webhook_and_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_wh = self._base_env(
                {
                    "AO_PLUGIN_DATA_DIR": td,
                    "GROK_BOT_WEBHOOK_URL": f"http://127.0.0.1:{self.port}/automations/webhook/test",
                    "GROK_BOT_WEBHOOK_KEY": "crsr-secret-never-echo",
                }
            )
            resps_wh, _, combined_wh = _run_rpc(
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "plugin/dispatch", "params": {"run_id": "w1", "prompt": "Run daily digest"}},
                ],
                env_wh,
            )
            self.assertNotIn("crsr-secret-never-echo", combined_wh)
            self.assertEqual(resps_wh[0]["result"]["auth_status"], "authenticated")
            self.assertEqual(resps_wh[1]["result"]["status"], "completed")
            self.assertIn("triggered successfully", resps_wh[1]["result"]["brief_markdown"])

            env_br = self._base_env(
                {
                    "AO_PLUGIN_DATA_DIR": td,
                    "GROK_BOT_BRIDGE_URL": f"http://127.0.0.1:{self.port}/bridge/ask",
                    "GROK_BOT_BRIDGE_KEY": "bridge-secret-never-echo",
                }
            )
            resps_br, _, combined_br = _run_rpc(
                [{"jsonrpc": "2.0", "id": 1, "method": "plugin/dispatch", "params": {"run_id": "b1", "prompt": "Summarize PR"}}],
                env_br,
            )
            self.assertNotIn("bridge-secret-never-echo", combined_br)
            self.assertEqual(resps_br[0]["result"]["brief_markdown"], "Bridge sync answer: Summarize PR")


    def test_pending_state_ttl_eviction_and_replay_filtering(self) -> None:
        spec = importlib.util.spec_from_file_location("grok_bot_server_v02", PLUGIN_DIR / "server.py")
        assert spec is not None and spec.loader is not None
        gb_server = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gb_server)

        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            tok = "abcdef0123456789abcdef0123456789"
            gb_server._save_pending_state(d, tok, {"kind": "pkce_login", "created_at": 1000})
            self.assertIsNone(gb_server._load_pending_state(d, tok))
            self.assertFalse((d / f"pending_{tok}.json").exists())
            self.assertIsNone(gb_server._load_pending_state(d, "!!!"))

        # Generation replay must skip historical assistant messages prior to sent_message_id
        _MockGrokBotServer.watch_returns_reply = True
        client = cc.GrokBotCloudClient(
            access_token="gb-secret-token-never-echo",
            api_origin=f"http://127.0.0.1:{self.port}",
        )
        replay_frames = [
            _connect_frame(
                {
                    "rows": {
                        "agentId": "bot-alpha-1",
                        "sessionId": "sess-1",
                        "generation": 2,
                        "replay": True,
                        "entries": [
                            {
                                "seq": "1",
                                "updatedSeq": "1",
                                "entryId": "old-reply",
                                "body": _b64_entry(
                                    {"kind": "send-message", "id": "old-reply", "message": {"type": "text", "content": "STALE OLD REPLY"}}
                                ),
                            },
                            {
                                "seq": "2",
                                "updatedSeq": "2",
                                "entryId": "mid-now",
                                "body": _b64_entry(
                                    {"kind": "send-message", "id": "mid-now", "role": "user", "message": {"type": "text", "content": "New prompt"}}
                                ),
                            },
                            {
                                "seq": "3",
                                "updatedSeq": "3",
                                "entryId": "new-reply",
                                "body": _b64_entry(
                                    {"kind": "send-message", "id": "new-reply", "message": {"type": "text", "content": "FRESH REPLY"}}
                                ),
                            },
                        ],
                    }
                }
            ),
            _connect_frame({"agentState": {"snapshot": False, "live": [{"agentId": "bot-alpha-1", "sessionId": "sess-1", "isRunning": True}]}}),
            _connect_frame({"agentState": {"snapshot": False, "live": [{"agentId": "bot-alpha-1", "sessionId": "sess-1", "isRunning": False}]}}),
            _connect_frame({}, flags=2),
        ]
        # Verify codec decodes replay frames properly and _is_sent_user_echo matches mid-now
        decoded = list(cc.iter_connect_frames(io.BytesIO(b"".join(replay_frames))))
        self.assertEqual(len(decoded), 3)
        self.assertTrue(
            cc._is_sent_user_echo(
                cc.decode_transcript_entry(decoded[0]["rows"]["entries"][1]) or {},
                decoded[0]["rows"]["entries"][1],
                "mid-now",
            )
        )
        del client

    def test_rev3_silence_watchdog_keepalive_zero_auto_nudge_and_cli_send_watch(self) -> None:
        # 1) Settlement outcome enum normalization (string + numeric)
        self.assertEqual(cc.normalize_settlement_outcome("success"), "success")
        self.assertEqual(cc.normalize_settlement_outcome(1), "success")
        self.assertEqual(cc.normalize_settlement_outcome("SETTLEMENT_OUTCOME_FAILED"), "failed")
        self.assertEqual(cc.normalize_settlement_outcome(2), "failed")

        with tempfile.TemporaryDirectory() as td:
            # 2) Keepalive thread emits progress while socket blocks; silence triggers read-only probe, ZERO auto-nudge
            _MockGrokBotServer.watch_hang_first_stream = True
            _MockGrokBotServer.agent_status_busy = True
            _MockGrokBotServer.agent_status_detail = "正在核查远程MCP与痛点"
            _MockGrokBotServer.watch_returns_reply = True
            client = cc.GrokBotCloudClient(
                access_token="gb-secret-token-never-echo",
                api_origin=f"http://127.0.0.1:{self.port}",
            )
            progress_events: list[tuple[str, str]] = []
            snapshots: list[dict] = []
            watch_res = client.watch_reply(
                bot_id="bot-alpha-1",
                session_id="sess-1",
                generation=1,
                after_updated_seq="10",
                sent_message_id="m-keepalive",
                timeout_s=15.0,
                stale_timeout_s=0.4,
                keepalive_interval_s=0.15,
                on_progress=lambda phase, pct, msg, pt: progress_events.append((phase, msg)),
                on_status_snapshot=lambda snap: snapshots.append(snap),
            )
            self.assertEqual(watch_res["state"], "COMPLETED")
            self.assertTrue(watch_res["completed"])
            self.assertGreaterEqual(_MockGrokBotServer.status_poll_count, 1)
            # Zero unsolicited messages sent by watch_reply
            self.assertEqual(len(_MockGrokBotServer.sent_messages), 0)
            self.assertTrue(any("正在核查远程MCP与痛点" in msg for _, msg in progress_events))
            self.assertTrue(any(s.get("state") == "COMPLETED" for s in snapshots))

            # 1b) Sticky prior-turn lastTurnSettlement (missing/old timestamp) must NOT block completion or falsely fail
            _MockGrokBotServer.watch_hang_first_stream = True
            _MockGrokBotServer.agent_status_busy = False
            _MockGrokBotServer.watch_returns_reply = True
            _MockGrokBotServer.settlement_outcome = "failed"
            _MockGrokBotServer.settlement_at_ms = 0  # missing/prior timestamp must be ignored
            sticky_res = client.watch_reply(
                bot_id="bot-alpha-1",
                session_id="sess-1",
                generation=1,
                after_updated_seq="10",
                sent_message_id="m-sticky",
                timeout_s=15.0,
                stale_timeout_s=0.3,
                keepalive_interval_s=0.2,
            )
            self.assertEqual(sticky_res["state"], "COMPLETED")
            _MockGrokBotServer.settlement_outcome = None
            _MockGrokBotServer.settlement_at_ms = 0

            # 3) GetGrokBotSendStatus == rejected -> immediate SUSPECT_STALL with explicit choices & zero auto-nudge
            _MockGrokBotServer.sent_messages = []
            _MockGrokBotServer.status_poll_count = 0
            _MockGrokBotServer.watch_hang_first_stream = True
            _MockGrokBotServer.watch_returns_reply = False
            _MockGrokBotServer.agent_status_busy = False
            _MockGrokBotServer.send_status_code = 3  # rejected
            env_stall = self._base_env(
                {
                    "AO_PLUGIN_DATA_DIR": td,
                    "GROK_BOT_API_ORIGIN": f"http://127.0.0.1:{self.port}",
                    "GROK_BOT_ACCESS_TOKEN": "gb-secret-token-never-echo",
                    "GROK_BOT_STALE_TIMEOUT_S": "0.4",
                }
            )
            resps_stall, _, _ = _run_rpc(
                [{"jsonrpc": "2.0", "id": 1, "method": "plugin/dispatch", "params": {"run_id": "s1", "prompt": "Test stall", "timeout_s": 30}}],
                env_stall,
            )
            r_stall = resps_stall[0]["result"]
            self.assertEqual(r_stall["status"], "needs_input")
            self.assertEqual(r_stall["input_request"]["choices"], ["nudge", "collect", "abort"])
            self.assertEqual(len(_MockGrokBotServer.sent_messages), 1)

            # 4) wait_mode="submit_only" returns immediately without waiting
            _MockGrokBotServer.send_status_code = 2
            resps_sub, _, _ = _run_rpc(
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "plugin/dispatch",
                        "params": {"run_id": "sub1", "prompt": "Async research", "wait_mode": "submit_only"},
                    }
                ],
                env_stall,
            )
            self.assertEqual(resps_sub[0]["result"]["status"], "needs_input")
            self.assertEqual(resps_sub[0]["result"]["input_request"]["choices"], ["collect"])

            # 5) CLI send + --if-idle busy guard + watch (pure stdout Markdown, status.json & result.md in runs/)
            _MockGrokBotServer.watch_hang_first_stream = False
            _MockGrokBotServer.watch_returns_reply = True
            _MockGrokBotServer.agent_status_busy = True
            busy_send = subprocess.run(
                [sys.executable, str(PLUGIN_DIR / "server.py"), "send", "bot-alpha-1", "--prompt", "hi", "--if-idle"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env_stall,
                timeout=10,
                check=False,
            )
            self.assertEqual(busy_send.returncode, 4)

            _MockGrokBotServer.agent_status_busy = False
            ok_send = subprocess.run(
                [sys.executable, str(PLUGIN_DIR / "server.py"), "send", "bot-alpha-1", "--prompt", "CLI async test"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env_stall,
                timeout=10,
                check=True,
            )
            handle = json.loads(ok_send.stdout)
            run_id = handle["run_id"]
            self.assertTrue((pathlib.Path(td) / "runs" / f"{run_id}.json").is_file())

            ok_watch = subprocess.run(
                [sys.executable, str(PLUGIN_DIR / "server.py"), "watch", run_id, "--timeout", "15"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env_stall,
                timeout=15,
                check=True,
            )
            # CLI watch stdout must be pure final Markdown (no JSON-RPC progress lines!)
            self.assertNotIn('"jsonrpc"', ok_watch.stdout)
            self.assertIn("Cloud Bot completed: CLI async test", ok_watch.stdout)
            self.assertTrue((pathlib.Path(td) / "runs" / f"{run_id}.status.json").is_file())
            self.assertTrue((pathlib.Path(td) / "runs" / f"{run_id}.result.md").is_file())

            # Path traversal run_id rejected fail-closed
            bad_watch = subprocess.run(
                [sys.executable, str(PLUGIN_DIR / "server.py"), "watch", "../../etc/passwd"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env_stall,
                timeout=10,
                check=False,
            )
            self.assertEqual(bad_watch.returncode, 2)

            # CLI transcript helper works cleanly
            cli_proc = subprocess.run(
                [sys.executable, str(PLUGIN_DIR / "server.py"), "transcript", "bot-alpha-1", "--limit", "5"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env_stall,
                timeout=10,
                check=True,
            )
            self.assertIn("Research Teammate", cli_proc.stdout)


if __name__ == "__main__":
    unittest.main()
