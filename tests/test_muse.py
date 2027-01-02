#!/usr/bin/env python3
"""Unit tests for official/muse v0.2.0 (Meta Muse Personal Agent / Muse Secure VM)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import importlib.util
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
MUSE_DIR = REPO_ROOT / "plugins" / "muse"


def _load_local(mod_name: str, file_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, MUSE_DIR / file_name)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gateway_client = _load_local("muse_gateway_client", "gateway_client.py")
link_client = _load_local("muse_link_client", "link_client.py")
_prev_gw = sys.modules.get("gateway_client")
_prev_lk = sys.modules.get("link_client")
sys.modules["gateway_client"] = gateway_client
sys.modules["link_client"] = link_client
try:
    server = _load_local("muse_server", "server.py")
finally:
    if _prev_gw is not None:
        sys.modules["gateway_client"] = _prev_gw
    else:
        sys.modules.pop("gateway_client", None)
    if _prev_lk is not None:
        sys.modules["link_client"] = _prev_lk
    else:
        sys.modules.pop("link_client", None)


class TestCryptoAndNoise(unittest.TestCase):
    def test_x25519_rfc7748_vector(self) -> None:
        # RFC 7748 Section 5.2 first test vector
        scalar = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        u_coord = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        expected = bytes.fromhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        self.assertEqual(link_client.x25519(scalar, u_coord), expected)

    def test_x25519_low_order_rejected(self) -> None:
        priv = bytes(range(32))
        with self.assertRaises(link_client.NoiseError):
            link_client.x25519_dh(priv, b"\x00" * 32)

    def test_aes256_gcm_nist_vector(self) -> None:
        # NIST SP 800-38D Test Case 14 (256-bit key, 96-bit IV, 128-bit plaintext, no AAD)
        key = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
        iv = bytes.fromhex("000000000000000000000000")
        pt = bytes.fromhex("00000000000000000000000000000000")
        expected_ct = bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18")
        expected_tag = bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919")
        out = link_client.aes256_gcm_encrypt(key, iv, pt, b"")
        self.assertEqual(out, expected_ct + expected_tag)
        self.assertEqual(link_client.aes256_gcm_decrypt(key, iv, out, b""), pt)
        # Tamper tag
        bad = out[:-1] + bytes([out[-1] ^ 0xFF])
        with self.assertRaises(link_client.NoiseError):
            link_client.aes256_gcm_decrypt(key, iv, bad, b"")

    def test_noise_xx_handshake_and_transport(self) -> None:
        init = link_client.NoiseXXInitiator()
        resp = link_client.NoiseXXResponder()
        m1 = init.write_message_1()
        m2 = resp.read_message_1_write_2(m1)
        m3, i_send, i_recv, _ = init.finish(m2)
        r_send, r_recv, _ = resp.read_message_3(m3)

        ct1 = i_send.encrypt_with_ad(b"hdr", b"hello muse")
        self.assertEqual(r_recv.decrypt_with_ad(b"hdr", ct1), b"hello muse")
        ct2 = r_send.encrypt_with_ad(b"", b"pong")
        self.assertEqual(i_recv.decrypt_with_ad(b"", ct2), b"pong")

        # Failed decrypt poisons cipher state
        with self.assertRaises(link_client.NoiseError):
            i_recv.decrypt_with_ad(b"", b"\x00" * 20)
        with self.assertRaises(link_client.NoiseError):
            i_recv.decrypt_with_ad(b"", ct2)


def _ws_server_send_binary(conn: socket.socket, data: bytes) -> None:
    ln = len(data)
    hdr = bytearray([0x82])
    if ln < 126:
        hdr.append(ln)
    elif ln < 65536:
        hdr.append(126)
        hdr.extend(struct.pack("!H", ln))
    else:
        hdr.append(127)
        hdr.extend(struct.pack("!Q", ln))
    conn.sendall(bytes(hdr) + data)


def _ws_server_recv_binary(conn: socket.socket) -> bytes:
    def _exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    b1, b2 = _exact(2)
    opcode = b1 & 0x0F
    if opcode == 0x8:
        raise EOFError("WebSocket closed by client")
    masked = bool(b2 & 0x80)
    ln = b2 & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", _exact(2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", _exact(8))[0]
    mask = _exact(4) if masked else b""
    payload = _exact(ln)
    if masked:
        payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return payload


def _pb_resp_envelope(stream: int, status: int, body: bytes = b"", *, ended: bool = False) -> bytes:
    resp = bytearray(link_client._pb_varint(1, status))
    if body:
        resp.extend(link_client._pb_bytes(3, body))
    if ended:
        resp.extend(link_client._pb_varint(4, 1))
    frame = link_client._pb_varint(1, stream) + link_client._pb_bytes(3, bytes(resp))
    return link_client._pb_bytes(1, frame)


def _pb_server_body_envelope(stream: int, data: bytes, *, ended: bool = False) -> bytes:
    body = bytearray(link_client._pb_bytes(1, data))
    if ended:
        body.extend(link_client._pb_varint(2, 1))
    frame = link_client._pb_varint(1, stream) + link_client._pb_bytes(4, bytes(body))
    return link_client._pb_bytes(1, frame)


class _MockMuseVMServer:
    """In-process mock for api.muse.ai HTTP + wss://.../v1/noise WebSocket."""

    def __init__(self, scenario: str = "complete") -> None:
        self.scenario = scenario
        self._stop = threading.Event()
        self._ws_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._ws_sock.bind(("127.0.0.1", 0))
        self._ws_sock.listen(4)
        self.ws_port = self._ws_sock.getsockname()[1]

        ws_port = self.ws_port

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                if self.path == "/device_token/refresh":
                    ln = int(self.headers.get("Content-Length") or "0")
                    _ = self.rfile.read(ln)
                    body = json.dumps({"access_token": "acc_1", "refresh_token": "rt_2"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_GET(self) -> None:
                if self.path == "/fetch_vms":
                    body = json.dumps(
                        {
                            "vm_list": [
                                {
                                    "vm_id": "vm-test-1",
                                    "vm_name": "Personal Muse VM",
                                    "vm_auth_token": "vmtok_1",
                                    "vm_ws_url": f"ws://127.0.0.1:{ws_port}/v1/noise?vm_id=vm-test-1",
                                    "default": True,
                                }
                            ]
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        self._http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.http_port = self._http.server_address[1]
        self._threads = [
            threading.Thread(target=self._http.serve_forever, daemon=True),
            threading.Thread(target=self._serve_ws, daemon=True),
        ]
        for t in self._threads:
            t.start()

    def _serve_ws(self) -> None:
        self._ws_sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self._ws_sock.accept()
            except OSError:
                continue
            threading.Thread(target=self._handle_ws_conn, args=(conn,), daemon=True).start()

    def _handle_ws_conn(self, conn: socket.socket) -> None:
        conn.settimeout(None)
        try:
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw += chunk
            hdrs = raw.decode("latin-1").split("\r\n")
            ws_key = ""
            for h in hdrs[1:]:
                if h.lower().startswith("sec-websocket-key:"):
                    ws_key = h.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1(ws_key.encode("ascii") + link_client._WS_MAGIC).digest()).decode("ascii")
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )

            resp = link_client.NoiseXXResponder()
            m1 = _ws_server_recv_binary(conn)
            _ws_server_send_binary(conn, resp.read_message_1_write_2(m1))
            m3 = _ws_server_recv_binary(conn)
            r_send, r_recv, _ = resp.read_message_3(m3)

            frames = link_client.ResponseFrames()
            ctrl = link_client.ControlMessages()

            def _send_env(env: bytes) -> None:
                for p in link_client.fragment_payload(env):
                    _ws_server_send_binary(conn, r_send.encrypt_with_ad(b"", p))

            while not self._stop.is_set():
                pkt = _ws_server_recv_binary(conn)
                pt = r_recv.decrypt_with_ad(b"", pkt)
                frag = link_client._pb_fields(pt)
                inner = link_client._pb_fields(link_client._pb_fields(frag[4])[2])  # type: ignore[arg-type]
                stream = int(inner[1])
                if stream == 1 and 4 in inner:
                    chunk = link_client._pb_fields(inner[4])  # type: ignore[arg-type]
                    for msg in ctrl.push(chunk[1]):  # type: ignore[arg-type]
                        if msg.get("method") == "link.register":
                            _send_env(
                                _pb_resp_envelope(
                                    1,
                                    200,
                                    link_client.control_message({"type": "res", "id": msg["id"], "ok": True}),
                                )
                            )
                elif stream == 2 and 2 in inner:
                    _send_env(_pb_resp_envelope(2, 200))
                elif stream == 3 and 2 in inner:
                    _send_env(_pb_resp_envelope(3, 200, b"{}", ended=True))
                    if self.scenario == "complete":
                        time.sleep(0.15)
                        ev1 = json.dumps({"type": "delta.text_append", "text": "Hello "}).encode("utf-8") + b"\n"
                        ev2 = json.dumps({"type": "message.assistant", "text": "Hello from Muse Secure VM!"}).encode("utf-8") + b"\n"
                        _send_env(_pb_server_body_envelope(2, ev1))
                        _send_env(_pb_server_body_envelope(2, ev2, ended=True))
                    elif self.scenario == "approval":
                        ev = json.dumps(
                            {
                                "type": "approval.requested",
                                "prompt": "Allow Muse Secure VM to send email?",
                                "action_url": "https://muse.ai/approve/1",
                                "approval_id": "appr_1",
                            }
                        ).encode("utf-8") + b"\n"
                        _send_env(_pb_server_body_envelope(2, ev))
                    elif self.scenario == "stall":
                        time.sleep(1.5)
        except (EOFError, OSError):
            pass
        except Exception as exc:
            import traceback
            traceback.print_exc()
            raise exc
        finally:
            conn.close()

    def close(self) -> None:
        self._stop.set()
        self._http.shutdown()
        self._http.server_close()
        self._ws_sock.close()


class TestMusePlugin(unittest.TestCase):
    def test_offline_conformance_fast_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                **os.environ,
                "AO_PLUGIN_DATA_DIR": tmp,
                "MUSE_MODE": "link",
                "MUSE_NODE_ID": "",
                "MUSE_SDK_TOKEN": "",
                "MUSE_REFRESH_TOKEN": "",
                "MUSE_GATEWAY_URL": "",
                "MUSE_WEBHOOK_URL": "",
            }
            reqs = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "plugin/handshake", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "plugin/discover", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 3, "method": "plugin/dispatch", "params": {"prompt": "hi"}}),
                    json.dumps({"jsonrpc": "2.0", "id": 4, "method": "plugin/resume", "params": {"checkpoint_token": "unknown"}}),
                    json.dumps({"jsonrpc": "2.0", "id": 5, "method": "plugin/cancel", "params": {"run_id": "r1"}}),
                ]
            ) + "\n"
            proc = subprocess.run(
                [sys.executable, str(MUSE_DIR / "server.py")],
                input=reqs,
                text=True,
                capture_output=True,
                env=env,
                timeout=5,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines()]
            self.assertEqual(len(lines), 5)
            self.assertEqual(lines[0]["result"]["auth_status"], "needs_login")
            self.assertEqual(lines[1]["result"]["targets"][0]["id"], "default")
            self.assertEqual(lines[2]["result"]["status"], "needs_input")
            self.assertEqual(lines[2]["result"]["input_request"]["kind"], "auth_login")
            self.assertIn("checkpoint_token", lines[2]["result"])
            self.assertEqual(lines[3]["result"]["status"], "needs_input")
            self.assertTrue(lines[4]["result"]["cancelled"])

    def test_mock_vm_complete_and_keepalive(self) -> None:
        srv = _MockMuseVMServer("complete")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                old_env = os.environ.copy()
                try:
                    os.environ["AO_PLUGIN_DATA_DIR"] = tmp
                    os.environ["MUSE_MODE"] = "link"
                    os.environ["MUSE_API_ORIGIN"] = f"http://127.0.0.1:{srv.http_port}"
                    os.environ["MUSE_NOISE_HOST"] = "127.0.0.1"
                    os.environ["MUSE_NODE_ID"] = "linux-a1b2c3"
                    os.environ["MUSE_SDK_TOKEN"] = "mgst_test"
                    os.environ["MUSE_REFRESH_TOKEN"] = "rt_1"

                    client = link_client.MuseLinkClient(
                        api_origin=os.environ["MUSE_API_ORIGIN"],
                        noise_host="127.0.0.1",
                    )
                    creds, vms = server._ensure_access_and_vms(client, server._load_credentials())
                    self.assertEqual(creds["refresh_token"], "rt_2")
                    self.assertEqual(vms[0]["vm_id"], "vm-test-1")

                    progress_events: list[tuple[str, int, str]] = []
                    res = client.send_and_watch(
                        vm=vms[0],
                        node_id="linux-a1b2c3",
                        session_id="side-1",
                        prompt="Hello Muse",
                        timeout_s=5.0,
                        keepalive_interval_s=0.05,
                        on_progress=lambda ph, pct, msg: progress_events.append((ph, pct, msg)),
                    )
                    self.assertEqual(res["state"], "COMPLETED")
                    self.assertEqual(res["text"], "Hello from Muse Secure VM!")
                    self.assertGreaterEqual(len(progress_events), 1)
                    self.assertEqual(progress_events[0][1], 65)
                finally:
                    os.environ.clear()
                    os.environ.update(old_env)
        finally:
            srv.close()

    def test_mock_vm_approval_pause_and_submit_only(self) -> None:
        srv = _MockMuseVMServer("approval")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                env = {
                    **os.environ,
                    "AO_PLUGIN_DATA_DIR": tmp,
                    "MUSE_MODE": "link",
                    "MUSE_API_ORIGIN": f"http://127.0.0.1:{srv.http_port}",
                    "MUSE_NOISE_HOST": "127.0.0.1",
                    "MUSE_NODE_ID": "linux-a1b2c3",
                    "MUSE_SDK_TOKEN": "mgst_test",
                    "MUSE_REFRESH_TOKEN": "rt_1",
                }
                reqs = "\n".join(
                    [
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "plugin/dispatch",
                                "params": {"prompt": "Send email", "wait_mode": "submit_only"},
                            }
                        ),
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "plugin/dispatch",
                                "params": {"prompt": "Send email"},
                            }
                        ),
                    ]
                ) + "\n"
                proc = subprocess.run(
                    [sys.executable, str(MUSE_DIR / "server.py")],
                    input=reqs,
                    text=True,
                    capture_output=True,
                    env=env,
                    timeout=10,
                    encoding="utf-8",
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                msgs = [json.loads(ln) for ln in proc.stdout.strip().splitlines() if '"id"' in ln]
                self.assertEqual(msgs[0]["result"]["status"], "needs_input")
                self.assertEqual(msgs[0]["result"]["input_request"]["kind"], "approval")
                self.assertIn("checkpoint_token", msgs[0]["result"])
                self.assertEqual(msgs[1]["result"]["status"], "needs_input")
                self.assertEqual(msgs[1]["result"]["input_request"]["kind"], "approval")
                self.assertIn("Send email", msgs[1]["result"]["input_request"]["prompt"] + "Send email")
        finally:
            srv.close()

    def test_mock_vm_silence_watchdog(self) -> None:
        srv = _MockMuseVMServer("stall")
        try:
            client = link_client.MuseLinkClient(
                api_origin=f"http://127.0.0.1:{srv.http_port}",
                noise_host="127.0.0.1",
            )
            rt = client.refresh_device_token(node_id="linux-a1b2c3", sdk_token="mgst_t", refresh_token="rt_1")
            vms = client.fetch_vms(access_token=rt["access_token"])
            res = client.send_and_watch(
                vm=vms[0],
                node_id="linux-a1b2c3",
                session_id="side-stall",
                prompt="Hang",
                timeout_s=3.0,
                stale_timeout_s=0.25,
                keepalive_interval_s=0.05,
            )
            self.assertEqual(res["state"], "SUSPECT_STALL")
            self.assertTrue(res["timed_out"])
        finally:
            srv.close()

    def test_ssrf_and_cli_send_utf8(self) -> None:
        self.assertEqual(gateway_client.validate_gateway_url("http://my-host.ts.net:8787/"), "http://my-host.ts.net:8787")
        with self.assertRaises(ValueError):
            gateway_client.validate_webhook_url("https://192.168.1.10/hook")
        with self.assertRaises(ValueError):
            gateway_client.validate_gateway_url("http://169.254.169.254/latest")

        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "AO_PLUGIN_DATA_DIR": tmp}
            proc = subprocess.run(
                [sys.executable, str(MUSE_DIR / "server.py"), "send", "default", "--prompt", "中文测试 🚀", "--json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                env=env,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout.strip())
            self.assertEqual(out["status"], "submitted")
            self.assertTrue((pathlib.Path(tmp) / "runs" / f"{out['run_id']}.json").is_file())


if __name__ == "__main__":
    unittest.main()
