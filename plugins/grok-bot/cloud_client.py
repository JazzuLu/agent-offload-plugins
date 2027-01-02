#!/usr/bin/env python3
"""Pure-stdlib Cloud client for real Grok Bot (sand) over JSON-over-Connect.

Security invariants:
- 100% Python 3.10+ stdlib (zero third-party runtime dependencies).
- NEVER reads official Grok Bot desktop app keychains, SQLite DBs, or third-party
  credential files. All credentials live strictly inside ``AO_PLUGIN_DATA_DIR``
  (mode 0600) or explicit allowlisted environment variables.
- Refuses HTTP redirects and restricts origins to ``https://api2.cursor.sh`` or
  explicit loopback hosts (``127.0.0.1``, ``::1``, ``localhost``) for testing.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import pathlib
import re
import secrets
import socket
import ssl
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Callable, Iterator

API_ORIGIN = "https://api2.cursor.sh"
LOGIN_ORIGIN = "https://cursor.com"
DEFAULT_CLIENT_VERSION = "0.78.1"
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_FRAME_BYTES = 1024 * 1024
_BOT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_ROOM_KINDS = frozenset({"2", "ROOM", "GROK_BOT_AGENT_KIND_ROOM"})
_DELIVERY_MAP = {
    1: "accepted-box",
    2: "accepted-temporal",
    3: "duplicate",
    "GROK_BOT_USER_MESSAGE_DELIVERY_ACCEPTED_BOX": "accepted-box",
    "GROK_BOT_USER_MESSAGE_DELIVERY_ACCEPTED_TEMPORAL": "accepted-temporal",
    "GROK_BOT_USER_MESSAGE_DELIVERY_DUPLICATE": "duplicate",
}
_RUN_STATE_MAP = {
    0: "unspecified",
    1: "absent",
    2: "hibernated",
    3: "running",
    4: "starting",
    "SAND_BOX_RUN_STATE_UNSPECIFIED": "unspecified",
    "SAND_BOX_RUN_STATE_ABSENT": "absent",
    "SAND_BOX_RUN_STATE_HIBERNATED": "hibernated",
    "SAND_BOX_RUN_STATE_RUNNING": "running",
    "SAND_BOX_RUN_STATE_STARTING": "starting",
}
_SEND_STATUS_MAP = {
    0: "unspecified",
    1: "not-found",
    2: "accepted",
    3: "rejected",
    4: "pending",
    5: "unknown-durability",
    "GROK_BOT_SEND_STATUS_UNSPECIFIED": "unspecified",
    "GROK_BOT_SEND_STATUS_NOT_FOUND": "not-found",
    "GROK_BOT_SEND_STATUS_ACCEPTED": "accepted",
    "GROK_BOT_SEND_STATUS_REJECTED": "rejected",
    "GROK_BOT_SEND_STATUS_PENDING": "pending",
    "GROK_BOT_SEND_STATUS_UNKNOWN_DURABILITY": "unknown-durability",
}


class CloudError(RuntimeError):
    """Structured error from the Grok Bot Cloud RPC layer."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "RPC_FAILED",
        http_status: int | None = None,
        retry_after_sec: float | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status
        self.retry_after_sec = retry_after_sec


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect refused ({code})", headers, fp)


def validate_api_origin(raw: str | None) -> str:
    """Allow ONLY official https://api2.cursor.sh or loopback http:// for local tests."""
    val = (raw or "").strip()
    if not val:
        return API_ORIGIN
    parsed = urllib.parse.urlparse(val)
    if parsed.username or parsed.password:
        raise ValueError("GROK_BOT_API_ORIGIN must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("GROK_BOT_API_ORIGIN must not contain query or fragment")
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https":
        if host != "api2.cursor.sh" or (parsed.port not in (None, 443)):
            raise ValueError("GROK_BOT_API_ORIGIN HTTPS host must be api2.cursor.sh")
        if parsed.path not in ("", "/"):
            raise ValueError("GROK_BOT_API_ORIGIN must not contain a non-root path")
        return API_ORIGIN
    if parsed.scheme == "http" and host in ("127.0.0.1", "::1", "localhost"):
        if parsed.path not in ("", "/"):
            raise ValueError("Loopback GROK_BOT_API_ORIGIN must not contain a non-root path")
        return f"http://{parsed.netloc}"
    raise ValueError("GROK_BOT_API_ORIGIN must be https://api2.cursor.sh or a loopback http:// URL")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def create_login_flow() -> dict[str, str]:
    """Generate a fresh PKCE browser login flow isolated from the official desktop app."""
    verifier = _b64url(secrets.token_bytes(32))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    flow_uuid = str(uuid.uuid4())
    query = urllib.parse.urlencode(
        {
            "challenge": challenge,
            "uuid": flow_uuid,
            "mode": "login",
            "redirectTarget": "sand",
            "supportsSelectedTeamLogin": "true",
        }
    )
    return {
        "uuid": flow_uuid,
        "verifier": verifier,
        "login_url": f"{LOGIN_ORIGIN}/loginDeepControl?{query}",
    }


def make_checksum(machine_id: str) -> str:
    """Compute the standard x-cursor-checksum header token."""
    t = int(time.time() * 1000) // 1_000_000
    raw = bytearray(
        [
            (t >> 40) & 255,
            (t >> 32) & 255,
            (t >> 24) & 255,
            (t >> 16) & 255,
            (t >> 8) & 255,
            t & 255,
        ]
    )
    prev = 165
    for idx in range(len(raw)):
        raw[idx] = ((raw[idx] ^ prev) + (idx % 256)) & 255
        prev = raw[idx]
    return _b64url(bytes(raw)) + machine_id


def client_headers(
    *,
    access_token: str,
    version: str = DEFAULT_CLIENT_VERSION,
    machine_id: str | None = None,
    team_id: str | int | None = None,
    content_type: str = "application/json",
) -> dict[str, str]:
    headers: dict[str, str] = {
        "Content-Type": content_type,
        "Connect-Protocol-Version": "1",
        "Authorization": f"Bearer {access_token}",
        "x-cursor-client-type": "sand",
        "x-cursor-client-version": version,
        "x-cursor-client-source": "sand-desktop",
        "x-cursor-client-os": "darwin",
        "x-sand-box-namespace": "prod",
        "x-ghost-mode": "true",
        "x-request-id": str(uuid.uuid4()),
        "User-Agent": (
            f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            f"AppleWebKit/537.36 (KHTML, like Gecko) Sand/{version} Safari/537.36"
        ),
    }
    if machine_id:
        headers["x-cursor-checksum"] = make_checksum(machine_id)
    if team_id is not None and str(team_id).strip() != "":
        headers["x-cursor-team-id"] = str(team_id).strip()
    return headers


def encode_connect_frame(data: dict[str, Any]) -> bytes:
    """Encode one uncompressed Connect JSON envelope: 5-byte big-endian header + UTF-8 JSON."""
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return struct.pack(">BI", 0, len(payload)) + payload


def _read_exact(stream: Any, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def iter_connect_frames(
    stream: Any,
    *,
    max_frame_bytes: int = MAX_FRAME_BYTES,
) -> Iterator[dict[str, Any]]:
    """Incrementally decode application/connect+json response frames."""
    while True:
        header = _read_exact(stream, 5)
        if not header:
            return
        if len(header) < 5:
            raise CloudError("Truncated Connect frame header", code="STREAM_UNEXPECTED_EOF")
        flags, length = struct.unpack(">BI", header)
        if length > max_frame_bytes:
            raise CloudError(
                f"Connect frame exceeds max size ({length} > {max_frame_bytes})",
                code="STREAM_FRAME_TOO_LARGE",
            )
        if flags & 1:
            raise CloudError("Compressed Connect frames are unsupported", code="STREAM_COMPRESSION_UNSUPPORTED")
        if flags not in (0, 2):
            raise CloudError(f"Invalid Connect frame flags: {flags}", code="STREAM_FLAGS_INVALID")
        body_bytes = _read_exact(stream, length) if length else b"{}"
        if len(body_bytes) < length:
            raise CloudError("Truncated Connect frame body", code="STREAM_UNEXPECTED_EOF")
        try:
            decoded = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CloudError("Invalid JSON in Connect frame", code="STREAM_INVALID_JSON") from exc
        if not isinstance(decoded, dict):
            raise CloudError("Connect frame payload must be a JSON object", code="STREAM_INVALID_JSON")
        if flags == 2:
            if "error" in decoded:
                err_obj = decoded.get("error")
                msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)
                raise CloudError(f"Connect stream error: {msg}", code="STREAM_RPC_ERROR")
            return
        yield decoded


def decode_transcript_entry(entry: dict[str, Any]) -> dict[str, Any] | None:
    """Decode base64-encoded UTF-8 JSON ``entry.body`` returned by GrokBotService."""
    raw = entry.get("body")
    if not isinstance(raw, str) or not raw:
        return None
    try:
        decoded_bytes = base64.b64decode(raw, validate=False)
        parsed = json.loads(decoded_bytes.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _parse_uint64(val: Any) -> int:
    try:
        n = int(str(val if val is not None else 0))
        return max(0, n)
    except (TypeError, ValueError):
        return 0


def _retry_after_seconds(headers: Any) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After") or headers.get("retry-after")
    if not raw:
        return None
    try:
        val = float(str(raw).strip())
        return val if val >= 0 else None
    except ValueError:
        return None


def _atomic_replace_retry(src: pathlib.Path, dst: pathlib.Path, *, retries: int = 8) -> None:
    delay = 0.01
    for attempt in range(max(1, retries)):
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            if attempt + 1 >= retries or not (isinstance(exc, PermissionError) or winerr in (5, 32, 33)):
                raise
            time.sleep(delay)
            delay = min(0.2, delay * 2.0)


def _write_json_private(path: pathlib.Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON with restrictive 0600 permissions inside plugin_data_dir."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f"{path.suffix}.tmp.{os.getpid()}.{secrets.token_hex(4)}")
    raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
        fd = os.open(str(tmp), flags, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        if os.name != "nt":
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        _atomic_replace_retry(tmp, path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def load_saved_credentials(data_dir: pathlib.Path | None) -> dict[str, Any] | None:
    if data_dir is None:
        return None
    cred_path = data_dir / "credentials.json"
    if not cred_path.is_file():
        return None
    try:
        data = json.loads(cred_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("accessToken"), str) and data["accessToken"].strip():
            return data
    except (OSError, json.JSONDecodeError):
        return None
    return None


def jwt_expiry_unix(token: str) -> int | None:
    """Best-effort offline decode of a JWT payload's numeric ``exp`` claim (no signature verification)."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
        exp = payload.get("exp") if isinstance(payload, dict) else None
        return int(exp) if isinstance(exp, (int, float)) else None
    except Exception:
        return None


def save_credentials(
    data_dir: pathlib.Path,
    creds: dict[str, Any],
    *,
    quota_hint: dict[str, Any] | None = None,
) -> pathlib.Path:
    cred_path = data_dir / "credentials.json"
    existing = load_saved_credentials(data_dir) or {}
    clean: dict[str, Any] = {
        "accessToken": str(creds["accessToken"]).strip(),
        "savedAt": int(time.time()),
    }
    if creds.get("refreshToken"):
        clean["refreshToken"] = str(creds["refreshToken"]).strip()
    elif existing.get("refreshToken") and existing.get("accessToken") == clean["accessToken"]:
        clean["refreshToken"] = str(existing["refreshToken"]).strip()
    if creds.get("selectedTeamId") is not None:
        clean["selectedTeamId"] = creds["selectedTeamId"]
    if creds.get("machineId"):
        clean["machineId"] = str(creds["machineId"]).strip()
    elif existing.get("machineId"):
        clean["machineId"] = str(existing["machineId"]).strip()
    else:
        clean["machineId"] = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    if quota_hint is not None:
        clean["cachedQuotaHint"] = quota_hint
        clean["quotaCachedAt"] = int(time.time())
    elif existing.get("cachedQuotaHint") is not None and existing.get("accessToken") == clean["accessToken"]:
        clean["cachedQuotaHint"] = existing["cachedQuotaHint"]
        clean["quotaCachedAt"] = existing.get("quotaCachedAt")
    _write_json_private(cred_path, clean)
    return cred_path


def _http_json(
    url: str,
    *,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    timeout_s: float = 20.0,
    retry_transient: bool = False,
) -> dict[str, Any]:
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    attempts = 2 if retry_transient else 1
    last_net_exc: Exception | None = None
    for attempt in range(attempts):
        req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
        try:
            with opener.open(req, timeout=max(2.0, min(float(timeout_s), 180.0))) as resp:
                raw = resp.read(MAX_JSON_BYTES + 1)
                if len(raw) > MAX_JSON_BYTES:
                    raise CloudError("Response exceeded size cap", code="RESPONSE_TOO_LARGE", http_status=resp.status)
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    return {}
                parsed = json.loads(text)
                if not isinstance(parsed, dict):
                    raise CloudError("Expected JSON object response", code="NON_JSON_RESPONSE", http_status=resp.status)
                return parsed
        except urllib.error.HTTPError as exc:
            retry_after = _retry_after_seconds(exc.headers)
            detail = ""
            raw_code = ""
            try:
                err_body = exc.read(8192).decode("utf-8", errors="replace")
                parsed_err = json.loads(err_body)
                if isinstance(parsed_err, dict):
                    raw_code = str(parsed_err.get("code") or parsed_err.get("error") or "").strip()
                    detail = str(parsed_err.get("message") or raw_code or "")
            except Exception:
                pass
            if exc.code in (401, 403):
                code = "SIGN_IN_POLICY_VIOLATION" if raw_code == "sign_in_policy_violation" else "AUTH_EXPIRED"
                raise CloudError(
                    f"Authentication rejected (HTTP {exc.code}){': ' + detail if detail else ''}",
                    code=code,
                    http_status=exc.code,
                ) from exc
            if exc.code == 429:
                raise CloudError(
                    f"Rate limited by Grok Bot upstream (HTTP 429){': ' + detail if detail else ''}",
                    code="RATE_LIMITED",
                    http_status=429,
                    retry_after_sec=retry_after,
                ) from exc
            raise CloudError(
                f"Upstream HTTP {exc.code}{': ' + detail if detail else ''}",
                code=raw_code or "HTTP_ERROR",
                http_status=exc.code,
                retry_after_sec=retry_after,
            ) from exc
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
            last_net_exc = exc
            if attempt + 1 < attempts:
                time.sleep(0.25)
                continue
            raise CloudError(f"Network error contacting Grok Bot upstream: {exc}", code="NETWORK_PROXY_ERROR") from exc
        except json.JSONDecodeError as exc:
            raise CloudError("Upstream returned invalid JSON", code="NON_JSON_RESPONSE") from exc
    raise CloudError(f"Network error contacting Grok Bot upstream: {last_net_exc}", code="NETWORK_PROXY_ERROR")


def poll_login_once(api_origin: str, flow_uuid: str, verifier: str, *, timeout_s: float = 10.0) -> dict[str, Any]:
    """Single poll against /auth/poll. Returns {status: 'pending'|'authenticated', ...}."""
    base = validate_api_origin(api_origin)
    qs = urllib.parse.urlencode({"uuid": flow_uuid, "verifier": verifier})
    url = f"{base}/auth/poll?{qs}"
    try:
        data = _http_json(url, method="GET", headers={"Content-Type": "application/json"}, timeout_s=timeout_s)
    except CloudError as exc:
        if exc.http_status == 404:
            return {"status": "pending"}
        raise
    access = data.get("accessToken")
    if isinstance(access, str) and access.strip():
        return {
            "status": "authenticated",
            "accessToken": access.strip(),
            "refreshToken": str(data.get("refreshToken") or "").strip() or None,
            "selectedTeamId": data.get("selectedTeamId"),
        }
    return {"status": "pending"}


def poll_login_blocking(
    api_origin: str,
    flow_uuid: str,
    verifier: str,
    *,
    timeout_s: float = 180.0,
    on_pending: Callable[[int], None] | None = None,
) -> dict[str, Any]:
    """Poll /auth/poll until browser login finishes or timeout expires."""
    deadline = time.monotonic() + max(5.0, float(timeout_s))
    attempt = 0
    consecutive_errors = 0
    while time.monotonic() < deadline:
        attempt += 1
        try:
            res = poll_login_once(api_origin, flow_uuid, verifier, timeout_s=10.0)
            if res.get("status") == "authenticated":
                return res
            consecutive_errors = 0
            if on_pending:
                on_pending(attempt)
        except CloudError as exc:
            if exc.code == "SIGN_IN_POLICY_VIOLATION":
                raise
            consecutive_errors += 1
            if consecutive_errors >= 3:
                raise
        sleep_s = min(1.0 * (1.2 ** min(attempt, 12)), 5.0)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(sleep_s, remaining))
    raise CloudError("Browser PKCE login timed out before completion", code="LOGIN_TIMED_OUT")


def format_sand_quota_hint(sand_usage: dict[str, Any] | None) -> dict[str, Any] | None:
    """Map DashboardService/GetSandUsageStatus response to AO quota_hint schema."""
    if not isinstance(sand_usage, dict) or not sand_usage:
        return None
    usage_pct = sand_usage.get("usagePercent")
    remaining_pct = None
    if isinstance(usage_pct, (int, float)):
        remaining_pct = round(max(0.0, 100.0 - float(usage_pct)), 2)
    return {
        "plan": str(sand_usage.get("grokPlanLabel") or "grok-bot"),
        "usage_percent": usage_pct if isinstance(usage_pct, (int, float)) else None,
        "remaining_percent": remaining_pct,
        "available": sand_usage.get("hasAvailableUsage") if isinstance(sand_usage.get("hasAvailableUsage"), bool) else None,
        "reset_at": sand_usage.get("nextResetTimestampUtc") or None,
    }


def _open_connect_stream(
    api_origin: str,
    path: str,
    *,
    headers: dict[str, str],
    frame_body: bytes,
    timeout_s: float,
) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
    """Open a streaming HTTP/HTTPS connection for application/connect+json."""
    parsed = urllib.parse.urlparse(api_origin)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    proxy_url = (
        os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        if parsed.scheme == "https"
        else os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
    )
    use_proxy = bool(proxy_url) and host not in ("127.0.0.1", "::1", "localhost")
    no_proxy = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    if use_proxy and no_proxy:
        for item in no_proxy.split(","):
            entry = item.strip().lower()
            if entry and (entry == "*" or host == entry or host.endswith(f".{entry.lstrip('.')}")):
                use_proxy = False
                break

    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        if use_proxy and proxy_url:
            p = urllib.parse.urlparse(proxy_url)
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                p.hostname or "",
                p.port or 8080,
                timeout=timeout_s,
                context=ctx,
            )
            tunnel_headers: dict[str, str] = {}
            if p.username:
                user_pass = f"{urllib.parse.unquote(p.username)}:{urllib.parse.unquote(p.password or '')}"
                tunnel_headers["Proxy-Authorization"] = "Basic " + base64.b64encode(user_pass.encode("utf-8")).decode("ascii")
            conn.set_tunnel(host, port, headers=tunnel_headers or None)
        else:
            conn = http.client.HTTPSConnection(host, port, timeout=timeout_s, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout_s)

    try:
        conn.request("POST", path, body=frame_body, headers=headers)
        resp = conn.getresponse()
    except Exception as exc:
        conn.close()
        raise CloudError(f"Failed to open Connect stream: {exc}", code="NETWORK_PROXY_ERROR") from exc

    if resp.status in (401, 403):
        resp.read()
        conn.close()
        raise CloudError(f"Authentication rejected on stream (HTTP {resp.status})", code="AUTH_EXPIRED", http_status=resp.status)
    if resp.status == 429:
        retry_after = _retry_after_seconds(resp.headers)
        resp.read()
        conn.close()
        raise CloudError("Rate limited on Connect stream (HTTP 429)", code="RATE_LIMITED", http_status=429, retry_after_sec=retry_after)
    if resp.status != 200:
        detail = resp.read(2048).decode("utf-8", errors="replace")
        conn.close()
        raise CloudError(
            f"Connect stream rejected with HTTP {resp.status}: {detail[:200]}",
            code="STREAM_CONNECTION_FAILED",
            http_status=resp.status,
        )
    ctype = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
    if ctype != "application/connect+json":
        resp.read(2048)
        conn.close()
        raise CloudError(f"Unexpected Connect stream Content-Type: {ctype!r}", code="STREAM_INVALID_RESPONSE")
    return conn, resp


_SETTLEMENT_SUCCESS = frozenset(
    {
        "1",
        "success",
        "ok",
        "completed",
        "settlement_outcome_success",
        "grok_bot_turn_settlement_outcome_success",
    }
)
_SETTLEMENT_FAILED = frozenset(
    {
        "2",
        "3",
        "failed",
        "error",
        "cancelled",
        "canceled",
        "aborted",
        "settlement_outcome_failed",
        "settlement_outcome_error",
        "settlement_outcome_cancelled",
        "grok_bot_turn_settlement_outcome_failed",
        "grok_bot_turn_settlement_outcome_cancelled",
    }
)


def normalize_settlement_outcome(raw: Any) -> str:
    """Normalize lastTurnSettlement.outcome across string and numeric wire enums."""
    if raw is None:
        return ""
    s = str(raw).strip().lower()
    if s in _SETTLEMENT_SUCCESS:
        return "success"
    if s in _SETTLEMENT_FAILED:
        return "failed"
    return s


class GrokBotCloudClient:
    """Pure-stdlib client for Grok Bot Cloud RPC (`api2.cursor.sh`)."""

    def __init__(
        self,
        *,
        access_token: str,
        api_origin: str = API_ORIGIN,
        client_version: str = DEFAULT_CLIENT_VERSION,
        machine_id: str | None = None,
        team_id: str | int | None = None,
    ) -> None:
        if not access_token or not access_token.strip():
            raise CloudError("Missing access token", code="AUTH_EXPIRED")
        self.access_token = access_token.strip()
        self.api_origin = validate_api_origin(api_origin)
        self.client_version = (client_version or DEFAULT_CLIENT_VERSION).strip()
        self.machine_id = machine_id or hashlib.sha256(b"ao-grok-bot-client").hexdigest()
        self.team_id = team_id

    def _headers(self, *, content_type: str = "application/json") -> dict[str, str]:
        return client_headers(
            access_token=self.access_token,
            version=self.client_version,
            machine_id=self.machine_id,
            team_id=self.team_id,
            content_type=content_type,
        )

    def rpc(
        self,
        service: str,
        method: str,
        body: dict[str, Any],
        *,
        timeout_s: float = 20.0,
        retry_transient: bool = False,
    ) -> dict[str, Any]:
        url = f"{self.api_origin}/aiserver.v1.{service}/{method}"
        return _http_json(
            url,
            method="POST",
            headers=self._headers(),
            body=body,
            timeout_s=timeout_s,
            retry_transient=retry_transient,
        )

    def get_me(self, *, timeout_s: float = 10.0) -> dict[str, Any]:
        data = self.rpc("DashboardService", "GetMe", {}, timeout_s=timeout_s, retry_transient=True)
        if not (data.get("authId") or data.get("userId") or data.get("email")):
            raise CloudError("Invalid GetMe response", code="AUTH_EXPIRED")
        return data

    def get_sand_usage(self, *, timeout_s: float = 10.0, retry_transient: bool = True) -> dict[str, Any]:
        return self.rpc(
            "DashboardService",
            "GetSandUsageStatus",
            {},
            timeout_s=timeout_s,
            retry_transient=retry_transient,
        )

    def ensure_sandbox(self, *, wake: bool = False, timeout_s: float = 15.0) -> dict[str, Any]:
        data = self.rpc(
            "GrokBotService",
            "EnsureSandBox",
            {"wake": bool(wake), "supportsAsleepBox": True},
            timeout_s=timeout_s,
            retry_transient=not wake,
        )
        raw_state = data.get("runState")
        return {
            "run_state": _RUN_STATE_MAP.get(raw_state, str(raw_state or "unspecified")),
            "raw": data,
        }

    def list_bots(self, *, include_team_agents: bool = True, timeout_s: float = 15.0) -> list[dict[str, Any]]:
        data = self.rpc(
            "GrokBotService",
            "ListGrokBotAgents",
            {"includeTeamAgents": bool(include_team_agents)},
            timeout_s=timeout_s,
            retry_transient=True,
        )
        agents = data.get("agents")
        if not isinstance(agents, list):
            raise CloudError("Invalid ListGrokBotAgents response", code="INVALID_ROSTER_RESPONSE")
        out: list[dict[str, Any]] = []
        for row in agents:
            if not isinstance(row, dict):
                continue
            aid = str(row.get("agentId") or "").strip()
            if not aid or not _BOT_ID_RE.match(aid):
                continue
            kind = str(row.get("kind") or "")
            out.append(
                {
                    "id": aid,
                    "name": str(row.get("name") or row.get("title") or aid).strip(),
                    "description": str(row.get("description") or "").strip(),
                    "role": str(row.get("role") or "").strip(),
                    "kind": kind,
                    "is_room": kind in _ROOM_KINDS,
                    "session_id": str(row.get("viewerSessionId") or "").strip(),
                }
            )
        return out

    def list_transcript(
        self,
        *,
        bot_id: str,
        session_id: str = "",
        limit: int = 20,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        if not _BOT_ID_RE.match(bot_id):
            raise CloudError(f"Invalid bot_id: {bot_id!r}", code="BOT_ID_REQUIRED")
        data = self.rpc(
            "GrokBotService",
            "ListGrokBotTranscriptEntries",
            {"agentId": bot_id, "sessionId": session_id, "limit": max(1, int(limit))},
            timeout_s=timeout_s,
        )
        raw_entries = data.get("entries")
        if raw_entries is None:
            raw_entries = []
        if not isinstance(raw_entries, list):
            raise CloudError("Invalid ListGrokBotTranscriptEntries response", code="RPC_FAILED")
        entries: list[dict[str, Any]] = []
        max_seq = 0
        for row in raw_entries:
            if not isinstance(row, dict):
                continue
            updated = _parse_uint64(row.get("updatedSeq") if row.get("updatedSeq") is not None else row.get("seq"))
            if updated > max_seq:
                max_seq = updated
            entries.append(
                {
                    "seq": _parse_uint64(row.get("seq")),
                    "updated_seq": updated,
                    "entry_id": row.get("entryId"),
                    "entry_kind": str(row.get("entryKind") or ""),
                    "body": decode_transcript_entry(row),
                }
            )
        return {
            "generation": int(data.get("generation") or 0),
            "after_updated_seq": str(max_seq),
            "entries": entries,
        }

    def send_message(
        self,
        *,
        bot_id: str,
        text: str,
        session_id: str = "",
        message_id: str | None = None,
        timeout_s: float = 20.0,
    ) -> dict[str, Any]:
        if not _BOT_ID_RE.match(bot_id):
            raise CloudError(f"Invalid bot_id: {bot_id!r}", code="BOT_ID_REQUIRED")
        if not text or not text.strip():
            raise CloudError("Message text must not be empty", code="MESSAGE_INVALID")
        mid = message_id or str(uuid.uuid4())
        data = self.rpc(
            "GrokBotService",
            "SendGrokBotUserMessage",
            {
                "agentId": bot_id,
                "text": text,
                "sessionId": session_id,
                "messageId": mid,
                "attachmentPaths": [],
                "attachmentNames": [],
                "sentAtMs": str(int(time.time() * 1000)),
                "isFork": False,
                "source": 1,
                "initiator": 1,
                "sendSource": 1,
            },
            timeout_s=timeout_s,
        )
        delivery = _DELIVERY_MAP.get(data.get("delivery"))
        if not delivery:
            raise CloudError("Grok Bot refused message delivery", code="SEND_REFUSED")
        return {
            "bot_id": bot_id,
            "session_id": session_id,
            "message_id": mid,
            "delivery": delivery,
            "dispatched": bool(data.get("dispatched")),
        }

    def get_send_status(
        self,
        *,
        bot_id: str,
        message_id: str,
        session_id: str = "",
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        data = self.rpc(
            "GrokBotService",
            "GetGrokBotSendStatus",
            {"agentId": bot_id, "messageId": message_id, "sessionId": session_id},
            timeout_s=timeout_s,
        )
        return {
            "status": _SEND_STATUS_MAP.get(data.get("status"), str(data.get("status") or "unspecified")),
            "echo_entry_id": data.get("echoEntryId"),
            "rejection_code": data.get("rejectionCode"),
        }

    def list_agent_statuses(self, agent_ids: list[str], *, timeout_s: float = 10.0) -> list[dict[str, Any]]:
        clean_ids = [aid for aid in agent_ids if _BOT_ID_RE.match(aid)]
        data = self.rpc(
            "GrokBotService",
            "ListGrokBotAgentStatuses",
            {"agentIds": clean_ids},
            timeout_s=timeout_s,
            retry_transient=True,
        )
        rows = data.get("statuses")
        if not isinstance(rows, list):
            return []
        out: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            live = row.get("live") if isinstance(row.get("live"), dict) else {}
            client_info = row.get("client") if isinstance(row.get("client"), dict) else {}
            activity = live.get("activity") if isinstance(live.get("activity"), dict) else {}
            settlement = live.get("lastTurnSettlement") if isinstance(live.get("lastTurnSettlement"), dict) else {}
            out.append(
                {
                    "agent_id": str(row.get("agentId") or ""),
                    "is_running": bool(row.get("isRunning") or live.get("isRunning")),
                    "is_composing": bool(live.get("isComposingMessage")),
                    "has_running_subagents": bool(live.get("hasRunningSubagents")),
                    "activity_detail": str(activity.get("detail") or "").strip(),
                    "activity_tool": str(activity.get("tool") or "").strip(),
                    "updated_at_ms": _parse_uint64(live.get("updatedAtMs")),
                    "stale_after_ms": _parse_uint64(live.get("staleAfterMs")),
                    "last_settlement": settlement or None,
                    "settlement_outcome": normalize_settlement_outcome(settlement.get("outcome")),
                    "settled_at_ms": _parse_uint64(settlement.get("settledAtMs")),
                    "last_message_preview": str(client_info.get("lastMessagePreview") or "").strip(),
                }
            )
        return out

    def watch_reply(
        self,
        *,
        bot_id: str,
        session_id: str = "",
        generation: int = 0,
        after_updated_seq: str = "0",
        sent_message_id: str | None = None,
        sent_at_ms: int | None = None,
        timeout_s: float = 160.0,
        stale_timeout_s: float = 90.0,
        keepalive_interval_s: float = 25.0,
        min_stall_elapsed_s: float = 180.0,
        on_progress: Callable[[str, int, str, str], None] | None = None,
        on_status_snapshot: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Event-driven WatchGrokBotTranscripts with 25s keepalive thread + silence watchdog.

        Never tears down a healthy Connect stream on fixed intervals and NEVER sends
        unsolicited nudge messages from transport. Returns an exact 4-state outcome:
        ``COMPLETED`` | ``WORKING`` | ``SUSPECT_STALL`` | ``FAILED``.
        """
        start_ts = time.monotonic()
        effective_sent_ms = int(sent_at_ms) if sent_at_ms is not None else int(time.time() * 1000)
        total_budget = max(1.0, min(float(timeout_s), 3600.0))
        deadline = start_ts + total_budget
        stale_after_s = max(0.2, min(float(stale_timeout_s), 300.0))
        ka_interval = max(0.05, min(float(keepalive_interval_s), 45.0))

        cur_generation = int(generation)
        cur_seq = _parse_uint64(after_updated_seq)
        messages: dict[str, str] = {}
        message_order: list[str] = []
        saw_running = False
        seen_sent_echo = False
        final_state = "WORKING"
        failure_summary = ""
        reconnect_attempts = 0
        max_reconnects = 20
        consecutive_idle_no_reply = 0
        consecutive_frozen_probes = 0
        last_observed_updated_ms = 0
        last_send_status = "unknown"
        last_settlement_obj: dict[str, Any] | None = None

        state_lock = threading.Lock()
        stop_event = threading.Event()
        shared_state: dict[str, Any] = {
            "state": "WORKING",
            "phase": "watching",
            "is_running": True,
            "has_running_subagents": False,
            "activity_detail": "",
            "last_preview": "",
            "elapsed_s": 0.0,
        }

        def _update_shared(**kwargs: Any) -> dict[str, Any]:
            with state_lock:
                shared_state.update(kwargs)
                shared_state["elapsed_s"] = round(time.monotonic() - start_ts, 1)
                return dict(shared_state)

        def _emit_snapshot(snap: dict[str, Any]) -> None:
            if on_status_snapshot is not None:
                try:
                    on_status_snapshot(snap)
                except Exception:
                    pass

        def _keepalive_loop() -> None:
            while not stop_event.wait(ka_interval):
                if stop_event.is_set():
                    break
                with state_lock:
                    if stop_event.is_set():
                        break
                    snap = dict(shared_state)
                    snap["elapsed_s"] = round(time.monotonic() - start_ts, 1)
                _emit_snapshot(snap)
                if on_progress is not None and not stop_event.is_set():
                    detail = snap.get("activity_detail") or ""
                    phase = snap.get("phase") or "watching"
                    sub = " (subagents)" if snap.get("has_running_subagents") else ""
                    elapsed_i = int(snap["elapsed_s"])
                    msg = f"Waiting ({elapsed_i}s{sub}): {detail}" if detail else f"Waiting ({elapsed_i}s{sub})"
                    try:
                        on_progress(phase, 65, msg, "")
                    except Exception:
                        pass

        keepalive_thread = threading.Thread(target=_keepalive_loop, name="grok-bot-keepalive", daemon=True)
        keepalive_thread.start()

        def _collect_from_transcript() -> bool:
            nonlocal cur_generation, cur_seq, seen_sent_echo
            try:
                resync = self.list_transcript(bot_id=bot_id, session_id=session_id, limit=25, timeout_s=10.0)
            except CloudError:
                return False
            cur_generation = resync["generation"]
            resync_seq = _parse_uint64(resync["after_updated_seq"])
            if resync_seq > cur_seq:
                cur_seq = resync_seq
            passed_echo = not bool(sent_message_id) or seen_sent_echo
            added = False
            for row in sorted(resync["entries"], key=lambda r: r["updated_seq"]):
                body = row.get("body")
                if not isinstance(body, dict):
                    continue
                fake_entry = {"entryId": row.get("entry_id")}
                if _is_sent_user_echo(body, fake_entry, sent_message_id):
                    passed_echo = True
                    seen_sent_echo = True
                    continue
                if passed_echo and _is_assistant_text_entry(body, fake_entry, sent_message_id):
                    eid = str(row.get("entry_id") or body.get("id") or f"seq-{row['updated_seq']}")
                    text = str(body["message"]["content"])
                    if eid not in messages or messages[eid] != text:
                        added = True
                    if eid not in messages:
                        message_order.append(eid)
                    messages[eid] = text
            return added

        def _settlement_confirms_success(outcome: str, settled_ms: int) -> bool:
            return outcome == "success" and settled_ms > 0 and settled_ms >= (effective_sent_ms - 10_000)

        def _settlement_confirms_failure(outcome: str, settled_ms: int) -> bool:
            # Never treat missing (0) or stale prior-turn settlement as this turn failing.
            return outcome == "failed" and settled_ms > 0 and settled_ms >= (effective_sent_ms - 10_000)

        def _run_health_probe() -> str:
            """Read-only 4-state health probe executed ONLY on silence/disconnect/budget-end."""
            nonlocal saw_running, stale_after_s, consecutive_idle_no_reply, consecutive_frozen_probes
            nonlocal last_observed_updated_ms, last_send_status, last_settlement_obj, failure_summary

            elapsed_s = time.monotonic() - start_ts
            status_rows: list[dict[str, Any]] = []
            try:
                status_rows = self.list_agent_statuses([bot_id], timeout_s=8.0)
            except CloudError:
                pass
            st = status_rows[0] if status_rows else None

            if sent_message_id and not seen_sent_echo and not messages:
                try:
                    ss = self.get_send_status(bot_id=bot_id, message_id=sent_message_id, session_id=session_id, timeout_s=6.0)
                    last_send_status = str(ss.get("status") or "unknown")
                    if last_send_status == "rejected":
                        return "SUSPECT_STALL"
                except CloudError:
                    pass

            _collect_from_transcript()

            if st is None:
                if messages and not saw_running:
                    return "COMPLETED"
                return "WORKING"

            if st["stale_after_ms"] > 0:
                stale_after_s = max(30.0, min(st["stale_after_ms"] / 1000.0, 300.0))
            last_settlement_obj = st.get("last_settlement")
            is_busy = bool(st["is_running"] or st["is_composing"] or st["has_running_subagents"])
            detail = st.get("activity_detail") or ""
            snap = _update_shared(
                phase="running" if is_busy else "idle",
                is_running=st["is_running"],
                has_running_subagents=st["has_running_subagents"],
                activity_detail=detail,
                last_preview=st.get("last_message_preview") or "",
            )
            _emit_snapshot(snap)

            if _settlement_confirms_failure(st["settlement_outcome"], st["settled_at_ms"]):
                failure_summary = f"Turn settled with outcome={st['settlement_outcome']}"
                return "FAILED"

            if not is_busy:
                if messages:
                    return "COMPLETED"
                consecutive_frozen_probes = 0
                if elapsed_s >= float(min_stall_elapsed_s):
                    consecutive_idle_no_reply += 1
                    if consecutive_idle_no_reply >= 2:
                        return "SUSPECT_STALL"
                return "WORKING"

            # Bot is busy
            saw_running = True
            consecutive_idle_no_reply = 0
            upd_ms = st["updated_at_ms"]
            now_ms = int(time.time() * 1000)
            freeze_threshold_ms = max(3.0 * stale_after_s, 270.0) * 1000.0
            if upd_ms > 0 and (now_ms - upd_ms) > freeze_threshold_ms:
                if last_observed_updated_ms == upd_ms:
                    consecutive_frozen_probes += 1
                else:
                    consecutive_frozen_probes = 1
                last_observed_updated_ms = upd_ms
                if consecutive_frozen_probes >= 2:
                    return "SUSPECT_STALL"
            else:
                consecutive_frozen_probes = 0
                if upd_ms > 0:
                    last_observed_updated_ms = upd_ms
            return "WORKING"

        try:
            while time.monotonic() < deadline and reconnect_attempts <= max_reconnects:
                remaining = deadline - time.monotonic()
                if remaining <= 0.3:
                    break

                headers = self._headers(content_type="application/connect+json")
                headers["Accept"] = "application/connect+json"
                headers["Connect-Accept-Encoding"] = "identity"
                frame_body = encode_connect_frame(
                    {
                        "cursors": [
                            {
                                "agentId": bot_id,
                                "sessionId": session_id,
                                "generation": int(cur_generation),
                                "afterUpdatedSeq": str(cur_seq),
                            }
                        ],
                        "includeUnlistedAgents": False,
                        "inlineBodyMaxBytes": 262144,
                    }
                )
                cursor_too_old = False
                stream_ended_cleanly = False
                hit_silence = False

                try:
                    conn, resp = _open_connect_stream(
                        self.api_origin,
                        "/aiserver.v1.GrokBotService/WatchGrokBotTranscripts",
                        headers=headers,
                        frame_body=frame_body,
                        timeout_s=min(20.0, max(1.0, remaining)),
                    )
                except CloudError as exc:
                    if exc.code in ("AUTH_EXPIRED", "SIGN_IN_POLICY_VIOLATION", "RATE_LIMITED"):
                        raise
                    reconnect_attempts += 1
                    probe_state = _run_health_probe()
                    if probe_state != "WORKING":
                        final_state = probe_state
                        break
                    if reconnect_attempts > max_reconnects or (deadline - time.monotonic()) <= 1.0:
                        break
                    time.sleep(min(2.0, max(0.2, deadline - time.monotonic())))
                    continue

                try:
                    sock = getattr(resp.fp, "raw", None)
                    raw_sock = getattr(sock, "_sock", None) if sock is not None else None
                    if raw_sock is not None:
                        try:
                            raw_sock.settimeout(max(0.2, min(stale_after_s, remaining)))
                        except OSError:
                            pass
                    for frame in iter_connect_frames(resp):
                        now = time.monotonic()
                        remaining = deadline - now
                        if remaining <= 0:
                            break
                        if raw_sock is not None:
                            try:
                                raw_sock.settimeout(max(0.2, min(stale_after_s, remaining)))
                            except OSError:
                                pass

                        if isinstance(frame.get("boxState"), dict):
                            st_obj = frame["boxState"].get("state")
                            run_st = st_obj.get("runState") if isinstance(st_obj, dict) else st_obj
                            if on_progress:
                                on_progress("sandbox", 30, f"Cloud sandbox state: {run_st}", "")

                        if isinstance(frame.get("computerActions"), dict):
                            actions = frame["computerActions"].get("actions") or []
                            if actions and on_progress:
                                on_progress("computer_use", 55, f"Grok Bot running {len(actions)} cloud computer action(s)", "")

                        if isinstance(frame.get("turnFailed"), dict):
                            tf = frame["turnFailed"]
                            if tf.get("agentId") == bot_id and (tf.get("sessionId") or "") == session_id:
                                failure_summary = str(tf.get("summary") or f"code={tf.get('code')}")
                                final_state = "FAILED"
                                break

                        if isinstance(frame.get("cursorTooOld"), dict):
                            cto = frame["cursorTooOld"]
                            if cto.get("agentId") == bot_id and (cto.get("sessionId") or "") == session_id:
                                cursor_too_old = True
                                if cto.get("generation") is not None:
                                    cur_generation = int(cto.get("generation") or cur_generation)
                                break

                        rows = frame.get("rows")
                        if isinstance(rows, dict) and rows.get("agentId") == bot_id and (rows.get("sessionId") or "") == session_id:
                            next_gen = int(rows.get("generation") or 0)
                            is_replay = rows.get("replay") is True
                            if next_gen != cur_generation:
                                cur_generation = next_gen
                                cur_seq = 0
                                messages.clear()
                                message_order.clear()
                                seen_sent_echo = False
                            entries = rows.get("entries") or []
                            entries_sorted = sorted(
                                (e for e in entries if isinstance(e, dict)),
                                key=lambda e: _parse_uint64(e.get("updatedSeq") if e.get("updatedSeq") is not None else e.get("seq")),
                            )
                            for entry in entries_sorted:
                                upd = _parse_uint64(entry.get("updatedSeq") if entry.get("updatedSeq") is not None else entry.get("seq"))
                                if upd <= cur_seq:
                                    continue
                                cur_seq = upd
                                body = decode_transcript_entry(entry)
                                if not body:
                                    continue
                                if _is_sent_user_echo(body, entry, sent_message_id):
                                    seen_sent_echo = True
                                    continue
                                if is_replay and sent_message_id and not seen_sent_echo:
                                    continue
                                if _is_assistant_text_entry(body, entry, sent_message_id):
                                    eid = str(entry.get("entryId") or body.get("id") or f"seq-{upd}")
                                    text = str(body["message"]["content"])
                                    if eid not in messages:
                                        message_order.append(eid)
                                    messages[eid] = text
                                    snap = _update_shared(phase="streaming", last_preview=text[-240:])
                                    _emit_snapshot(snap)
                                    if on_progress:
                                        on_progress("streaming", 75, "Receiving Grok Bot reply", text[-240:])

                        agent_state = frame.get("agentState")
                        if isinstance(agent_state, dict):
                            live_rows = [
                                r
                                for r in (agent_state.get("live") or [])
                                if isinstance(r, dict)
                                and r.get("agentId") == bot_id
                                and (r.get("sessionId") or "") == session_id
                            ]
                            for live in live_rows:
                                activity = live.get("activity") if isinstance(live.get("activity"), dict) else {}
                                detail = str(activity.get("detail") or "").strip()
                                srv_stale = _parse_uint64(live.get("staleAfterMs"))
                                if srv_stale > 0:
                                    stale_after_s = max(30.0, min(srv_stale / 1000.0, 300.0))
                                settlement = live.get("lastTurnSettlement") if isinstance(live.get("lastTurnSettlement"), dict) else None
                                s_outcome = normalize_settlement_outcome(settlement.get("outcome")) if settlement else ""
                                s_ms = _parse_uint64(settlement.get("settledAtMs")) if settlement else 0
                                if settlement is not None:
                                    last_settlement_obj = settlement
                                    if _settlement_confirms_failure(s_outcome, s_ms):
                                        failure_summary = f"Turn settled with outcome={s_outcome}"
                                        final_state = "FAILED"
                                        break
                                is_busy = bool(
                                    live.get("isRunning")
                                    or live.get("isComposingMessage")
                                    or live.get("hasRunningSubagents")
                                )
                                snap = _update_shared(
                                    phase="composing" if live.get("isComposingMessage") else ("running" if is_busy else "idle"),
                                    is_running=bool(live.get("isRunning")),
                                    has_running_subagents=bool(live.get("hasRunningSubagents")),
                                    activity_detail=detail or shared_state.get("activity_detail", ""),
                                )
                                _emit_snapshot(snap)
                                if is_busy:
                                    saw_running = True
                                    if on_progress:
                                        phase = "composing" if live.get("isComposingMessage") else "running"
                                        sub_note = " (subagents)" if live.get("hasRunningSubagents") else ""
                                        msg = f"Grok Bot is {phase}{sub_note}: {detail}" if detail else f"Grok Bot is {phase}{sub_note}"
                                        on_progress(phase, 65, msg, "")
                                elif messages:
                                    if saw_running or (settlement is not None and _settlement_confirms_success(s_outcome, s_ms)):
                                        final_state = "COMPLETED"
                            if final_state in ("COMPLETED", "FAILED"):
                                break
                    else:
                        stream_ended_cleanly = True
                except (TimeoutError, socket.timeout):
                    hit_silence = True
                except CloudError as exc:
                    if exc.code in ("TURN_FAILED", "AUTH_EXPIRED", "SIGN_IN_POLICY_VIOLATION", "RATE_LIMITED"):
                        raise
                    reconnect_attempts += 1
                finally:
                    try:
                        conn.close()
                    except Exception:
                        pass

                if final_state in ("COMPLETED", "FAILED", "SUSPECT_STALL"):
                    break

                if cursor_too_old or hit_silence or stream_ended_cleanly:
                    probe_state = _run_health_probe()
                    if probe_state != "WORKING":
                        final_state = probe_state
                        break
                    # Avoid tight-loop reconnecting on simple mock EOF when no status endpoint exists
                    if stream_ended_cleanly:
                        try:
                            probe_rows = self.list_agent_statuses([bot_id], timeout_s=5.0)
                        except CloudError:
                            probe_rows = []
                        if not probe_rows:
                            break
                        st0 = probe_rows[0]
                        if not (st0["is_running"] or st0["is_composing"] or st0["has_running_subagents"]):
                            break
                    reconnect_attempts += 1
        finally:
            # Strict deadlock-free shutdown: signal WITHOUT holding state_lock, then join
            # before returning so zero late plugin/progress frames can follow the RPC response.
            stop_event.set()
            keepalive_thread.join(timeout=2.0)

        merged_text = "\n\n".join(messages[eid] for eid in message_order if messages.get(eid, "").strip()).strip()
        if final_state == "WORKING" and merged_text and not saw_running:
            final_state = "COMPLETED"
        final_snap = _update_shared(state=final_state)
        _emit_snapshot(final_snap)
        if final_state == "FAILED":
            raise CloudError(f"Grok Bot turn failed: {failure_summary or 'unknown'}", code="TURN_FAILED")
        return {
            "state": final_state,
            "completed": final_state == "COMPLETED",
            "text": merged_text,
            "generation": cur_generation,
            "after_updated_seq": str(cur_seq),
            "timed_out": final_state != "COMPLETED",
            "activity_detail": final_snap.get("activity_detail", ""),
            "elapsed_s": final_snap.get("elapsed_s", 0.0),
            "diagnostics": {
                "send_status": last_send_status,
                "last_settlement": last_settlement_obj,
                "is_running": final_snap.get("is_running"),
                "has_running_subagents": final_snap.get("has_running_subagents"),
                "stale_after_s": stale_after_s,
            },
        }


def _is_sent_user_echo(
    body: dict[str, Any],
    entry: dict[str, Any],
    sent_message_id: str | None,
) -> bool:
    if not sent_message_id:
        return False
    return (
        body.get("messageId") == sent_message_id
        or entry.get("entryId") == sent_message_id
        or body.get("id") == sent_message_id
    )


def _is_assistant_text_entry(
    body: dict[str, Any],
    entry: dict[str, Any],
    sent_message_id: str | None,
) -> bool:
    if body.get("kind") != "send-message":
        return False
    msg = body.get("message")
    if not isinstance(msg, dict) or msg.get("type") != "text":
        return False
    content = msg.get("content")
    if not isinstance(content, str) or not content.strip():
        return False
    # Exclude echoes of the caller's own outbound user message if flagged
    role = str(body.get("role") or msg.get("role") or "").lower()
    if role == "user":
        return False
    if sent_message_id and (
        body.get("messageId") == sent_message_id
        or entry.get("entryId") == sent_message_id
        or body.get("id") == sent_message_id
    ):
        return False
    return True
