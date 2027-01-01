#!/usr/bin/env python3
"""Pure-stdlib clients for Grok Bot Mode B (sand-host HTTP Gateway) & Mode C (Official Routine Webhook)."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_BOT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


class GatewayWebhookError(RuntimeError):
    """Typed error for sand-host HTTP Gateway or Official Routine Webhook calls."""

    def __init__(self, message: str, *, code: str = "RPC_FAILED", http_status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect refused ({code})", headers, fp)


_TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _unwrap_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(host.strip().strip("[]"))
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_forbidden_metadata_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Block link-local (AWS/GCP metadata 169.254.0.0/16, fe80::/10), multicast, unspecified."""
    return bool(ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved)


def _is_private_or_loopback_host(host: str) -> bool:
    h = host.strip().lower()
    if h in ("localhost", "127.0.0.1", "::1") or h.endswith(".ts.net"):
        return True
    ip = _unwrap_ip(h)
    if ip is None:
        return False
    if _is_forbidden_metadata_ip(ip):
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_CGNAT:
        return True
    return bool(ip.is_loopback or ip.is_private)


def _check_resolved_host(host: str, *, allow_private: bool, allow_loopback: bool) -> None:
    """Defense-in-depth DNS resolution check blocking link-local/metadata SSRF before connect."""
    literal = _unwrap_ip(host)
    if literal is not None:
        ips = [literal]
    else:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError:
            return
        ips = []
        for info in infos:
            addr = info[4][0]
            parsed = _unwrap_ip(addr)
            if parsed is not None:
                ips.append(parsed)
    for ip in ips:
        if _is_forbidden_metadata_ip(ip):
            raise GatewayWebhookError(f"Refused connection to forbidden link-local/metadata IP ({ip})", code="SSRF_BLOCKED")
        if ip.is_loopback and not allow_loopback:
            raise GatewayWebhookError(f"Refused connection to loopback IP ({ip})", code="SSRF_BLOCKED")
        is_cgnat = isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_CGNAT
        if (ip.is_private or is_cgnat) and not ip.is_loopback and not allow_private:
            raise GatewayWebhookError(f"Refused connection to private IP ({ip})", code="SSRF_BLOCKED")


def validate_gateway_url(raw: str) -> str:
    """Validate GROKBOT_GATEWAY_URL: https:// (non-metadata) or http:// on loopback/private/Tailnet."""
    val = (raw or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(val)
    if parsed.username or parsed.password:
        raise ValueError("GROKBOT_GATEWAY_URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("GROKBOT_GATEWAY_URL must not contain query or fragment")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("GROKBOT_GATEWAY_URL must include a hostname")
    literal = _unwrap_ip(host)
    if literal is not None and _is_forbidden_metadata_ip(literal):
        raise ValueError("GROKBOT_GATEWAY_URL must not target link-local, metadata, multicast, or unspecified IPs")
    if parsed.scheme == "https":
        return val
    if parsed.scheme == "http" and _is_private_or_loopback_host(host):
        return val
    raise ValueError("GROKBOT_GATEWAY_URL must use https:// (or http:// on loopback, RFC1918/Tailscale private IP, or *.ts.net)")


def validate_webhook_url(raw: str, *, env_name: str = "GROK_BOT_WEBHOOK_URL") -> str:
    """Validate official Routine Webhook or bridge URL: public https:// or loopback http:// for tests."""
    val = (raw or "").strip()
    parsed = urllib.parse.urlparse(val)
    if parsed.username or parsed.password:
        raise ValueError(f"{env_name} must not contain embedded credentials")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"{env_name} must include a hostname")
    literal = _unwrap_ip(host)
    if literal is not None and _is_forbidden_metadata_ip(literal):
        raise ValueError(f"{env_name} must not target link-local, metadata, multicast, or unspecified IPs")
    if parsed.scheme == "https":
        if literal is not None and (literal.is_loopback or literal.is_private):
            raise ValueError(f"{env_name} HTTPS URL must not target loopback or private IPs")
        if host == "localhost" or host.endswith((".local", ".internal")):
            raise ValueError(f"{env_name} HTTPS URL must target a public host")
        return val
    if parsed.scheme == "http" and host in ("127.0.0.1", "::1", "localhost"):
        return val
    raise ValueError(f"{env_name} must use https:// (loopback http:// allowed for local tests)")


def _http_json(
    url: str,
    *,
    method: str = "POST",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    timeout_s: float = 30.0,
    allow_private: bool = False,
    allow_loopback: bool = False,
) -> Any:
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    is_loopback_http = parsed.scheme == "http" and host in ("127.0.0.1", "::1", "localhost")
    _check_resolved_host(host, allow_private=allow_private, allow_loopback=allow_loopback or is_loopback_http)
    raw_body = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=raw_body, headers=headers or {}, method=method)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=max(2.0, min(float(timeout_s), 180.0))) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise GatewayWebhookError("Response exceeded 4 MiB cap", code="RESPONSE_TOO_LARGE", http_status=resp.status)
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                return {}
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return {"text": text}
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(4096).decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        if exc.code in (401, 403):
            raise GatewayWebhookError(
                f"Authorization failed (HTTP {exc.code})",
                code="AUTH_EXPIRED",
                http_status=exc.code,
            ) from exc
        if exc.code == 429:
            raise GatewayWebhookError(
                "Upstream rate limited (HTTP 429)",
                code="RATE_LIMITED",
                http_status=429,
            ) from exc
        raise GatewayWebhookError(
            f"HTTP {exc.code}{': ' + detail[:200] if detail else ''}",
            code="HTTP_ERROR",
            http_status=exc.code,
        ) from exc
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        raise GatewayWebhookError(f"Network error: {exc}", code="NETWORK_PROXY_ERROR") from exc


class SandGatewayClient:
    """Mode B: client for a running Grok Bot sand-host local/Tailnet HTTP Gateway."""

    def __init__(self, *, base_url: str, token: str) -> None:
        self.base_url = validate_gateway_url(base_url)
        if not token or not token.strip():
            raise GatewayWebhookError("Missing SAND_GATEWAY_TOKEN", code="AUTH_EXPIRED")
        self.token = token.strip()

    def _headers(self, *, auth: bool = True) -> dict[str, str]:
        h = {"Content-Type": "application/json", "Accept": "application/json"}
        if auth:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    def health(self, *, timeout_s: float = 5.0) -> dict[str, Any]:
        res = _http_json(
            f"{self.base_url}/health",
            method="GET",
            headers=self._headers(auth=False),
            timeout_s=timeout_s,
            allow_private=True,
            allow_loopback=True,
        )
        return res if isinstance(res, dict) else {"ok": False}

    def list_agents(self, *, timeout_s: float = 15.0) -> list[dict[str, Any]]:
        res = _http_json(
            f"{self.base_url}/api/listAgents",
            method="POST",
            headers=self._headers(),
            body={},
            timeout_s=timeout_s,
            allow_private=True,
            allow_loopback=True,
        )
        rows = res if isinstance(res, list) else (res.get("agents") if isinstance(res, dict) else [])
        out: list[dict[str, Any]] = []
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            aid = str(row.get("id") or row.get("agentId") or "").strip()
            if not aid or not _BOT_ID_RE.match(aid):
                continue
            out.append(
                {
                    "id": aid,
                    "name": str(row.get("name") or row.get("title") or aid).strip(),
                    "description": str(row.get("description") or "").strip(),
                    "is_room": bool(row.get("isGroup")),
                }
            )
        return out

    def send_message(self, *, agent_id: str, message: str, timeout_s: float = 120.0) -> dict[str, Any]:
        if not _BOT_ID_RE.match(agent_id):
            raise GatewayWebhookError(f"Invalid agent_id: {agent_id!r}", code="BOT_ID_REQUIRED")
        res = _http_json(
            f"{self.base_url}/api/sendMessage",
            method="POST",
            headers=self._headers(),
            body={"id": agent_id, "message": message},
            timeout_s=timeout_s,
            allow_private=True,
            allow_loopback=True,
        )
        return res if isinstance(res, dict) else {"text": str(res)}


class RoutineWebhookClient:
    """Mode C: client for official Grok Bot Routine Webhooks or a callback bridge."""

    def __init__(
        self,
        *,
        webhook_url: str | None = None,
        webhook_key: str | None = None,
        bridge_url: str | None = None,
        bridge_key: str | None = None,
    ) -> None:
        self.bridge_url = validate_webhook_url(bridge_url, env_name="GROK_BOT_BRIDGE_URL") if bridge_url else None
        self.bridge_key = (bridge_key or "").strip() or None
        self.webhook_url = validate_webhook_url(webhook_url, env_name="GROK_BOT_WEBHOOK_URL") if webhook_url else None
        self.webhook_key = (webhook_key or "").strip() or None
        if not self.bridge_url and not self.webhook_url:
            raise GatewayWebhookError("Configure GROK_BOT_WEBHOOK_URL or GROK_BOT_BRIDGE_URL", code="AUTH_EXPIRED")

    def dispatch(
        self,
        *,
        prompt: str,
        run_id: str,
        target: str = "default",
        remote_session_id: str | None = None,
        timeout_s: float = 120.0,
    ) -> dict[str, Any]:
        if self.bridge_url:
            headers = {"Content-Type": "application/json", "Accept": "application/json"}
            if self.bridge_key:
                headers["Authorization"] = f"Bearer {self.bridge_key}"
            body: dict[str, Any] = {"prompt": prompt, "run_id": run_id, "target": target}
            if remote_session_id:
                body["remote_session_id"] = remote_session_id
            res = _http_json(self.bridge_url, method="POST", headers=headers, body=body, timeout_s=timeout_s)
            text = _extract_text(res) or json.dumps(res, ensure_ascii=False)
            sid = (res.get("remote_session_id") or res.get("run_id") or remote_session_id or run_id) if isinstance(res, dict) else run_id
            return {"mode": "bridge", "text": text, "remote_session_id": str(sid), "raw": res}

        assert self.webhook_url is not None
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.webhook_key:
            headers["Authorization"] = f"Bearer {self.webhook_key}"
        payload: dict[str, Any] = {
            "prompt": prompt,
            "message": prompt,
            "run_id": run_id,
            "target": target,
        }
        if remote_session_id:
            payload["session_id"] = remote_session_id
        res = _http_json(self.webhook_url, method="POST", headers=headers, body=payload, timeout_s=timeout_s)
        direct_text = _extract_text(res)
        if direct_text:
            text = direct_text
        else:
            text = (
                "Grok Bot Routine webhook triggered successfully (asynchronous routine).\n\n"
                f"- `run_id`: `{run_id}`\n"
                "- Note: Direct Grok Bot webhooks are fire-and-forget. Configure `GROK_BOT_BRIDGE_URL` "
                "or use Cloud PKCE mode to stream the final reply back automatically."
            )
        sid = (res.get("run_id") or res.get("id") or remote_session_id or f"webhook-{run_id}") if isinstance(res, dict) else f"webhook-{run_id}"
        return {"mode": "webhook", "text": text, "remote_session_id": str(sid), "raw": res}


def _extract_text(obj: Any) -> str:
    if isinstance(obj, str):
        return obj.strip()
    if not isinstance(obj, dict):
        return ""
    for key in ("answer_text", "answer", "brief_markdown", "response", "reply", "output_text", "message", "text", "content"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""
