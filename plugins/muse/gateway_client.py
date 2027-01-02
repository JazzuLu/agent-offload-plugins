#!/usr/bin/env python3
"""Pure-stdlib clients for Muse Mode B (HTTP Gateway) & Mode C (Webhook / Callback Bridge)."""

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
_TARGET_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")


class GatewayWebhookError(RuntimeError):
    """Typed error for Muse HTTP Gateway or Webhook calls."""

    def __init__(self, message: str, *, code: str = "RPC_FAILED", http_status: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.http_status = http_status


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect refused ({code})", headers, fp)


def _unwrap_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(host.strip().strip("[]"))
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_forbidden_metadata_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved)


def _is_private_or_loopback_host(host: str) -> bool:
    h = host.strip().lower()
    if h in ("localhost", "127.0.0.1", "::1") or h.endswith(".ts.net"):
        return True
    ip = _unwrap_ip(h)
    if ip is None or _is_forbidden_metadata_ip(ip):
        return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _TAILSCALE_CGNAT:
        return True
    return bool(ip.is_loopback or ip.is_private)


def _check_resolved_host(host: str, *, allow_private: bool, allow_loopback: bool) -> None:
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
            parsed = _unwrap_ip(info[4][0])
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
    """Validate MUSE_GATEWAY_URL: https:// (non-metadata) or http:// on loopback/private/Tailnet."""
    val = (raw or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(val)
    if parsed.username or parsed.password:
        raise ValueError("MUSE_GATEWAY_URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("MUSE_GATEWAY_URL must not contain query or fragment")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("MUSE_GATEWAY_URL must include a hostname")
    literal = _unwrap_ip(host)
    if literal is not None and _is_forbidden_metadata_ip(literal):
        raise ValueError("MUSE_GATEWAY_URL must not target link-local, metadata, multicast, or unspecified IPs")
    if parsed.scheme == "https":
        return val
    if parsed.scheme == "http" and _is_private_or_loopback_host(host):
        return val
    raise ValueError("MUSE_GATEWAY_URL must use https:// (or http:// on loopback, RFC1918/Tailscale private IP, or *.ts.net)")


def validate_webhook_url(raw: str, *, env_name: str = "MUSE_WEBHOOK_URL") -> str:
    """Validate MUSE_WEBHOOK_URL or MUSE_BRIDGE_URL: public https:// or loopback http:// for local tests."""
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
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    data = None if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
    req_headers = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json; charset=utf-8")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=max(0.5, float(timeout_s))) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise GatewayWebhookError("Response exceeded 4 MiB cap", code="RESPONSE_TOO_LARGE")
            if not raw.strip():
                return {}
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
            return parsed if isinstance(parsed, dict) else {"data": parsed}
    except urllib.error.HTTPError as exc:
        err_text = exc.read(4096).decode("utf-8", errors="replace")
        if exc.code in (401, 403):
            raise GatewayWebhookError(f"Authentication failed ({exc.code}): {err_text[:200]}", code="AUTH_FAILED", http_status=exc.code) from exc
        raise GatewayWebhookError(f"HTTP {exc.code}: {err_text[:200]}", code="HTTP_ERROR", http_status=exc.code) from exc
    except urllib.error.URLError as exc:
        raise GatewayWebhookError(f"Network error: {exc.reason}", code="NETWORK_ERROR") from exc


class MuseGatewayClient:
    """Mode B client for a user-operated Muse HTTP Gateway (e.g. local musegadget or MuseKnock bridge)."""

    def __init__(self, gateway_url: str, gateway_token: str) -> None:
        self.gateway_url = validate_gateway_url(gateway_url)
        self.gateway_token = gateway_token.strip()
        if not self.gateway_token:
            raise ValueError("MUSE_GATEWAY_TOKEN is required for gateway mode")
        self._host = (urllib.parse.urlparse(self.gateway_url).hostname or "").lower()

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.gateway_token}"}

    def _preflight(self) -> None:
        _check_resolved_host(self._host, allow_private=True, allow_loopback=True)

    def health(self, *, timeout_s: float = 5.0) -> dict[str, Any]:
        self._preflight()
        return _http_json(f"{self.gateway_url}/health", method="GET", headers=self._headers(), timeout_s=timeout_s)

    def list_vms(self, *, timeout_s: float = 10.0) -> list[dict[str, Any]]:
        self._preflight()
        res = _http_json(f"{self.gateway_url}/vms", method="GET", headers=self._headers(), timeout_s=timeout_s)
        vms = res.get("vms") or res.get("vm_list") or []
        return [v for v in vms if isinstance(v, dict)]

    def dispatch(
        self,
        *,
        target_id: str,
        prompt: str,
        session_id: str | None = None,
        run_id: str | None = None,
        timeout_s: float = 30.0,
    ) -> dict[str, Any]:
        self._preflight()
        if target_id and not _TARGET_ID_RE.match(target_id):
            raise GatewayWebhookError("Invalid Muse target_id", code="INVALID_TARGET")
        payload: dict[str, Any] = {"target_id": target_id or "default", "prompt": prompt}
        if session_id:
            payload["session_id"] = session_id
        if run_id:
            payload["run_id"] = run_id
        return _http_json(f"{self.gateway_url}/dispatch", method="POST", headers=self._headers(), body=payload, timeout_s=timeout_s)

    def status(self, *, run_id: str, timeout_s: float = 10.0) -> dict[str, Any]:
        self._preflight()
        q = urllib.parse.quote(run_id, safe="")
        return _http_json(f"{self.gateway_url}/status?run_id={q}", method="GET", headers=self._headers(), timeout_s=timeout_s)


class MuseWebhookClient:
    """Mode C client for Webhook trigger + optional synchronous Callback Bridge."""

    def __init__(
        self,
        *,
        webhook_url: str = "",
        webhook_key: str = "",
        bridge_url: str = "",
        bridge_key: str = "",
    ) -> None:
        self.webhook_url = validate_webhook_url(webhook_url, env_name="MUSE_WEBHOOK_URL") if webhook_url.strip() else ""
        self.webhook_key = webhook_key.strip()
        self.bridge_url = validate_webhook_url(bridge_url, env_name="MUSE_BRIDGE_URL").rstrip("/") if bridge_url.strip() else ""
        self.bridge_key = bridge_key.strip()
        if not self.webhook_url and not self.bridge_url:
            raise ValueError("MUSE_WEBHOOK_URL or MUSE_BRIDGE_URL is required for webhook mode")

    def trigger(
        self,
        *,
        prompt: str,
        target_id: str = "default",
        session_id: str | None = None,
        run_id: str | None = None,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        if self.bridge_url:
            host = (urllib.parse.urlparse(self.bridge_url).hostname or "").lower()
            allow_loopback = host in ("127.0.0.1", "::1", "localhost")
            _check_resolved_host(host, allow_private=False, allow_loopback=allow_loopback)
            headers = {"Authorization": f"Bearer {self.bridge_key}"} if self.bridge_key else {}
            payload: dict[str, Any] = {"prompt": prompt, "target_id": target_id}
            if session_id:
                payload["session_id"] = session_id
            if run_id:
                payload["run_id"] = run_id
            return _http_json(f"{self.bridge_url}/dispatch", method="POST", headers=headers, body=payload, timeout_s=timeout_s)

        host = (urllib.parse.urlparse(self.webhook_url).hostname or "").lower()
        allow_loopback = host in ("127.0.0.1", "::1", "localhost")
        _check_resolved_host(host, allow_private=False, allow_loopback=allow_loopback)
        headers = {"Authorization": f"Bearer {self.webhook_key}"} if self.webhook_key else {}
        payload = {"prompt": prompt, "target_id": target_id}
        if session_id:
            payload["session_id"] = session_id
        if run_id:
            payload["run_id"] = run_id
        return _http_json(self.webhook_url, method="POST", headers=headers, body=payload, timeout_s=timeout_s)
