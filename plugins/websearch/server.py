#!/usr/bin/env python3
"""official/websearch — Pure-stdlib Tier-2 stdio-rpc multi-engine web search connector.

Security & compliance invariants:
- Pure Python 3.10+ stdlib (zero third-party packages).
- Explicit env-var keys only (`TAVILY_API_KEY`, `JINA_API_KEY`, `SERPER_API_KEY`).
- Refuses HTTP redirects so API keys are never leaked cross-origin.
- Enforces HTTPS (or loopback HTTP for local unit-test mocks) and rejects embedded URL credentials.
- Returns honest `needs_input(kind="auth_login")` when no provider API key is configured.
"""

from __future__ import annotations

import json
import os
import pathlib
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

PROTOCOL_VERSION = "2.0"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB

DEFAULT_BASES = {
    "tavily": "https://api.tavily.com",
    "jina": "https://s.jina.ai",
    "serper": "https://google.serper.dev",
}

AUTH_URLS = {
    "tavily": "https://app.tavily.com/home",
    "jina": "https://jina.ai/?sui=apikey",
    "serper": "https://serper.dev/api-key",
}

ENV_KEYS = {
    "tavily": "TAVILY_API_KEY",
    "jina": "JINA_API_KEY",
    "serper": "SERPER_API_KEY",
}

BASE_ENV_KEYS = {
    "tavily": "TAVILY_API_BASE",
    "jina": "JINA_API_BASE",
    "serper": "SERPER_API_BASE",
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, f"Refusing HTTP redirect ({code})", headers, fp)


class _RpcAvailabilityError(RuntimeError):
    pass


def _send(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _send_error(rid: Any, code: int, message: str, *, category: str = "internal") -> None:
    _send(
        {
            "jsonrpc": "2.0",
            "id": rid,
            "error": {
                "code": code,
                "message": message,
                "data": {"category": category},
            },
        }
    )


def _validate_api_base(raw_base: str, default_base: str, env_name: str) -> str:
    base = (raw_base or default_base).strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.username or parsed.password:
        raise ValueError(f"{env_name} must not contain embedded credentials")
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        if not host:
            raise ValueError(f"{env_name} missing hostname")
        return base
    if scheme == "http" and host in ("127.0.0.1", "::1", "localhost"):
        return base
    raise ValueError(f"{env_name} must use https:// (or loopback http:// for local tests): {base!r}")


def _data_dir() -> pathlib.Path | None:
    raw = (os.environ.get("AO_PLUGIN_DATA_DIR") or "").strip()
    if not raw:
        return None
    p = pathlib.Path(raw).expanduser().resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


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


def _load_saved_credentials() -> dict[str, str]:
    ddir = _data_dir()
    if ddir is None:
        return {}
    cfile = ddir / "credentials.json"
    if not cfile.is_file():
        return {}
    try:
        obj = json.loads(cfile.read_text(encoding="utf-8"))
        return {str(k): str(v).strip() for k, v in obj.items() if isinstance(v, str) and v.strip()} if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _save_credentials(creds: dict[str, str]) -> None:
    ddir = _data_dir()
    if ddir is None:
        return
    cfile = ddir / "credentials.json"
    tmp = ddir / f".credentials.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(creds, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    _atomic_replace_retry(tmp, cfile)
    if os.name != "nt":
        try:
            os.chmod(cfile, 0o600)
        except OSError:
            pass


def _configured_keys() -> dict[str, str]:
    saved = _load_saved_credentials()
    out: dict[str, str] = {}
    for prov, env_name in ENV_KEYS.items():
        val = (os.environ.get(env_name) or "").strip() or saved.get(env_name, "")
        if val:
            out[prov] = val
    return out


def _select_provider(target: str) -> tuple[str | None, str]:
    keys = _configured_keys()
    req = (target or "").strip().lower()
    if req in ("", "default", "auto"):
        pref = (os.environ.get("WEBSEARCH_PROVIDER") or "").strip().lower()
        if pref in ENV_KEYS:
            if pref in keys:
                return pref, keys[pref]
            return pref, ""
        for prov in ("tavily", "jina", "serper"):
            if prov in keys:
                return prov, keys[prov]
        return None, ""
    if req in ENV_KEYS:
        return req, keys.get(req, "")
    raise ValueError(f"Unsupported websearch target/provider: {target!r} (expected tavily, jina, serper, or default)")


def _http_request_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    req_headers = {"Accept": "application/json", "User-Agent": "agent-offload-websearch/0.1.0", **headers}
    data: bytes | None = None
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers=req_headers)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=max(3.0, min(timeout_s, 120.0))) as resp:
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError("Websearch API response exceeded 4 MiB safety cap")
        return json.loads(raw.decode("utf-8"))


def _auth_needs_input(run_id: str, remote_session_id: str | None, provider: str | None, reason: str) -> dict[str, Any]:
    action_url = AUTH_URLS.get(provider or "tavily", AUTH_URLS["tavily"])
    return {
        "status": "needs_input",
        "checkpoint_token": secrets.token_hex(16),
        "input_request": {
            "kind": "auth_login",
            "prompt": reason,
            "action_url": action_url,
            "secret_fields": [
                {"name": "TAVILY_API_KEY", "label": "Tavily API Key", "secret": True, "required": False},
                {"name": "JINA_API_KEY", "label": "Jina API Key", "secret": True, "required": False},
                {"name": "SERPER_API_KEY", "label": "Serper API Key", "secret": True, "required": False},
            ],
        },
        "remote_session_id": remote_session_id or f"websearch-pending-{run_id}",
    }


def _search_tavily(query: str, api_key: str, timeout_s: float) -> tuple[str, list[dict[str, str]]]:
    base = _validate_api_base(os.environ.get(BASE_ENV_KEYS["tavily"]) or "", DEFAULT_BASES["tavily"], BASE_ENV_KEYS["tavily"])
    url = base if base.endswith("/search") else f"{base}/search"
    resp = _http_request_json(
        url,
        method="POST",
        headers={"Authorization": f"Bearer {api_key}"},
        payload={"query": query, "search_depth": "advanced", "max_results": 8, "include_answer": True},
        timeout_s=timeout_s,
    )
    lines: list[str] = []
    answer = str(resp.get("answer") or "").strip()
    if answer:
        lines.append(f"### Summary\n{answer}\n")
    citations: list[dict[str, str]] = []
    results = resp.get("results") if isinstance(resp.get("results"), list) else []
    if results:
        lines.append("### Search Results")
        for idx, item in enumerate(results[:8], 1):
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or item.get("url") or f"Result {idx}").strip()
            rurl = str(item.get("url") or "").strip()
            snippet = str(item.get("content") or item.get("snippet") or "").strip()
            if rurl:
                citations.append({"title": title[:180], "url": rurl})
                lines.append(f"{idx}. [{title}]({rurl})\n   {snippet[:400]}")
    return "\n".join(lines).strip() or "Tavily search returned no results.", citations


def _search_jina(query: str, api_key: str, timeout_s: float) -> tuple[str, list[dict[str, str]]]:
    base = _validate_api_base(os.environ.get(BASE_ENV_KEYS["jina"]) or "", DEFAULT_BASES["jina"], BASE_ENV_KEYS["jina"])
    url = f"{base}/?q={urllib.parse.quote(query)}"
    resp = _http_request_json(
        url,
        method="GET",
        headers={"Authorization": f"Bearer {api_key}", "X-Return-Format": "markdown"},
        timeout_s=timeout_s,
    )
    data = resp.get("data") if isinstance(resp.get("data"), list) else []
    lines: list[str] = ["### Search Results"]
    citations: list[dict[str, str]] = []
    for idx, item in enumerate(data[:8], 1):
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or item.get("url") or f"Result {idx}").strip()
        rurl = str(item.get("url") or "").strip()
        snippet = str(item.get("description") or item.get("content") or "").strip()
        if rurl:
            citations.append({"title": title[:180], "url": rurl})
            lines.append(f"{idx}. [{title}]({rurl})\n   {snippet[:400]}")
    return ("\n".join(lines).strip() if citations else "Jina search returned no results."), citations


def _search_serper(query: str, api_key: str, timeout_s: float) -> tuple[str, list[dict[str, str]]]:
    base = _validate_api_base(os.environ.get(BASE_ENV_KEYS["serper"]) or "", DEFAULT_BASES["serper"], BASE_ENV_KEYS["serper"])
    url = base if base.endswith("/search") else f"{base}/search"
    resp = _http_request_json(
        url,
        method="POST",
        headers={"X-API-KEY": api_key},
        payload={"q": query, "num": 8},
        timeout_s=timeout_s,
    )
    lines: list[str] = []
    ab = resp.get("answerBox") if isinstance(resp.get("answerBox"), dict) else {}
    ans = str(ab.get("answer") or ab.get("snippet") or "").strip()
    if ans:
        lines.append(f"### Summary\n{ans}\n")
    organic = resp.get("organic") if isinstance(resp.get("organic"), list) else []
    citations: list[dict[str, str]] = []
    if organic:
        lines.append("### Search Results")
        for idx, item in enumerate(organic[:8], 1):
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or item.get("link") or f"Result {idx}").strip()
            rurl = str(item.get("link") or "").strip()
            snippet = str(item.get("snippet") or "").strip()
            if rurl:
                citations.append({"title": title[:180], "url": rurl})
                lines.append(f"{idx}. [{title}]({rurl})\n   {snippet[:400]}")
    return ("\n".join(lines).strip() or "Serper search returned no results."), citations


def _handle_handshake() -> dict[str, Any]:
    caps = ["web_research", "needs_input_resume", "quota_hint"]
    keys = _configured_keys()
    if keys:
        provs = ", ".join(sorted(keys.keys()))
        return {
            "protocol_version": PROTOCOL_VERSION,
            "auth_status": "authenticated",
            "capabilities": caps,
            "quota_hint": {"billing_mode": "api", "providers": sorted(keys.keys())},
            "doctor": {"ok": True, "hints": [f"Configured websearch providers: {provs}."]},
        }
    return {
        "protocol_version": PROTOCOL_VERSION,
        "auth_status": "needs_login",
        "capabilities": caps,
        "quota_hint": None,
        "doctor": {
            "ok": False,
            "hints": [
                "No websearch API key configured. Export one of TAVILY_API_KEY, JINA_API_KEY, or SERPER_API_KEY."
            ],
        },
    }


def _handle_discover() -> dict[str, Any]:
    return {
        "targets": [
            {
                "id": "default",
                "label": "Auto-select configured search provider (Tavily / Jina / Serper)",
                "billing_hint": "api",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": False,
            },
            {
                "id": "tavily",
                "label": "Tavily Search API",
                "billing_hint": "api",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": False,
            },
            {
                "id": "jina",
                "label": "Jina Search API (s.jina.ai)",
                "billing_hint": "api",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": False,
            },
            {
                "id": "serper",
                "label": "Serper Google Search API",
                "billing_hint": "api",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": False,
            },
        ]
    }


def _execute_search(
    *,
    run_id: str,
    target: str,
    prompt: str,
    remote_session_id: str | None,
    timeout_s: float,
) -> dict[str, Any]:
    provider, api_key = _select_provider(target)
    if not provider or not api_key:
        env_hint = ENV_KEYS.get(provider, "TAVILY_API_KEY / JINA_API_KEY / SERPER_API_KEY") if provider else "TAVILY_API_KEY, JINA_API_KEY, or SERPER_API_KEY"
        return _auth_needs_input(
            run_id,
            remote_session_id,
            provider,
            f"Websearch API key is not configured ({env_hint}). Set the environment variable and resume this job.",
        )

    query = prompt.strip()
    if not query:
        return {
            "status": "needs_input",
            "input_request": {
                "kind": "clarification",
                "prompt": "Provide a non-empty search query.",
            },
            "remote_session_id": remote_session_id or f"websearch-pending-{run_id}",
        }

    _send(
        {
            "jsonrpc": "2.0",
            "method": "plugin/progress",
            "params": {
                "run_id": run_id,
                "phase": "running",
                "percent": 25,
                "message": f"Querying {provider} web search API",
            },
        }
    )

    try:
        if provider == "tavily":
            brief_md, citations = _search_tavily(query, api_key, timeout_s)
        elif provider == "jina":
            brief_md, citations = _search_jina(query, api_key, timeout_s)
        else:
            brief_md, citations = _search_serper(query, api_key, timeout_s)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return _auth_needs_input(
                run_id,
                remote_session_id,
                provider,
                f"{provider} rejected API credentials (HTTP {exc.code}). Refresh {ENV_KEYS[provider]} and resume.",
            )
        if exc.code == 429:
            raise _RpcAvailabilityError(f"{provider} rate limit / quota exhausted (HTTP 429)")
        raise RuntimeError(f"{provider} search API failed with HTTP {exc.code}")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"{provider} search network error: {exc.reason}")

    return {
        "status": "completed",
        "brief_markdown": brief_md,
        "citations": citations,
        "artifacts": [],
        "remote_session_id": remote_session_id or f"websearch-{provider}-{run_id}",
        "usage": {
            "billing_mode": "api",
            "tokens_in": None,
            "tokens_out": None,
            "estimated_usd": None,
            "served_model": f"websearch:{provider}",
            "resolved_model_observable": False,
        },
        "quota_hint": {"provider": provider},
    }


def _handle_configure_auth(params: dict[str, Any]) -> dict[str, Any]:
    fields = params.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise ValueError("plugin/configure_auth requires a non-empty fields object")
    saved = _load_saved_credentials()
    allowed = set(ENV_KEYS.values())
    configured: list[str] = []
    for k, v in fields.items():
        key = str(k).strip()
        val = str(v or "").strip()
        if key in allowed and val:
            saved[key] = val
            configured.append(key)
    if not configured:
        raise ValueError("Provide at least one of TAVILY_API_KEY, JINA_API_KEY, or SERPER_API_KEY")
    _save_credentials(saved)
    return {"ok": True, "configured_keys": configured, "message": "Websearch credentials saved."}


def main() -> int:
    for stream, repl in ((sys.stdout, True), (sys.stderr, True), (sys.stdin, False)):
        try:
            reconf = getattr(stream, "reconfigure", None)
            if callable(reconf):
                reconf(encoding="utf-8", errors="replace") if repl else reconf(encoding="utf-8")
        except Exception:
            pass
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            _send_error(None, -32700, "Invalid JSON payload", category="protocol")
            continue
        rid = msg.get("id")
        method = str(msg.get("method") or "")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        try:
            if method == "plugin/handshake":
                _send({"jsonrpc": "2.0", "id": rid, "result": _handle_handshake()})
            elif method == "plugin/discover":
                _send({"jsonrpc": "2.0", "id": rid, "result": _handle_discover()})
            elif method == "plugin/dispatch":
                result = _execute_search(
                    run_id=str(params.get("run_id") or "run"),
                    target=str(params.get("target") or "default"),
                    prompt=str(params.get("prompt") or ""),
                    remote_session_id=params.get("remote_session_id"),
                    timeout_s=float(params.get("timeout_s") or 30.0),
                )
                _send({"jsonrpc": "2.0", "id": rid, "result": result})
            elif method == "plugin/resume":
                result = _execute_search(
                    run_id=str(params.get("run_id") or "resume"),
                    target=str(params.get("target") or "default"),
                    prompt=str(params.get("user_input") or params.get("prompt") or ""),
                    remote_session_id=params.get("remote_session_id"),
                    timeout_s=float(params.get("timeout_s") or 30.0),
                )
                _send({"jsonrpc": "2.0", "id": rid, "result": result})
            elif method == "plugin/cancel":
                _send({"jsonrpc": "2.0", "id": rid, "result": {"cancelled": True, "partial_markdown": ""}})
            elif method == "plugin/configure_auth":
                _send({"jsonrpc": "2.0", "id": rid, "result": _handle_configure_auth(params)})
            else:
                _send_error(rid, -32601, f"Unknown method: {method}", category="protocol")
        except _RpcAvailabilityError as exc:
            _send_error(rid, -32010, str(exc), category="availability")
        except ValueError as exc:
            _send_error(rid, -32602, str(exc), category="validation")
        except Exception as exc:
            _send_error(rid, -32000, str(exc), category="transient")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
