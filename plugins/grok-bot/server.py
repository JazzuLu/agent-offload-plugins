#!/usr/bin/env python3
"""official/grok-bot — Tier-2 stdio-rpc connector for compliant xAI/Grok Bot deep research.

Security & compliance invariants:
- Pure Python 3.10+ stdlib (zero third-party packages, zero cookie scraping).
- Calls official xAI Responses API (`https://api.x.ai/v1/responses`) with
  server-side `web_search` and `x_search` tools.
- Never echoes `XAI_API_KEY` or raw authorization headers in output, logs, or errors.
- Returns honest `needs_input(kind="auth_login")` with `https://console.x.ai/`
  when credentials are absent or rejected (HTTP 401/403).
- Persists lightweight session checkpoints strictly inside `AO_PLUGIN_DATA_DIR`.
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
DEFAULT_API_BASE = "https://api.x.ai/v1"
DEFAULT_MODEL = "grok-4"
FAST_MODEL = "grok-4-fast-non-reasoning"
AUTH_ACTION_URL = "https://console.x.ai/"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB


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


def _api_key() -> str:
    return (os.environ.get("XAI_API_KEY") or "").strip()


def _validate_api_base(raw_base: str) -> str:
    base = (raw_base or DEFAULT_API_BASE).strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.username or parsed.password:
        raise ValueError("GROK_BOT_API_BASE must not contain embedded credentials")
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        if not host:
            raise ValueError("GROK_BOT_API_BASE missing hostname")
        return base
    if scheme == "http" and host in ("127.0.0.1", "::1", "localhost"):
        return base
    raise ValueError(f"GROK_BOT_API_BASE must use https:// (or loopback http:// for local tests): {base!r}")


def _data_dir() -> pathlib.Path | None:
    raw = (os.environ.get("AO_PLUGIN_DATA_DIR") or "").strip()
    if not raw:
        return None
    p = pathlib.Path(raw).expanduser().resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


def _save_session_record(remote_session_id: str, meta: dict[str, Any]) -> None:
    ddir = _data_dir()
    if ddir is None or not remote_session_id:
        return
    sfile = ddir / "sessions.json"
    try:
        existing = json.loads(sfile.read_text(encoding="utf-8")) if sfile.is_file() else {}
        if not isinstance(existing, dict):
            existing = {}
    except Exception:
        existing = {}
    existing[remote_session_id] = {**meta, "updated_at": int(time.time())}
    # Keep recent 100 sessions bounded
    if len(existing) > 100:
        ordered = sorted(existing.items(), key=lambda kv: int((kv[1] or {}).get("updated_at") or 0))
        existing = dict(ordered[-100:])
    tmp = ddir / f".sessions.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, sfile)


def _target_spec(target: str) -> tuple[str, list[dict[str, Any]]]:
    override_model = (os.environ.get("GROK_BOT_MODEL") or "").strip()
    t = (target or "default").strip().lower()
    if t in ("grok-fast", "fast"):
        return override_model or FAST_MODEL, [{"type": "web_search"}, {"type": "x_search"}]
    if t in ("grok-x-search", "x-search"):
        return override_model or DEFAULT_MODEL, [{"type": "x_search"}]
    return override_model or DEFAULT_MODEL, [{"type": "web_search"}, {"type": "x_search"}]


def _auth_needs_input(run_id: str, remote_session_id: str | None, reason: str) -> dict[str, Any]:
    return {
        "status": "needs_input",
        "input_request": {
            "kind": "auth_login",
            "prompt": reason,
            "action_url": AUTH_ACTION_URL,
            "checkpoint_token": secrets.token_hex(16),
        },
        "remote_session_id": remote_session_id or f"grok-bot-pending-{run_id}",
    }


def _extract_text_and_citations(payload: dict[str, Any]) -> tuple[str, list[dict[str, str]]]:
    texts: list[str] = []
    citations: list[dict[str, str]] = []
    seen_urls: set[str] = set()

    def _add_cit(url: str, title: str = "") -> None:
        u = url.strip()
        if not u or u in seen_urls or not (u.startswith("https://") or u.startswith("http://")):
            return
        seen_urls.add(u)
        citations.append({"title": (title or u).strip()[:180], "url": u})

    if isinstance(payload.get("output_text"), str) and payload["output_text"].strip():
        texts.append(payload["output_text"].strip())

    output = payload.get("output")
    if isinstance(output, list):
        for item in output:
            if not isinstance(item, dict):
                continue
            content = item.get("content")
            if isinstance(content, list):
                for part in content:
                    if not isinstance(part, dict):
                        continue
                    txt = part.get("text")
                    if isinstance(txt, str) and txt.strip() and not texts:
                        texts.append(txt.strip())
                    anns = part.get("annotations")
                    if isinstance(anns, list):
                        for ann in anns:
                            if isinstance(ann, dict):
                                url = str(ann.get("url") or (ann.get("url_citation") or {}).get("url") or "")
                                title = str(ann.get("title") or (ann.get("url_citation") or {}).get("title") or "")
                                if url:
                                    _add_cit(url, title)

    top_cits = payload.get("citations")
    if isinstance(top_cits, list):
        for entry in top_cits:
            if isinstance(entry, str):
                _add_cit(entry)
            elif isinstance(entry, dict) and isinstance(entry.get("url"), str):
                _add_cit(entry["url"], str(entry.get("title") or ""))

    body = "\n\n".join(texts).strip()
    if citations:
        cit_lines = ["", "### Sources", *[f"- [{c['title']}]({c['url']})" for c in citations[:20]]]
        if "### Sources" not in body:
            body = (body + "\n" + "\n".join(cit_lines)).strip()
    return body, citations


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.HTTPError(req.full_url, code, f"Refusing HTTP redirect ({code})", headers, fp)


def _call_xai_responses(
    *,
    prompt: str,
    model: str,
    tools: list[dict[str, Any]],
    previous_response_id: str | None,
    timeout_s: float,
) -> dict[str, Any]:
    key = _api_key()
    base = _validate_api_base(os.environ.get("GROK_BOT_API_BASE") or DEFAULT_API_BASE)
    url = base if base.endswith("/responses") else f"{base}/responses"
    body: dict[str, Any] = {
        "model": model,
        "input": prompt,
        "tools": tools,
    }
    if previous_response_id and not previous_response_id.startswith("grok-bot-pending-"):
        body["previous_response_id"] = previous_response_id

    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "agent-offload-grok-bot/0.1.0",
        },
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=max(3.0, min(timeout_s, 180.0))) as resp:
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError("xAI response exceeded 4 MiB safety cap")
        return json.loads(raw.decode("utf-8"))


def _handle_handshake() -> dict[str, Any]:
    has_key = bool(_api_key())
    if has_key:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "auth_status": "authenticated",
            "capabilities": [
                "web_research",
                "async_jobs",
                "needs_input_resume",
                "multi_turn_session",
                "attachments",
                "quota_hint",
            ],
            "quota_hint": {"billing_mode": "subscription", "provider": "xai"},
            "doctor": {
                "ok": True,
                "hints": ["XAI_API_KEY configured; official xAI Responses API (web_search + x_search) ready."],
            },
        }
    return {
        "protocol_version": PROTOCOL_VERSION,
        "auth_status": "needs_login",
        "capabilities": [
            "web_research",
            "async_jobs",
            "needs_input_resume",
            "multi_turn_session",
            "attachments",
            "quota_hint",
        ],
        "quota_hint": None,
        "doctor": {
            "ok": False,
            "hints": [
                "XAI_API_KEY is not set. Create an API key at https://console.x.ai/ and export XAI_API_KEY."
            ],
        },
    }


def _handle_discover() -> dict[str, Any]:
    return {
        "targets": [
            {
                "id": "default",
                "label": "Grok Bot Deep Research (Web + X Search)",
                "billing_hint": "subscription",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": True,
            },
            {
                "id": "grok-fast",
                "label": "Grok Bot Fast Lookup (Web + X Search)",
                "billing_hint": "subscription",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": True,
            },
            {
                "id": "grok-x-search",
                "label": "Grok Bot X/Twitter Deep Search",
                "billing_hint": "subscription",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": True,
            },
        ]
    }


def _execute_research(
    *,
    run_id: str,
    target: str,
    prompt: str,
    remote_session_id: str | None,
    timeout_s: float,
) -> dict[str, Any]:
    _send(
        {
            "jsonrpc": "2.0",
            "method": "plugin/progress",
            "params": {
                "run_id": run_id,
                "phase": "running",
                "percent": 20,
                "message": f"Preparing Grok Bot research ({target})",
            },
        }
    )

    if not _api_key():
        return _auth_needs_input(
            run_id,
            remote_session_id,
            "XAI_API_KEY is not configured. Create a key at https://console.x.ai/, export XAI_API_KEY, and resume this job.",
        )

    if not prompt.strip():
        return {
            "status": "needs_input",
            "input_request": {
                "kind": "clarification",
                "prompt": "Provide a research question or topic for Grok Bot.",
            },
            "remote_session_id": remote_session_id or f"grok-bot-pending-{run_id}",
        }

    model, tools = _target_spec(target)
    try:
        resp = _call_xai_responses(
            prompt=prompt,
            model=model,
            tools=tools,
            previous_response_id=remote_session_id,
            timeout_s=timeout_s,
        )
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return _auth_needs_input(
                run_id,
                remote_session_id,
                f"xAI API rejected credentials (HTTP {exc.code}). Refresh XAI_API_KEY at https://console.x.ai/ and resume.",
            )
        if exc.code == 429:
            raise _RpcAvailabilityError(f"xAI rate limit / quota cooldown (HTTP 429)")
        raise RuntimeError(f"xAI API request failed with HTTP {exc.code}")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"xAI network error: {exc.reason}")

    brief_md, citations = _extract_text_and_citations(resp)
    if not brief_md:
        brief_md = "Grok Bot completed the request but returned no textual content."

    resp_id = str(resp.get("id") or remote_session_id or f"grok-bot-{run_id}")
    usage_raw = resp.get("usage") if isinstance(resp.get("usage"), dict) else {}
    served_model = str(resp.get("model") or model)
    _save_session_record(resp_id, {"target": target, "model": served_model})

    return {
        "status": "completed",
        "brief_markdown": brief_md,
        "citations": citations,
        "artifacts": [],
        "remote_session_id": resp_id,
        "usage": {
            "billing_mode": "subscription",
            "tokens_in": usage_raw.get("input_tokens"),
            "tokens_out": usage_raw.get("output_tokens"),
            "estimated_usd": None,
            "served_model": served_model,
            "resolved_model_observable": True,
        },
        "quota_hint": {"provider": "xai", "served_model": served_model},
    }


class _RpcAvailabilityError(RuntimeError):
    pass


def main() -> int:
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
                result = _execute_research(
                    run_id=str(params.get("run_id") or "run"),
                    target=str(params.get("target") or "default"),
                    prompt=str(params.get("prompt") or ""),
                    remote_session_id=params.get("remote_session_id"),
                    timeout_s=float(params.get("timeout_s") or 60.0),
                )
                _send({"jsonrpc": "2.0", "id": rid, "result": result})
            elif method == "plugin/resume":
                result = _execute_research(
                    run_id=str(params.get("run_id") or "resume"),
                    target=str(params.get("target") or "default"),
                    prompt=str(params.get("user_input") or params.get("prompt") or ""),
                    remote_session_id=params.get("remote_session_id"),
                    timeout_s=float(params.get("timeout_s") or 60.0),
                )
                _send({"jsonrpc": "2.0", "id": rid, "result": result})
            elif method == "plugin/cancel":
                _send({"jsonrpc": "2.0", "id": rid, "result": {"cancelled": True, "partial_markdown": ""}})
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
