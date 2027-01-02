#!/usr/bin/env python3
"""official/gemini-app — Tier-2 stdio-rpc connector for Google's official Gemini Interactions API.

Security & compliance invariants:
- Pure Python 3.10+ stdlib (zero third-party packages, zero cookie scraping).
- Sends `GEMINI_API_KEY` strictly via the `x-goog-api-key` HTTP header (never in URL query params).
- Refuses HTTP redirects so credentials are never leaked cross-origin.
- Supports async Deep Research background interactions with bounded polling and `plugin/progress` updates.
- Returns honest `needs_input(kind="auth_login")` pointing to `https://aistudio.google.com/apikey` when unconfigured.
- Persists lightweight interaction checkpoints strictly inside `AO_PLUGIN_DATA_DIR`.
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
DEFAULT_API_BASE = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_AGENT = "deep-research-pro-preview-12-2025"
FAST_MODEL = "gemini-2.5-flash"
AUTH_ACTION_URL = "https://aistudio.google.com/apikey"
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB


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


def _load_saved_credentials() -> dict[str, Any]:
    ddir = _data_dir()
    if ddir is None:
        return {}
    cfile = ddir / "credentials.json"
    if not cfile.is_file():
        return {}
    try:
        obj = json.loads(cfile.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _save_credentials(creds: dict[str, Any]) -> None:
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


def _api_key() -> str:
    env_key = (os.environ.get("GEMINI_API_KEY") or "").strip()
    if env_key:
        return env_key
    return str(_load_saved_credentials().get("GEMINI_API_KEY") or "").strip()


def _validate_api_base(raw_base: str) -> str:
    base = (raw_base or DEFAULT_API_BASE).strip().rstrip("/")
    parsed = urllib.parse.urlparse(base)
    if parsed.username or parsed.password:
        raise ValueError("GEMINI_APP_API_BASE must not contain embedded credentials")
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        if not host:
            raise ValueError("GEMINI_APP_API_BASE missing hostname")
        return base
    if scheme == "http" and host in ("127.0.0.1", "::1", "localhost"):
        return base
    raise ValueError(f"GEMINI_APP_API_BASE must use https:// (or loopback http:// for local tests): {base!r}")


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
    if len(existing) > 100:
        ordered = sorted(existing.items(), key=lambda kv: int((kv[1] or {}).get("updated_at") or 0))
        existing = dict(ordered[-100:])
    tmp = ddir / f".sessions.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(existing, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    _atomic_replace_retry(tmp, sfile)


def _auth_needs_input(run_id: str, remote_session_id: str | None, reason: str) -> dict[str, Any]:
    token = secrets.token_hex(16)
    return {
        "status": "needs_input",
        "checkpoint_token": token,
        "input_request": {
            "kind": "auth_login",
            "prompt": reason,
            "action_url": AUTH_ACTION_URL,
            "secret_fields": [
                {"name": "GEMINI_API_KEY", "label": "Gemini API Key", "secret": True, "required": True}
            ],
        },
        "remote_session_id": remote_session_id or f"gemini-app-pending-{run_id}",
    }


def _http_json(url: str, *, method: str = "GET", payload: dict[str, Any] | None = None, timeout_s: float = 30.0) -> dict[str, Any]:
    headers = {
        "x-goog-api-key": _api_key(),
        "Accept": "application/json",
        "User-Agent": "agent-offload-gemini-app/0.1.0",
    }
    data: bytes | None = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=max(3.0, min(timeout_s, 180.0))) as resp:
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise RuntimeError("Gemini Interactions API response exceeded 4 MiB safety cap")
        return json.loads(raw.decode("utf-8"))


def _extract_outputs_and_citations(payload: dict[str, Any]) -> tuple[str, list[dict[str, str]]]:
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

    outputs = payload.get("outputs")
    if isinstance(outputs, list):
        for item in outputs:
            if not isinstance(item, dict):
                continue
            txt = item.get("text")
            if isinstance(txt, str) and txt.strip():
                texts.append(txt.strip())
            cits = item.get("citations") or item.get("grounding_chunks")
            if isinstance(cits, list):
                for c in cits:
                    if isinstance(c, dict):
                        web = c.get("web") if isinstance(c.get("web"), dict) else c
                        url = str(web.get("uri") or web.get("url") or "")
                        title = str(web.get("title") or "")
                        if url:
                            _add_cit(url, title)

    top_cits = payload.get("citations")
    if isinstance(top_cits, list):
        for entry in top_cits:
            if isinstance(entry, str):
                _add_cit(entry)
            elif isinstance(entry, dict):
                url = str(entry.get("uri") or entry.get("url") or "")
                if url:
                    _add_cit(url, str(entry.get("title") or ""))

    body = "\n\n".join(texts).strip()
    if citations and "### Sources" not in body:
        cit_lines = ["", "### Sources", *[f"- [{c['title']}]({c['url']})" for c in citations[:20]]]
        body = (body + "\n" + "\n".join(cit_lines)).strip()
    return body, citations


def _handle_handshake() -> dict[str, Any]:
    caps = ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"]
    if _api_key():
        return {
            "protocol_version": PROTOCOL_VERSION,
            "auth_status": "authenticated",
            "capabilities": caps,
            "quota_hint": {"billing_mode": "free-quota", "provider": "google-gemini"},
            "doctor": {
                "ok": True,
                "hints": ["GEMINI_API_KEY configured; official Gemini Interactions API (Deep Research) ready."],
            },
        }
    return {
        "protocol_version": PROTOCOL_VERSION,
        "auth_status": "needs_login",
        "capabilities": caps,
        "quota_hint": None,
        "doctor": {
            "ok": False,
            "hints": [
                "GEMINI_API_KEY is not set. Create a free-tier or paid key at https://aistudio.google.com/apikey and export GEMINI_API_KEY."
            ],
        },
    }


def _handle_discover() -> dict[str, Any]:
    return {
        "targets": [
            {
                "id": "default",
                "label": "Gemini Deep Research (Interactions API)",
                "billing_hint": "free-quota",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": True,
            },
            {
                "id": "gemini-fast",
                "label": "Gemini Fast Research (gemini-2.5-flash)",
                "billing_hint": "free-quota",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": True,
            },
        ]
    }


def _execute_interaction(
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
                "percent": 15,
                "message": f"Starting Gemini Interactions API request ({target})",
            },
        }
    )

    if not _api_key():
        return _auth_needs_input(
            run_id,
            remote_session_id,
            "GEMINI_API_KEY is not configured. Create a key at https://aistudio.google.com/apikey, export GEMINI_API_KEY, and resume this job.",
        )

    if not prompt.strip():
        return {
            "status": "needs_input",
            "input_request": {
                "kind": "clarification",
                "prompt": "Provide a research topic or follow-up question for Gemini Deep Research.",
            },
            "remote_session_id": remote_session_id or f"gemini-app-pending-{run_id}",
        }

    base = _validate_api_base(os.environ.get("GEMINI_APP_API_BASE") or DEFAULT_API_BASE)
    interactions_url = base if base.endswith("/interactions") else f"{base}/interactions"
    t = (target or "default").strip().lower()
    agent_override = (os.environ.get("GEMINI_APP_AGENT") or "").strip()

    body: dict[str, Any] = {"input": prompt}
    if t in ("gemini-fast", "fast"):
        chosen_target = agent_override or FAST_MODEL
        body["model"] = chosen_target
    else:
        chosen_target = agent_override or DEFAULT_AGENT
        body["agent"] = chosen_target
        body["background"] = True
    if remote_session_id and not remote_session_id.startswith("gemini-app-pending-"):
        body["previous_interaction_id"] = remote_session_id

    deadline = time.monotonic() + max(5.0, min(timeout_s, 180.0))
    try:
        resp = _http_json(interactions_url, method="POST", payload=body, timeout_s=min(timeout_s, 60.0))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return _auth_needs_input(
                run_id,
                remote_session_id,
                f"Gemini API rejected credentials (HTTP {exc.code}). Refresh GEMINI_API_KEY at https://aistudio.google.com/apikey and resume.",
            )
        if exc.code == 429:
            raise _RpcAvailabilityError("Gemini API rate limit / quota cooldown (HTTP 429)")
        raise RuntimeError(f"Gemini Interactions API failed with HTTP {exc.code}")
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Gemini Interactions API network error: {exc.reason}")

    interaction_id = str(resp.get("id") or remote_session_id or f"gemini-app-{run_id}")
    status = str(resp.get("status") or "completed").lower()

    # Bounded polling for async background interactions
    poll_attempt = 0
    while status in ("in_progress", "queued", "running") and time.monotonic() < deadline:
        poll_attempt += 1
        pct = min(90, 20 + poll_attempt * 10)
        _send(
            {
                "jsonrpc": "2.0",
                "method": "plugin/progress",
                "params": {
                    "run_id": run_id,
                    "phase": "polling",
                    "percent": pct,
                    "message": f"Gemini Deep Research in progress (poll #{poll_attempt})",
                },
            }
        )
        sleep_sec = min(2.0, max(0.05, deadline - time.monotonic()))
        # Use shorter interval for local mock servers (http://127.0.0.1 / localhost)
        if base.startswith("http://"):
            sleep_sec = min(0.05, sleep_sec)
        time.sleep(sleep_sec)
        poll_url = f"{interactions_url}/{urllib.parse.quote(interaction_id, safe='')}"
        try:
            resp = _http_json(poll_url, method="GET", timeout_s=min(20.0, max(3.0, deadline - time.monotonic())))
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                raise _RpcAvailabilityError("Gemini API rate limit while polling (HTTP 429)")
            raise RuntimeError(f"Gemini Interactions poll failed with HTTP {exc.code}")
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Gemini Interactions poll network error: {exc.reason}")
        status = str(resp.get("status") or "completed").lower()

    if status in ("in_progress", "queued", "running"):
        _save_session_record(interaction_id, {"target": target, "agent": chosen_target, "status": status})
        return {
            "status": "needs_input",
            "checkpoint_token": secrets.token_hex(16),
            "input_request": {
                "kind": "clarification",
                "prompt": f"Gemini Deep Research interaction `{interaction_id}` is still running. Resume this job shortly to fetch the completed report.",
            },
            "remote_session_id": interaction_id,
        }

    if status == "failed":
        err_msg = str((resp.get("error") or {}).get("message") if isinstance(resp.get("error"), dict) else resp.get("error") or "interaction failed")
        raise RuntimeError(f"Gemini Deep Research failed: {err_msg[:240]}")

    brief_md, citations = _extract_outputs_and_citations(resp)
    if not brief_md:
        brief_md = "Gemini Deep Research completed but returned no textual content."

    usage_raw = resp.get("usage") if isinstance(resp.get("usage"), dict) else {}
    served_model = str(resp.get("model") or resp.get("agent") or chosen_target)
    _save_session_record(interaction_id, {"target": target, "model": served_model, "status": "completed"})

    return {
        "status": "completed",
        "brief_markdown": brief_md,
        "citations": citations,
        "artifacts": [],
        "remote_session_id": interaction_id,
        "usage": {
            "billing_mode": "free",
            "tokens_in": usage_raw.get("total_input_tokens") or usage_raw.get("input_tokens"),
            "tokens_out": usage_raw.get("total_output_tokens") or usage_raw.get("output_tokens"),
            "estimated_usd": None,
            "served_model": served_model,
            "resolved_model_observable": True,
        },
        "quota_hint": {"provider": "google-gemini", "served_model": served_model},
    }


def _handle_configure_auth(params: dict[str, Any]) -> dict[str, Any]:
    fields = params.get("fields")
    if not isinstance(fields, dict):
        raise ValueError("plugin/configure_auth requires a fields object")
    key = str(fields.get("GEMINI_API_KEY") or fields.get("api_key") or "").strip()
    if not key:
        raise ValueError("GEMINI_API_KEY is required")
    creds = _load_saved_credentials()
    creds["GEMINI_API_KEY"] = key
    _save_credentials(creds)
    return {"ok": True, "configured_keys": ["GEMINI_API_KEY"], "message": "GEMINI_API_KEY saved."}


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
                result = _execute_interaction(
                    run_id=str(params.get("run_id") or "run"),
                    target=str(params.get("target") or "default"),
                    prompt=str(params.get("prompt") or ""),
                    remote_session_id=params.get("remote_session_id"),
                    timeout_s=float(params.get("timeout_s") or 60.0),
                )
                _send({"jsonrpc": "2.0", "id": rid, "result": result})
            elif method == "plugin/resume":
                result = _execute_interaction(
                    run_id=str(params.get("run_id") or "resume"),
                    target=str(params.get("target") or "default"),
                    prompt=str(params.get("user_input") or params.get("prompt") or ""),
                    remote_session_id=params.get("remote_session_id"),
                    timeout_s=float(params.get("timeout_s") or 60.0),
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
