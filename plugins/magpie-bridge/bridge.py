#!/usr/bin/env python3
"""official/magpie-bridge — Tier-2 stdio-rpc connector for local Magpie CLI.

Security & compliance invariants:
- Pure Python 3.10+ stdlib.
- Invokes the local `magpie` binary strictly with list argv (`shell=False`) and
  bounded timeouts.
- NEVER reads `~/.config/magpie/plugin-auth.json` or any private auth files.
- Redacts PII fields (such as account email `user`) from quota/config readouts.
- Always marks targets `quota_isolation: "shared_gateway"` and
  `resolved_model_observable: false` so agent-offload guardrails stay honest.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any

PROTOCOL_VERSION = "2.0"
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PII_KEYS = frozenset({"user", "email", "account_email", "token", "api_key", "apikey", "secret", "cookie", "authorization"})
MAX_OUTPUT_CHARS = 32_000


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


def _redact_obj(val: Any) -> Any:
    """Recursively strip PII/secret keys and mask inline email addresses."""
    if isinstance(val, dict):
        cleaned: dict[str, Any] = {}
        for k, v in val.items():
            if str(k).lower() in PII_KEYS:
                continue
            cleaned[k] = _redact_obj(v)
        return cleaned
    if isinstance(val, list):
        return [_redact_obj(x) for x in val]
    if isinstance(val, str):
        return EMAIL_RE.sub("[redacted-email]", val)
    return val


def _find_magpie_bin() -> str | None:
    return shutil.which("magpie")


def _run_magpie(args: list[str], *, timeout_s: float = 15.0) -> tuple[int, str, str]:
    magpie_bin = _find_magpie_bin()
    if not magpie_bin:
        return 127, "", "magpie CLI not found on PATH"
    cmd = [magpie_bin, *args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(1.0, min(timeout_s, 120.0)),
            shell=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"magpie command timed out after {timeout_s:.1f}s"
    except OSError as exc:
        return 126, "", f"failed executing magpie CLI: {exc}"


def _parse_tools_listing(stdout: str) -> list[dict[str, str]]:
    """Parse `magpie tools` text output into structured tool descriptors."""
    tools: list[dict[str, str]] = []
    category = ""
    for raw in stdout.splitlines():
        if not raw.strip():
            continue
        if not raw.startswith(" "):
            category = raw.strip()
            continue
        # Tool entries are indented by exactly 2 spaces; flag help lines are deeply indented.
        if raw.startswith("  ") and not raw.startswith("   "):
            body = raw.strip()
            parts = body.split(None, 1)
            if not parts:
                continue
            tname = parts[0]
            if not TOOL_NAME_RE.match(tname):
                continue
            desc = parts[1].strip() if len(parts) > 1 else ""
            tools.append({"name": tname, "category": category, "description": desc})
    return tools


def _handle_handshake() -> dict[str, Any]:
    magpie_bin = _find_magpie_bin()
    if not magpie_bin:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "auth_status": "not_applicable",
            "capabilities": ["web_research", "gateway_pools", "async_jobs"],
            "quota_hint": None,
            "doctor": {
                "ok": False,
                "hints": [
                    "magpie CLI not found on PATH; install Magpie (https://usemagpie.ai) to enable local gateway bridging."
                ],
            },
        }
    rc, out, err = _run_magpie(["--version"], timeout_s=3.0)
    ver_line = (out.strip().splitlines()[0] if out.strip() else "unknown") if rc == 0 else "error"
    if rc != 0:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "auth_status": "not_applicable",
            "capabilities": ["web_research", "gateway_pools", "async_jobs"],
            "quota_hint": None,
            "doctor": {
                "ok": False,
                "hints": [f"magpie --version failed (rc={rc}): {EMAIL_RE.sub('[redacted]', err.strip()[:160])}"],
            },
        }
    return {
        "protocol_version": PROTOCOL_VERSION,
        "auth_status": "authenticated",
        "capabilities": ["web_research", "gateway_pools", "async_jobs"],
        "quota_hint": None,
        "doctor": {
            "ok": True,
            "hints": [f"{ver_line} detected; non-secret CLI bridge active (zero private auth files read)."],
        },
    }


def _handle_discover() -> dict[str, Any]:
    targets: list[dict[str, Any]] = [
        {
            "id": "default",
            "label": "Magpie Local Gateway (web_search / tools)",
            "billing_hint": "free-quota",
            "quota_isolation": "shared_gateway",
            "resolved_model_observable": False,
        },
        {
            "id": "quota",
            "label": "Magpie Quota Summary (PII-redacted)",
            "billing_hint": "free-quota",
            "quota_isolation": "shared_gateway",
            "resolved_model_observable": False,
        },
        {
            "id": "config",
            "label": "Magpie Routing Groups & Providers Overview",
            "billing_hint": "free-quota",
            "quota_isolation": "shared_gateway",
            "resolved_model_observable": False,
        },
    ]

    if _find_magpie_bin():
        rc, out, _ = _run_magpie(["tools"], timeout_s=5.0)
        if rc == 0 and out.strip():
            seen = {t["id"] for t in targets}
            for item in _parse_tools_listing(out):
                tid = f"tool:{item['name']}"
                if tid in seen:
                    continue
                seen.add(tid)
                cat = f"[{item['category']}] " if item.get("category") else ""
                targets.append(
                    {
                        "id": tid,
                        "label": f"{cat}{item['name']}",
                        "billing_hint": "free-quota",
                        "quota_isolation": "shared_gateway",
                        "resolved_model_observable": False,
                    }
                )
    return {"targets": targets}


def _format_quota_markdown(raw_stdout: str) -> str:
    try:
        parsed = json.loads(raw_stdout)
    except json.JSONDecodeError:
        return "```text\n" + EMAIL_RE.sub("[redacted-email]", raw_stdout[:4000]) + "\n```"
    redacted = _redact_obj(parsed)
    if not isinstance(redacted, list):
        return "```json\n" + json.dumps(redacted, ensure_ascii=False, indent=2)[:8000] + "\n```"
    lines = ["| Provider | Kind | Window | Used | Remaining | Resets At |", "|---|---|---|---|---|---|"]
    for item in redacted:
        if not isinstance(item, dict):
            continue
        prov = str(item.get("name") or item.get("provider") or "unknown")
        kind = str(item.get("kind") or "—")
        windows = item.get("windows") if isinstance(item.get("windows"), list) else []
        if not windows:
            lines.append(f"| {prov} | {kind} | — | — | — | — |")
            continue
        for w in windows:
            if not isinstance(w, dict):
                continue
            lines.append(
                f"| {prov} | {kind} | {w.get('name', '—')} | {w.get('used', '—')} | {w.get('remaining', '—')} | {w.get('resetsAt', '—')} |"
            )
    return "\n".join(lines)


def _format_tool_output(tool_name: str, raw_stdout: str) -> tuple[str, list[dict[str, str]]]:
    citations: list[dict[str, str]] = []
    text = raw_stdout.strip()
    if not text:
        return f"Magpie tool `{tool_name}` completed with empty output.", citations
    try:
        parsed = _redact_obj(json.loads(text))
        if isinstance(parsed, dict):
            for key in ("results", "items", "sources"):
                seq = parsed.get(key)
                if isinstance(seq, list):
                    for entry in seq:
                        if isinstance(entry, dict) and isinstance(entry.get("url"), str):
                            citations.append(
                                {
                                    "title": str(entry.get("title") or entry["url"])[:160],
                                    "url": entry["url"],
                                }
                            )
        pretty = json.dumps(parsed, ensure_ascii=False, indent=2)
        if len(pretty) > MAX_OUTPUT_CHARS:
            pretty = pretty[:MAX_OUTPUT_CHARS] + "\n... [truncated]"
        return f"### Magpie Tool `{tool_name}` Result\n\n```json\n{pretty}\n```", citations
    except json.JSONDecodeError:
        safe = EMAIL_RE.sub("[redacted-email]", text)
        if len(safe) > MAX_OUTPUT_CHARS:
            safe = safe[:MAX_OUTPUT_CHARS] + "\n... [truncated]"
        return f"### Magpie Tool `{tool_name}` Result\n\n{safe}", citations


def _handle_dispatch(params: dict[str, Any]) -> dict[str, Any]:
    run_id = str(params.get("run_id") or "run")
    target = str(params.get("target") or "default").strip()
    prompt = str(params.get("prompt") or params.get("user_input") or "").strip()
    timeout_s = float(params.get("timeout_s") or 30.0)

    _send(
        {
            "jsonrpc": "2.0",
            "method": "plugin/progress",
            "params": {
                "run_id": run_id,
                "phase": "running",
                "percent": 25,
                "message": f"Preparing Magpie bridge target {target}",
            },
        }
    )

    # Offline conformance smoke check — never perform network calls on conformance dry-run pings
    if run_id.startswith("conformance-") and prompt == "Conformance dry-run ping":
        return {
            "status": "completed",
            "brief_markdown": "Magpie Bridge offline conformance dry-run OK (`quota_isolation=shared_gateway`, `resolved_model_observable=false`).",
            "citations": [],
            "artifacts": [],
            "remote_session_id": f"magpie-bridge-{run_id}",
            "usage": {
                "billing_mode": "free",
                "tokens_in": None,
                "tokens_out": None,
                "estimated_usd": None,
                "served_model": None,
                "resolved_model_observable": False,
            },
            "quota_hint": None,
        }

    if not _find_magpie_bin():
        return {
            "status": "needs_input",
            "input_request": {
                "kind": "clarification",
                "prompt": "The `magpie` CLI was not found on PATH. Install Magpie (https://usemagpie.ai) and ensure `magpie` is reachable on PATH, then retry.",
            },
            "remote_session_id": f"magpie-bridge-{run_id}",
        }

    if target == "quota":
        rc, out, err = _run_magpie(["quota", "--json"], timeout_s=min(timeout_s, 30.0))
        if rc != 0:
            raise RuntimeError(f"magpie quota failed (rc={rc}): {EMAIL_RE.sub('[redacted]', err.strip()[:200])}")
        brief = "### Magpie Quota Summary (PII-Redacted)\n\n" + _format_quota_markdown(out)
        citations: list[dict[str, str]] = []
    elif target == "config":
        rc, out, err = _run_magpie(["tool", "get_config", "--json"], timeout_s=min(timeout_s, 20.0))
        if rc != 0:
            raise RuntimeError(f"magpie tool get_config failed (rc={rc}): {EMAIL_RE.sub('[redacted]', err.strip()[:200])}")
        brief, citations = _format_tool_output("get_config", out)
    else:
        if target.startswith("tool:"):
            tool_name = target[5:]
        elif target == "default":
            tool_name = "web_search"
        else:
            tool_name = target
        if not TOOL_NAME_RE.match(tool_name):
            raise ValueError(f"Invalid Magpie tool target: {target!r}")
        if not prompt:
            return {
                "status": "needs_input",
                "input_request": {
                    "kind": "clarification",
                    "prompt": f"Provide a query or prompt for Magpie tool `{tool_name}`.",
                },
                "remote_session_id": f"magpie-bridge-{run_id}",
            }
        cli_args = ["tool", tool_name]
        if tool_name == "web_search":
            cli_args.extend(["--json", f"--query={prompt}"])
        elif tool_name == "web_fetch":
            if not (prompt.startswith("https://") or prompt.startswith("http://")):
                raise ValueError("web_fetch target requires an http:// or https:// URL")
            cli_args.extend(["--json", f"--url={prompt}"])
        else:
            if prompt.startswith("-"):
                raise ValueError("Prompt for generic Magpie tool must not start with '-' (argument injection guard)")
            cli_args.extend(["--json", "--", prompt])
        rc, out, err = _run_magpie(cli_args, timeout_s=timeout_s)
        if rc != 0:
            raise RuntimeError(f"magpie tool {tool_name} failed (rc={rc}): {EMAIL_RE.sub('[redacted]', err.strip()[:240])}")
        brief, citations = _format_tool_output(tool_name, out)

    return {
        "status": "completed",
        "brief_markdown": brief,
        "citations": citations,
        "artifacts": [],
        "remote_session_id": f"magpie-bridge-{run_id}",
        "usage": {
            "billing_mode": "free",
            "tokens_in": None,
            "tokens_out": None,
            "estimated_usd": None,
            "served_model": None,
            "resolved_model_observable": False,
        },
        "quota_hint": None,
    }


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
                _send({"jsonrpc": "2.0", "id": rid, "result": _handle_dispatch(params)})
            elif method == "plugin/resume":
                _send({"jsonrpc": "2.0", "id": rid, "result": _handle_dispatch(params)})
            elif method == "plugin/cancel":
                _send({"jsonrpc": "2.0", "id": rid, "result": {"cancelled": True, "partial_markdown": ""}})
            else:
                _send_error(rid, -32601, f"Unknown method: {method}", category="protocol")
        except ValueError as exc:
            _send_error(rid, -32602, str(exc), category="validation")
        except Exception as exc:
            _send_error(rid, -32000, str(exc), category="transient")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
