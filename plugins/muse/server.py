#!/usr/bin/env python3
"""official/muse v0.2.0 — Tier-2 stdio-rpc & CLI connector for Meta Muse Personal Agent (Muse Secure VM).

Supports three compliant modes (MUSE_MODE=auto|link|gateway|webhook):
- Mode A (link, default): Official Muse Link over RFC 6455 WebSocket + Noise_XX_25519_AESGCM_SHA256
  using Muse Gadget SDK credentials (MUSE_NODE_ID, MUSE_SDK_TOKEN, MUSE_REFRESH_TOKEN).
- Mode B (gateway): User-operated local/Tailnet HTTP Gateway (MUSE_GATEWAY_URL + MUSE_GATEWAY_TOKEN).
- Mode C (webhook): Webhook trigger + optional synchronous Callback Bridge.

100% Python 3.10+ stdlib, zero third-party packages, zero cookie/keychain scraping.
"""

from __future__ import annotations

import json
import os
import pathlib
import secrets
import sys
import threading
import time
from typing import Any

_HERE = pathlib.Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from gateway_client import GatewayWebhookError, MuseGatewayClient, MuseWebhookClient
from link_client import (
    DEFAULT_API_ORIGIN,
    DEFAULT_NOISE_HOST,
    SDK_TOKEN_URL,
    LinkError,
    MuseLinkClient,
    _parse_ndjson_chunk,
    _REFRESH_TTL_S,
)

PROTOCOL_VERSION = "2.0"
PLUGIN_VERSION = "0.2.0"
_STDOUT_LOCK = threading.Lock()
_CRED_FILE = "credentials.json"
_RUNS_DIR = "runs"
_CHECKPOINTS_DIR = "checkpoints"


# ---------------------------------------------------------------------------
# Stdio JSON-RPC helpers
# ---------------------------------------------------------------------------


def _send(obj: dict[str, Any]) -> None:
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    with _STDOUT_LOCK:
        sys.stdout.write(line)
        sys.stdout.flush()


def _send_result(rid: Any, result: dict[str, Any]) -> None:
    _send({"jsonrpc": "2.0", "id": rid, "result": result})


def _send_error(rid: Any, code: int, message: str, *, category: str = "internal") -> None:
    _send({"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message, "data": {"category": category}}})


def _emit_progress(run_id: str, phase: str, percent: int, message: str) -> None:
    _send(
        {
            "jsonrpc": "2.0",
            "method": "plugin/progress",
            "params": {
                "run_id": run_id,
                "phase": phase,
                "percent": max(0, min(100, int(percent))),
                "message": message,
            },
        }
    )


# ---------------------------------------------------------------------------
# Env, Mode Selection, & Plugin Data Storage (plugin_data_dir_only)
# ---------------------------------------------------------------------------


def _env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()


def _select_mode() -> str:
    forced = _env("MUSE_MODE", "auto").lower()
    if forced in ("link", "gateway", "webhook"):
        return forced
    if _env("MUSE_GATEWAY_URL") and _env("MUSE_GATEWAY_TOKEN"):
        return "gateway"
    if _env("MUSE_WEBHOOK_URL") or _env("MUSE_BRIDGE_URL"):
        return "webhook"
    return "link"


def _stale_timeout_seconds() -> float:
    raw = _env("MUSE_STALE_TIMEOUT_S")
    if not raw:
        return 90.0
    try:
        val = float(raw)
    except ValueError:
        return 90.0
    return max(0.2, min(val, 300.0))


def _rpc_budget_seconds(params: dict[str, Any]) -> float:
    raw = params.get("timeout_s")
    if raw is None:
        return 180.0
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return 180.0
    return max(5.0, min(val, 180.0))


def _data_dir() -> pathlib.Path | None:
    raw = _env("AO_PLUGIN_DATA_DIR")
    if not raw:
        return None
    p = pathlib.Path(raw).expanduser().resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


def _chmod_private(path: pathlib.Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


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


def _write_json_atomic(path: pathlib.Path, data: dict[str, Any], *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if private:
        _chmod_private(tmp)
    _atomic_replace_retry(tmp, path)
    if private:
        _chmod_private(path)


def _read_json_file(path: pathlib.Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _load_credentials() -> dict[str, Any]:
    creds: dict[str, Any] = {}
    ddir = _data_dir()
    if ddir is not None:
        creds = _read_json_file(ddir / _CRED_FILE)
    if _env("MUSE_NODE_ID"):
        creds["node_id"] = _env("MUSE_NODE_ID")
    if _env("MUSE_SDK_TOKEN"):
        creds["sdk_token"] = _env("MUSE_SDK_TOKEN")
    if _env("MUSE_REFRESH_TOKEN"):
        creds["refresh_token"] = _env("MUSE_REFRESH_TOKEN")
    return creds


def _save_credentials(creds: dict[str, Any]) -> None:
    ddir = _data_dir()
    if ddir is not None:
        _write_json_atomic(ddir / _CRED_FILE, creds, private=True)


def _has_link_credentials(creds: dict[str, Any]) -> bool:
    return bool(
        str(creds.get("node_id") or "").strip()
        and str(creds.get("sdk_token") or "").strip()
        and str(creds.get("refresh_token") or "").strip()
    )


def _save_run_handle(run_id: str, handle: dict[str, Any]) -> None:
    ddir = _data_dir()
    if ddir is not None:
        _write_json_atomic(ddir / _RUNS_DIR / f"{run_id}.json", handle, private=True)


def _load_run_handle(run_id: str) -> dict[str, Any]:
    ddir = _data_dir()
    if ddir is None:
        return {}
    return _read_json_file(ddir / _RUNS_DIR / f"{run_id}.json")


def _save_run_status(run_id: str, status: dict[str, Any]) -> None:
    ddir = _data_dir()
    if ddir is not None:
        _write_json_atomic(ddir / _RUNS_DIR / f"{run_id}.status.json", status)


def _save_checkpoint(token: str, data: dict[str, Any]) -> None:
    ddir = _data_dir()
    if ddir is not None:
        _write_json_atomic(ddir / _CHECKPOINTS_DIR / f"{token}.json", data, private=True)


def _load_checkpoint(token: str) -> dict[str, Any]:
    ddir = _data_dir()
    if ddir is None or not token:
        return {}
    return _read_json_file(ddir / _CHECKPOINTS_DIR / f"{token}.json")


# ---------------------------------------------------------------------------
# Link Auth & VM Resolution
# ---------------------------------------------------------------------------


def _link_client() -> MuseLinkClient:
    return MuseLinkClient(
        api_origin=_env("MUSE_API_ORIGIN", DEFAULT_API_ORIGIN),
        noise_host=_env("MUSE_NOISE_HOST", DEFAULT_NOISE_HOST),
    )


def _ensure_access_and_vms(client: MuseLinkClient, creds: dict[str, Any], *, timeout_s: float = 15.0) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    node_id = str(creds["node_id"]).strip()
    sdk_token = str(creds["sdk_token"]).strip()
    refresh_token = str(creds["refresh_token"]).strip()
    access_token = str(creds.get("access_token") or "").strip()
    saved_at = int(creds.get("saved_at") or 0)
    now = int(time.time())

    if not access_token or now - saved_at >= _REFRESH_TTL_S:
        rotated = client.refresh_device_token(
            node_id=node_id, sdk_token=sdk_token, refresh_token=refresh_token, timeout_s=timeout_s
        )
        creds = {**creds, **rotated}
        _save_credentials(creds)
        access_token = str(creds["access_token"])

    try:
        vms = client.fetch_vms(access_token=access_token, timeout_s=timeout_s)
    except LinkError as exc:
        if exc.http_status == 401:
            rotated = client.refresh_device_token(
                node_id=node_id, sdk_token=sdk_token, refresh_token=str(creds["refresh_token"]), timeout_s=timeout_s
            )
            creds = {**creds, **rotated}
            _save_credentials(creds)
            vms = client.fetch_vms(access_token=str(creds["access_token"]), timeout_s=timeout_s)
        else:
            raise
    return creds, vms


def _pick_vm(vms: list[dict[str, Any]], target: str) -> dict[str, Any]:
    if not vms:
        raise LinkError("No leased Muse Secure VM available", code="NO_VM")
    t = (target or "default").strip()
    if t.startswith("vm."):
        t = t[3:]
    pinned = _env("MUSE_VM_ID")
    if t in ("", "default") and pinned:
        t = pinned
    if t not in ("", "default"):
        for vm in vms:
            if vm["vm_id"] == t or vm["vm_name"] == t:
                return vm
        raise LinkError(f"Requested Muse VM {t!r} not found", code="VM_NOT_FOUND")
    return vms[0]


def _needs_auth_result(run_id: str, reason: str) -> dict[str, Any]:
    ckpt = f"muse_auth_{secrets.token_hex(8)}"
    _save_checkpoint(ckpt, {"kind": "auth_login", "run_id": run_id, "created_at": int(time.time())})
    return {
        "status": "needs_input",
        "run_id": run_id,
        "checkpoint_token": ckpt,
        "input_request": {
            "kind": "auth_login",
            "prompt": f"{reason} Obtain a Gadget SDK token at {SDK_TOKEN_URL} and run `muse/server.py login --node-id ... --sdk-token ... --refresh-token ...`.",
            "action_url": SDK_TOKEN_URL,
        },
    }


def _needs_approval_result(
    run_id: str,
    *,
    prompt: str,
    action_url: str,
    session_id: str,
    vm_id: str,
    approval_id: str = "",
) -> dict[str, Any]:
    ckpt = f"muse_appr_{secrets.token_hex(8)}"
    _save_checkpoint(
        ckpt,
        {
            "kind": "approval",
            "run_id": run_id,
            "session_id": session_id,
            "vm_id": vm_id,
            "approval_id": approval_id,
            "created_at": int(time.time()),
        },
    )
    return {
        "status": "needs_input",
        "run_id": run_id,
        "remote_session_id": session_id,
        "checkpoint_token": ckpt,
        "input_request": {
            "kind": "approval",
            "prompt": prompt,
            "action_url": action_url or "https://muse.ai/",
        },
    }


def _submit_only_result(run_id: str, *, session_id: str, vm_id: str) -> dict[str, Any]:
    ckpt = f"muse_wait_{secrets.token_hex(8)}"
    _save_checkpoint(
        ckpt,
        {
            "kind": "approval",
            "run_id": run_id,
            "session_id": session_id,
            "vm_id": vm_id,
            "submit_only": True,
            "created_at": int(time.time()),
        },
    )
    return {
        "status": "needs_input",
        "run_id": run_id,
        "remote_session_id": session_id,
        "checkpoint_token": ckpt,
        "input_request": {
            "kind": "approval",
            "prompt": f"Muse Secure VM task submitted (run_id={run_id}). Watch via `server.py watch {run_id}` or resume to collect output.",
            "action_url": "https://muse.ai/",
        },
    }


# ---------------------------------------------------------------------------
# JSON-RPC Handlers
# ---------------------------------------------------------------------------


def _handle_handshake(_params: dict[str, Any]) -> dict[str, Any]:
    mode = _select_mode()
    creds = _load_credentials()
    auth_status = "authenticated"
    quota_hint: dict[str, Any] = {"mode": mode, "pool": "independent_consumer"}
    if mode == "link" and not _has_link_credentials(creds):
        auth_status = "needs_login"
        quota_hint["login_url"] = SDK_TOKEN_URL
    return {
        "protocol_version": PROTOCOL_VERSION,
        "plugin_id": "official/muse",
        "plugin_version": PLUGIN_VERSION,
        "auth_status": auth_status,
        "quota_hint": quota_hint,
        "capabilities": [
            "web_research",
            "async_jobs",
            "needs_input_resume",
            "multi_turn_session",
            "quota_hint",
        ],
    }


def _handle_discover(_params: dict[str, Any]) -> dict[str, Any]:
    mode = _select_mode()
    creds = _load_credentials()
    if mode == "link":
        if not _has_link_credentials(creds):
            return {
                "targets": [
                    {
                        "id": "default",
                        "label": "Muse Secure VM (sign in required)",
                        "is_default": True,
                    }
                ]
            }
        client = _link_client()
        _, vms = _ensure_access_and_vms(client, creds, timeout_s=8.0)
        targets = [
            {"id": "default", "label": f"Muse Secure VM ({vms[0]['vm_name']})", "is_default": True}
        ]
        for vm in vms:
            targets.append({"id": f"vm.{vm['vm_id']}", "label": vm["vm_name"], "is_default": False})
        return {"targets": targets}

    if mode == "gateway":
        gw = MuseGatewayClient(_env("MUSE_GATEWAY_URL"), _env("MUSE_GATEWAY_TOKEN"))
        vms = gw.list_vms(timeout_s=8.0)
        targets = [{"id": "default", "label": "Muse Gateway (default)", "is_default": True}]
        for vm in vms:
            vid = str(vm.get("vm_id") or vm.get("id") or "").strip()
            if vid:
                targets.append({"id": f"vm.{vid}", "label": str(vm.get("vm_name") or vid), "is_default": False})
        return {"targets": targets}

    return {"targets": [{"id": "default", "label": "Muse Webhook", "is_default": True}]}


def _run_link_dispatch(
    *,
    run_id: str,
    target: str,
    prompt: str,
    session_id: str,
    wait_mode: str,
    rpc_budget_s: float,
    t0: float,
) -> dict[str, Any]:
    creds = _load_credentials()
    if not _has_link_credentials(creds):
        return _needs_auth_result(run_id, "Muse Gadget Link credentials are not configured.")

    watch_budget_s = rpc_budget_s - (time.monotonic() - t0) - 18.0
    if wait_mode == "submit_only" or watch_budget_s <= 5.0:
        _save_run_handle(run_id, {"mode": "link", "target": target, "session_id": session_id, "prompt": prompt, "created_at": int(time.time())})
        return _submit_only_result(run_id, session_id=session_id, vm_id=target or "default")

    client = _link_client()
    creds, vms = _ensure_access_and_vms(client, creds, timeout_s=min(15.0, watch_budget_s))
    vm = _pick_vm(vms, target)
    _save_run_handle(
        run_id,
        {"mode": "link", "target": target, "vm_id": vm["vm_id"], "session_id": session_id, "prompt": prompt, "created_at": int(time.time())},
    )

    res = client.send_and_watch(
        vm=vm,
        node_id=str(creds["node_id"]),
        session_id=session_id,
        prompt=prompt,
        timeout_s=watch_budget_s,
        stale_timeout_s=_stale_timeout_seconds(),
        on_progress=lambda phase, pct, msg: _emit_progress(run_id, phase, pct, msg),
        on_status_snapshot=lambda snap: _save_run_status(run_id, {**snap, "run_id": run_id, "vm_id": vm["vm_id"], "session_id": session_id}),
    )
    _save_run_status(run_id, {**res, "run_id": run_id, "vm_id": vm["vm_id"], "session_id": session_id})

    if res["state"] == "NEEDS_APPROVAL" and res.get("approval"):
        appr = res["approval"]
        return _needs_approval_result(
            run_id,
            prompt=str(appr.get("prompt") or "Approve Muse Secure VM action?"),
            action_url=str(appr.get("action_url") or "https://muse.ai/"),
            session_id=session_id,
            vm_id=vm["vm_id"],
            approval_id=str(appr.get("approval_id") or ""),
        )
    if res["state"] == "FAILED":
        raise LinkError(f"Muse Secure VM task failed: {res.get('activity_detail')}", code="TURN_FAILED")
    if res["state"] == "COMPLETED":
        text_out = str(res.get("text") or "")
        return {
            "status": "completed",
            "run_id": run_id,
            "remote_session_id": session_id,
            "brief_markdown": text_out,
            "output": text_out,
            "quota_hint": {"mode": "link", "vm_id": vm["vm_id"], "elapsed_s": res.get("elapsed_s")},
        }
    return _submit_only_result(run_id, session_id=session_id, vm_id=vm["vm_id"])


def _handle_dispatch(params: dict[str, Any]) -> dict[str, Any]:
    t0 = time.monotonic()
    run_id = str(params.get("run_id") or f"muse_{secrets.token_hex(8)}")
    target = str(params.get("target") or "default").strip()
    prompt = str(params.get("prompt") or "").strip()
    session_id = str(params.get("remote_session_id") or params.get("session_id") or _env("MUSE_DEFAULT_SESSION_ID") or f"ao-{secrets.token_hex(6)}")
    wait_mode = str(params.get("wait_mode") or "").strip().lower()
    rpc_budget_s = _rpc_budget_seconds(params)

    if not prompt:
        raise ValueError("dispatch requires a non-empty prompt")

    mode = _select_mode()
    if mode == "gateway":
        gw = MuseGatewayClient(_env("MUSE_GATEWAY_URL"), _env("MUSE_GATEWAY_TOKEN"))
        res = gw.dispatch(target_id=target, prompt=prompt, session_id=session_id, run_id=run_id, timeout_s=min(30.0, rpc_budget_s))
        text_out = str(res.get("brief_markdown") or res.get("output") or res.get("text") or "")
        return {
            "status": str(res.get("status") or "completed"),
            "run_id": str(res.get("run_id") or run_id),
            "remote_session_id": str(res.get("session_id") or session_id),
            "brief_markdown": text_out,
            "output": text_out,
        }

    if mode == "webhook":
        wh = MuseWebhookClient(
            webhook_url=_env("MUSE_WEBHOOK_URL"),
            webhook_key=_env("MUSE_WEBHOOK_KEY"),
            bridge_url=_env("MUSE_BRIDGE_URL"),
            bridge_key=_env("MUSE_BRIDGE_KEY"),
        )
        res = wh.trigger(prompt=prompt, target_id=target, session_id=session_id, run_id=run_id, timeout_s=min(15.0, rpc_budget_s))
        text_out = str(res.get("brief_markdown") or res.get("output") or res.get("text") or json.dumps(res, ensure_ascii=False))
        return {
            "status": "completed",
            "run_id": run_id,
            "remote_session_id": session_id,
            "brief_markdown": text_out,
            "output": text_out,
        }

    return _run_link_dispatch(
        run_id=run_id,
        target=target,
        prompt=prompt,
        session_id=session_id,
        wait_mode=wait_mode,
        rpc_budget_s=rpc_budget_s,
        t0=t0,
    )


def _handle_resume(params: dict[str, Any]) -> dict[str, Any]:
    ckpt_token = str(params.get("checkpoint_token") or "").strip()
    ckpt = _load_checkpoint(ckpt_token)
    mode = _select_mode()
    creds = _load_credentials()

    if mode == "link" and not _has_link_credentials(creds):
        run_id = str(ckpt.get("run_id") or params.get("run_id") or f"muse_{secrets.token_hex(8)}")
        return _needs_auth_result(run_id, "Muse Gadget Link credentials are still missing.")

    if not ckpt:
        # Unknown checkpoint falls back to dispatch if prompt is provided, else offline auth_login
        if params.get("prompt"):
            return _handle_dispatch(params)
        run_id = str(params.get("run_id") or f"muse_{secrets.token_hex(8)}")
        return _needs_auth_result(run_id, "Unknown or expired Muse checkpoint.")

    prompt = str(params.get("prompt") or params.get("user_input") or "Continue and report status.").strip()
    merged = {
        **params,
        "run_id": str(ckpt.get("run_id") or params.get("run_id") or f"muse_{secrets.token_hex(8)}"),
        "remote_session_id": str(ckpt.get("session_id") or params.get("remote_session_id") or ""),
        "target": str(ckpt.get("vm_id") or params.get("target") or "default"),
        "prompt": prompt,
    }
    return _handle_dispatch(merged)


def _handle_configure_auth(params: dict[str, Any]) -> dict[str, Any]:
    fields = params.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise ValueError("plugin/configure_auth requires a non-empty fields object")
    creds = _load_credentials()
    key_map = {
        "MUSE_NODE_ID": "node_id",
        "node_id": "node_id",
        "MUSE_SDK_TOKEN": "sdk_token",
        "sdk_token": "sdk_token",
        "MUSE_REFRESH_TOKEN": "refresh_token",
        "refresh_token": "refresh_token",
        "MUSE_GATEWAY_URL": "gateway_url",
        "MUSE_GATEWAY_TOKEN": "gateway_token",
    }
    configured: list[str] = []
    for k, v in fields.items():
        dest = key_map.get(str(k).strip())
        val = str(v or "").strip()
        if dest and val:
            creds[dest] = val
            configured.append(str(k).strip())
    if not configured:
        raise ValueError("No recognized Muse credential fields provided")
    _save_credentials(creds)
    return {"ok": True, "configured_keys": configured, "message": "Muse credentials saved."}


def _handle_cancel(params: dict[str, Any]) -> dict[str, Any]:
    run_id = str(params.get("run_id") or "").strip()
    if run_id:
        _save_run_status(run_id, {"run_id": run_id, "state": "CANCELLED", "updated_at": int(time.time())})
    return {"cancelled": True, "run_id": run_id}


_RPC_HANDLERS = {
    "plugin/handshake": _handle_handshake,
    "plugin/discover": _handle_discover,
    "plugin/dispatch": _handle_dispatch,
    "plugin/resume": _handle_resume,
    "plugin/cancel": _handle_cancel,
    "plugin/configure_auth": _handle_configure_auth,
}


def _run_rpc_loop() -> int:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        rid: Any = None
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                _send_error(None, -32600, "Invalid JSON-RPC request", category="protocol")
                continue
            rid = req.get("id")
            method = str(req.get("method") or "")
            params = req.get("params") if isinstance(req.get("params"), dict) else {}
            handler = _RPC_HANDLERS.get(method)
            if handler is None:
                _send_error(rid, -32601, f"Method not found: {method}", category="protocol")
                continue
            result = handler(params)
            _send_result(rid, result)
        except (LinkError, GatewayWebhookError) as exc:
            cat = "auth" if exc.code in ("AUTH_FAILED", "UNPAIRED") else "runtime"
            _send_error(rid, -32000, str(exc), category=cat)
        except ValueError as exc:
            _send_error(rid, -32602, str(exc), category="invalid_params")
        except Exception as exc:
            _send_error(rid, -32603, f"Internal error: {exc}", category="internal")
    return 0


# ---------------------------------------------------------------------------
# Non-Blocking CLI
# ---------------------------------------------------------------------------


def _cli_usage() -> str:
    return (
        "Usage: server.py <command> [options]\n"
        "Commands:\n"
        "  login --node-id ID --sdk-token TOKEN --refresh-token RT\n"
        "  status\n"
        "  vms | bots\n"
        "  send <target> (--prompt TEXT | --prompt-file PATH|-) [--session-id ID] [--json]\n"
        "  watch <run_id> [--timeout 1800]\n"
        "  transcript <target> [--session-id ID] [--limit 5]\n"
    )


def _run_cli(argv: list[str]) -> int:
    cmd = argv[0].strip().lower()
    args = argv[1:]

    if cmd in ("-h", "--help", "help"):
        sys.stdout.write(_cli_usage())
        return 0

    if cmd == "login":
        node_id = _env("MUSE_NODE_ID")
        sdk_token = _env("MUSE_SDK_TOKEN")
        refresh_token = _env("MUSE_REFRESH_TOKEN")
        i = 0
        while i < len(args):
            if args[i] == "--node-id" and i + 1 < len(args):
                node_id = args[i + 1].strip()
                i += 2
            elif args[i] == "--sdk-token" and i + 1 < len(args):
                sdk_token = args[i + 1].strip()
                i += 2
            elif args[i] == "--refresh-token" and i + 1 < len(args):
                refresh_token = args[i + 1].strip()
                i += 2
            else:
                i += 1
        if not (node_id and sdk_token and refresh_token):
            sys.stderr.write(
                f"Provide --node-id, --sdk-token ({SDK_TOKEN_URL}), and --refresh-token.\n"
            )
            return 1
        creds = {"node_id": node_id, "sdk_token": sdk_token, "refresh_token": refresh_token}
        client = _link_client()
        creds, vms = _ensure_access_and_vms(client, creds, timeout_s=15.0)
        sys.stdout.write(json.dumps({"ok": True, "node_id": node_id, "vms": len(vms)}, ensure_ascii=False) + "\n")
        return 0

    if cmd == "status":
        mode = _select_mode()
        creds = _load_credentials()
        info: dict[str, Any] = {"mode": mode, "authenticated": _has_link_credentials(creds) if mode == "link" else True}
        if mode == "link" and _has_link_credentials(creds):
            try:
                _, vms = _ensure_access_and_vms(_link_client(), creds, timeout_s=10.0)
                info["vms"] = [{"vm_id": v["vm_id"], "vm_name": v["vm_name"], "default": v["default"]} for v in vms]
            except Exception as exc:
                info["error"] = str(exc)
        sys.stdout.write(json.dumps(info, ensure_ascii=False, indent=2) + "\n")
        return 0

    if cmd in ("vms", "bots"):
        res = _handle_discover({})
        sys.stdout.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        return 0

    if cmd == "send":
        if not args:
            sys.stderr.write("Usage: server.py send <target> --prompt TEXT [--session-id ID] [--json]\n")
            return 1
        target = args[0]
        prompt = ""
        session_id = _env("MUSE_DEFAULT_SESSION_ID") or f"ao-{secrets.token_hex(6)}"
        as_json = False
        i = 1
        while i < len(args):
            if args[i] == "--prompt" and i + 1 < len(args):
                prompt = args[i + 1]
                i += 2
            elif args[i] == "--prompt-file" and i + 1 < len(args):
                p = args[i + 1]
                prompt = sys.stdin.read() if p == "-" else pathlib.Path(p).read_text(encoding="utf-8")
                i += 2
            elif args[i] == "--session-id" and i + 1 < len(args):
                session_id = args[i + 1].strip()
                i += 2
            elif args[i] == "--json":
                as_json = True
                i += 1
            else:
                i += 1
        if not prompt.strip():
            sys.stderr.write("send requires --prompt or --prompt-file\n")
            return 1
        run_id = f"muse_{secrets.token_hex(8)}"
        _save_run_handle(
            run_id,
            {"mode": _select_mode(), "target": target, "session_id": session_id, "prompt": prompt, "created_at": int(time.time())},
        )
        _save_run_status(run_id, {"run_id": run_id, "state": "SUBMITTED", "session_id": session_id})
        out = {"run_id": run_id, "target": target, "session_id": session_id, "status": "submitted"}
        sys.stdout.write((json.dumps(out, ensure_ascii=False) if as_json else f"{run_id}\n") + ("\n" if as_json else ""))
        return 0

    if cmd == "watch":
        if not args:
            sys.stderr.write("Usage: server.py watch <run_id> [--timeout 1800]\n")
            return 1
        run_id = args[0]
        timeout_s = 1800.0
        i = 1
        while i < len(args):
            if args[i] == "--timeout" and i + 1 < len(args):
                timeout_s = max(1.0, float(args[i + 1]))
                i += 2
            else:
                i += 1
        handle = _load_run_handle(run_id)
        if not handle:
            sys.stderr.write(f"Unknown run_id: {run_id}\n")
            return 1
        creds = _load_credentials()
        if not _has_link_credentials(creds):
            sys.stderr.write("Not authenticated\n")
            return 1
        client = _link_client()
        creds, vms = _ensure_access_and_vms(client, creds, timeout_s=min(15.0, timeout_s))
        vm = _pick_vm(vms, str(handle.get("target") or "default"))
        res = client.send_and_watch(
            vm=vm,
            node_id=str(creds["node_id"]),
            session_id=str(handle.get("session_id") or f"ao-{secrets.token_hex(6)}"),
            prompt=str(handle.get("prompt") or ""),
            timeout_s=timeout_s,
            stale_timeout_s=_stale_timeout_seconds(),
            on_status_snapshot=lambda snap: _save_run_status(run_id, {**snap, "run_id": run_id}),
        )
        _save_run_status(run_id, {**res, "run_id": run_id})
        if res["state"] == "COMPLETED":
            sys.stdout.write((res.get("text") or "") + "\n")
            return 0
        if res["state"] == "SUSPECT_STALL":
            return 2
        if res["state"] == "WORKING":
            return 3
        return 1

    if cmd == "transcript":
        ddir = _data_dir()
        runs = sorted((ddir / _RUNS_DIR).glob("*.status.json")) if ddir and (ddir / _RUNS_DIR).is_dir() else []
        limit = 5
        for idx, a in enumerate(args):
            if a == "--limit" and idx + 1 < len(args):
                limit = max(1, min(50, int(args[idx + 1])))
        items = [_read_json_file(p) for p in runs[-limit:]]
        sys.stdout.write(json.dumps({"items": items}, ensure_ascii=False, indent=2) + "\n")
        return 0

    sys.stderr.write(_cli_usage())
    return 1


def _configure_utf8_stdio() -> None:
    for stream, replace in ((sys.stdout, True), (sys.stderr, True), (sys.stdin, False)):
        try:
            reconf = getattr(stream, "reconfigure", None)
            if callable(reconf):
                if replace:
                    reconf(encoding="utf-8", errors="replace")
                else:
                    reconf(encoding="utf-8")
        except Exception:
            pass


def main() -> int:
    _configure_utf8_stdio()
    if len(sys.argv) > 1:
        return _run_cli(sys.argv[1:])
    return _run_rpc_loop()


if __name__ == "__main__":
    raise SystemExit(main())
