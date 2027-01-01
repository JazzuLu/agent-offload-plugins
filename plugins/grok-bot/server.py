#!/usr/bin/env python3
"""Tier-2 stdio JSON-RPC 2.0 Personal Agent connector for real Grok Bot (sand).

Supports three modes (zero third-party private credential scraping, 100% Python stdlib):
- Mode A (cloud): Independent browser PKCE login stored strictly in
  ``AO_PLUGIN_DATA_DIR/credentials.json`` (0600) + ``GrokBotService`` JSON-over-Connect
  streaming + ``DashboardService/GetSandUsageStatus`` independent weekly quota.
- Mode B (gateway): Explicit ``GROKBOT_GATEWAY_URL`` + ``SAND_GATEWAY_TOKEN`` for a
  running Grok Bot ``sand-host`` HTTP gateway (local / Tailnet).
- Mode C (webhook): Official Grok Bot Routine Webhook (``GROK_BOT_WEBHOOK_URL`` +
  ``GROK_BOT_WEBHOOK_KEY``) or synchronous callback bridge (``GROK_BOT_BRIDGE_URL``).

Also provides human-friendly CLI subcommands when run directly with arguments:
  python3 server.py login [--no-open]
  python3 server.py status
  python3 server.py bots
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import pathlib
import re
import secrets
import sys
import time
import webbrowser
from typing import Any

# Ensure sibling modules resolve cleanly regardless of cwd.
_PLUGIN_DIR = pathlib.Path(__file__).resolve().parent
if str(_PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(_PLUGIN_DIR))

import cloud_client as cc  # noqa: E402
import gateway_client as gc  # noqa: E402

PROTOCOL_VERSION = "2.0"
PLUGIN_VERSION = "0.2.0"
MAX_LINE_BYTES = 4 * 1024 * 1024
_TARGET_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_VALID_MODES = frozenset({"auto", "cloud", "gateway", "webhook"})


class _RpcTypedError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        rpc_code: int = -32000,
        ao_code: str = "TRANSIENT_ERROR",
        category: str = "transient",
        retry_after_sec: float | None = None,
    ) -> None:
        super().__init__(message)
        self.rpc_code = rpc_code
        self.ao_code = ao_code
        self.category = category
        self.retry_after_sec = retry_after_sec


def _send(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _data_dir() -> pathlib.Path | None:
    raw = os.environ.get("AO_PLUGIN_DATA_DIR", "").strip()
    if raw:
        return pathlib.Path(raw)
    return None


def _cli_data_dir() -> pathlib.Path:
    existing = _data_dir()
    if existing is not None:
        return existing
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    base = pathlib.Path(xdg) if xdg else (pathlib.Path.home() / ".local" / "state")
    return base / "agent-offload" / "plugin-data" / "official~grok-bot"


def _utc_iso_after(seconds: int) -> str:
    dt = _dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(seconds=seconds)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _select_mode() -> str:
    raw = os.environ.get("GROK_BOT_MODE", "auto").strip().lower() or "auto"
    if raw in ("cloud", "gateway", "webhook"):
        return raw
    if os.environ.get("GROKBOT_GATEWAY_URL", "").strip() and os.environ.get("SAND_GATEWAY_TOKEN", "").strip():
        return "gateway"
    if os.environ.get("GROK_BOT_WEBHOOK_URL", "").strip() or os.environ.get("GROK_BOT_BRIDGE_URL", "").strip():
        return "webhook"
    return "cloud"


def _cloud_credentials(data_dir: pathlib.Path | None) -> dict[str, Any] | None:
    env_tok = os.environ.get("GROK_BOT_ACCESS_TOKEN", "").strip()
    if env_tok:
        return {
            "accessToken": env_tok,
            "refreshToken": os.environ.get("GROK_BOT_REFRESH_TOKEN", "").strip() or None,
            "selectedTeamId": os.environ.get("GROK_BOT_TEAM_ID", "").strip() or None,
            "machineId": None,
            "source": "env",
        }
    saved = cc.load_saved_credentials(data_dir)
    if saved:
        saved["source"] = "plugin_data_dir"
        return saved
    return None


def _make_cloud_client(creds: dict[str, Any]) -> cc.GrokBotCloudClient:
    origin = cc.validate_api_origin(os.environ.get("GROK_BOT_API_ORIGIN"))
    version = os.environ.get("GROK_BOT_CLIENT_VERSION", cc.DEFAULT_CLIENT_VERSION).strip() or cc.DEFAULT_CLIENT_VERSION
    team_id = os.environ.get("GROK_BOT_TEAM_ID", "").strip() or creds.get("selectedTeamId")
    return cc.GrokBotCloudClient(
        access_token=str(creds["accessToken"]),
        api_origin=origin,
        client_version=version,
        machine_id=creds.get("machineId"),
        team_id=team_id,
    )


def _target_id_for_bot(bot_id: str) -> str:
    cleaned = _TARGET_ID_SAFE_RE.sub("-", bot_id.strip())
    return f"bot.{cleaned}"[:80]


_PENDING_TTL_BY_KIND = {"pkce_login": 900, "watch_pending": 3600}


def _pending_file(data_dir: pathlib.Path, token: str) -> pathlib.Path | None:
    safe_tok = re.sub(r"[^a-fA-F0-9]", "", token)
    if len(safe_tok) < 16:
        return None
    return data_dir / f"pending_{safe_tok}.json"


def _save_pending_state(data_dir: pathlib.Path | None, token: str, state: dict[str, Any]) -> None:
    if data_dir is None:
        return
    p = _pending_file(data_dir, token)
    if p is None:
        return
    try:
        cc._write_json_private(p, state)
    except OSError:
        pass


def _load_pending_state(data_dir: pathlib.Path | None, token: str) -> dict[str, Any] | None:
    if data_dir is None or not token:
        return None
    p = _pending_file(data_dir, token)
    if p is None or not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        kind = str(data.get("kind") or "")
        ttl = _PENDING_TTL_BY_KIND.get(kind, 900)
        created_at = int(data.get("created_at") or 0)
        if created_at <= 0 or (time.time() - created_at) > ttl:
            p.unlink(missing_ok=True)
            return None
        return data
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def _delete_pending_state(data_dir: pathlib.Path | None, token: str) -> None:
    if data_dir is None or not token:
        return
    p = _pending_file(data_dir, token)
    if p is None:
        return
    try:
        p.unlink(missing_ok=True)
    except OSError:
        pass


def _record_session(data_dir: pathlib.Path | None, remote_session_id: str, meta: dict[str, Any]) -> None:
    if data_dir is None or not remote_session_id:
        return
    sess_file = data_dir / "sessions.json"
    sessions: dict[str, Any] = {}
    if sess_file.is_file():
        try:
            loaded = json.loads(sess_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                sessions = loaded
        except (OSError, json.JSONDecodeError):
            sessions = {}
    sessions[remote_session_id] = {**meta, "updated_at": int(time.time())}
    if len(sessions) > 64:
        for old_key in sorted(sessions, key=lambda k: int((sessions[k] or {}).get("updated_at") or 0))[:-64]:
            sessions.pop(old_key, None)
    try:
        cc._write_json_private(sess_file, sessions)
    except OSError:
        pass


def _needs_pkce_login(
    *,
    data_dir: pathlib.Path | None,
    original_params: dict[str, Any] | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    flow = cc.create_login_flow()
    checkpoint = secrets.token_hex(16)
    _save_pending_state(
        data_dir,
        checkpoint,
        {
            "kind": "pkce_login",
            "uuid": flow["uuid"],
            "verifier": flow["verifier"],
            "original_params": original_params or {},
            "created_at": int(time.time()),
        },
    )
    msg = (
        reason
        or "Sign in to Grok Bot via browser PKCE (creates an isolated token in AO_PLUGIN_DATA_DIR without touching your desktop app), then resume with --confirmed."
    )
    return {
        "status": "needs_input",
        "input_request": {
            "kind": "auth_login",
            "prompt": msg,
            "choices": [],
            "action_url": flow["login_url"],
            "expires_at": _utc_iso_after(900),
        },
        "remote_session_id": f"grok-bot-auth-{checkpoint[:12]}",
        "checkpoint_token": checkpoint,
    }


def _map_cloud_error(exc: cc.CloudError, *, data_dir: pathlib.Path | None, params: dict[str, Any]) -> dict[str, Any] | None:
    if exc.code in ("AUTH_EXPIRED", "SIGN_IN_POLICY_VIOLATION"):
        return _needs_pkce_login(
            data_dir=data_dir,
            original_params=params,
            reason=f"Grok Bot authentication expired or rejected ({exc.code}). Open the browser login link, then resume with --confirmed.",
        )
    if exc.code == "RATE_LIMITED":
        raise _RpcTypedError(
            str(exc),
            rpc_code=-32021,
            ao_code="RATE_LIMITED",
            category="availability",
            retry_after_sec=exc.retry_after_sec,
        ) from exc
    if exc.code == "NETWORK_PROXY_ERROR":
        raise _RpcTypedError(
            str(exc),
            rpc_code=-32030,
            ao_code="NETWORK_PROXY_ERROR",
            category="availability",
        ) from exc
    raise _RpcTypedError(str(exc), rpc_code=-32000, ao_code=exc.code or "RPC_FAILED", category="transient") from exc


def _resolve_bot_for_target(
    bots: list[dict[str, Any]],
    target: str,
    remote_session_id: str | None = None,
) -> tuple[dict[str, Any], str]:
    """Select target Grok Bot and session_id from discovered roster."""
    non_rooms = [b for b in bots if not b.get("is_room")]
    pool = non_rooms or bots
    if not pool:
        raise _RpcTypedError("No Grok Bot agents found on this account.", rpc_code=-32000, ao_code="NO_BOTS_FOUND", category="transient")

    parsed_bot_id = ""
    parsed_session_id = ""
    if remote_session_id and "::" in remote_session_id and not remote_session_id.startswith("grok-bot-"):
        parsed_bot_id, parsed_session_id = remote_session_id.split("::", 1)

    desired = target.strip()
    if parsed_bot_id:
        for b in bots:
            if b["id"] == parsed_bot_id:
                return b, parsed_session_id or str(b.get("session_id") or "")

    if desired and desired != "default":
        bare = desired[4:] if desired.startswith("bot.") else desired
        for b in bots:
            if b["id"] == bare or _target_id_for_bot(b["id"]) == desired or b.get("name", "").lower() == bare.lower():
                return b, str(b.get("session_id") or "")

    default_env = os.environ.get("GROK_BOT_DEFAULT_ID", "").strip()
    if default_env:
        for b in bots:
            if b["id"] == default_env or b.get("name", "").lower() == default_env.lower():
                return b, str(b.get("session_id") or "")

    chosen = pool[0]
    return chosen, str(chosen.get("session_id") or "")


def _handle_handshake(params: dict[str, Any]) -> dict[str, Any]:
    del params
    mode = _select_mode()
    data_dir = _data_dir()
    hints: list[str] = []
    quota_hint: dict[str, Any] | None = None

    if mode == "gateway":
        url_raw = os.environ.get("GROKBOT_GATEWAY_URL", "").strip()
        tok = os.environ.get("SAND_GATEWAY_TOKEN", "").strip()
        if not url_raw or not tok:
            return {
                "protocol_version": PROTOCOL_VERSION,
                "plugin_version": PLUGIN_VERSION,
                "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
                "auth_status": "needs_login",
                "doctor": {"ok": False, "hints": ["Set GROKBOT_GATEWAY_URL and SAND_GATEWAY_TOKEN for Mode B (sand-host gateway)."]},
                "quota_hint": None,
            }
        try:
            gw = gc.SandGatewayClient(base_url=url_raw, token=tok)
            h = gw.health(timeout_s=2.0)
            ok = bool(h.get("ok", True))
            if not ok:
                hints.append("Grok Bot sand-host gateway /health reported not ok.")
            return {
                "protocol_version": PROTOCOL_VERSION,
                "plugin_version": PLUGIN_VERSION,
                "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
                "auth_status": "authenticated" if ok else "needs_login",
                "doctor": {"ok": ok, "hints": hints},
                "quota_hint": {"plan": "grok-bot-gateway"},
            }
        except Exception as exc:
            return {
                "protocol_version": PROTOCOL_VERSION,
                "plugin_version": PLUGIN_VERSION,
                "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
                "auth_status": "needs_login",
                "doctor": {"ok": False, "hints": [f"sand-host gateway unreachable: {exc}"]},
                "quota_hint": None,
            }

    if mode == "webhook":
        wh_url = os.environ.get("GROK_BOT_WEBHOOK_URL", "").strip()
        br_url = os.environ.get("GROK_BOT_BRIDGE_URL", "").strip()
        try:
            gc.RoutineWebhookClient(
                webhook_url=wh_url or None,
                webhook_key=os.environ.get("GROK_BOT_WEBHOOK_KEY", "").strip() or None,
                bridge_url=br_url or None,
                bridge_key=os.environ.get("GROK_BOT_BRIDGE_KEY", "").strip() or None,
            )
            return {
                "protocol_version": PROTOCOL_VERSION,
                "plugin_version": PLUGIN_VERSION,
                "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
                "auth_status": "authenticated",
                "doctor": {"ok": True, "hints": []},
                "quota_hint": {"plan": "grok-bot-routine-webhook"},
            }
        except Exception as exc:
            return {
                "protocol_version": PROTOCOL_VERSION,
                "plugin_version": PLUGIN_VERSION,
                "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
                "auth_status": "needs_login",
                "doctor": {"ok": False, "hints": [str(exc)]},
                "quota_hint": None,
            }

    # Mode A: cloud
    creds = _cloud_credentials(data_dir)
    if not creds:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "plugin_version": PLUGIN_VERSION,
            "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
            "auth_status": "needs_login",
            "doctor": {
                "ok": False,
                "hints": [
                    "Run `python3 plugins/grok-bot/server.py login` (browser PKCE) or dispatch a job to receive an interactive auth_login link; alternatively set GROKBOT_GATEWAY_URL+SAND_GATEWAY_TOKEN or GROK_BOT_WEBHOOK_URL+GROK_BOT_WEBHOOK_KEY."
                ],
            },
            "quota_hint": None,
        }

    # Fast offline JWT expiry check (<1ms) before spending handshake budget on network
    token_exp = cc.jwt_expiry_unix(str(creds["accessToken"]))
    if token_exp is not None and token_exp <= int(time.time()) + 30:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "plugin_version": PLUGIN_VERSION,
            "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
            "auth_status": "expired",
            "doctor": {"ok": False, "hints": ["Saved Grok Bot JWT has expired; run `server.py login` or dispatch to re-authenticate."]},
            "quota_hint": None,
        }

    # If a fresh verified quota snapshot (<300s) is cached in AO_PLUGIN_DATA_DIR, answer
    # handshake instantly (<5ms) so slow cross-border TLS handshakes never trip the 3s cap.
    cached_quota = creds.get("cachedQuotaHint")
    cached_at = int(creds.get("quotaCachedAt") or 0)
    if isinstance(cached_quota, dict) and cached_at > 0 and (time.time() - cached_at) < 300:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "plugin_version": PLUGIN_VERSION,
            "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
            "auth_status": "authenticated",
            "doctor": {"ok": True, "hints": []},
            "quota_hint": cached_quota,
        }

    try:
        # Single fast authenticated probe (<= 2.4s total budget, under Spec 01 3s handshake cap)
        client = _make_cloud_client(creds)
        quota_hint = cc.format_sand_quota_hint(client.get_sand_usage(timeout_s=2.4, retry_transient=False)) or {"plan": "grok-bot"}
        if data_dir is not None and creds.get("source") == "plugin_data_dir":
            try:
                cc.save_credentials(data_dir, creds, quota_hint=quota_hint)
            except OSError:
                pass
        return {
            "protocol_version": PROTOCOL_VERSION,
            "plugin_version": PLUGIN_VERSION,
            "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
            "auth_status": "authenticated",
            "doctor": {"ok": True, "hints": []},
            "quota_hint": quota_hint,
        }
    except cc.CloudError as exc:
        if exc.code in ("AUTH_EXPIRED", "SIGN_IN_POLICY_VIOLATION"):
            return {
                "protocol_version": PROTOCOL_VERSION,
                "plugin_version": PLUGIN_VERSION,
                "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
                "auth_status": "expired",
                "doctor": {"ok": False, "hints": ["Saved Grok Bot token expired; re-login via browser PKCE."]},
                "quota_hint": None,
            }
        # Probe failed (network/timeout): do not claim authenticated when unverified
        return {
            "protocol_version": PROTOCOL_VERSION,
            "plugin_version": PLUGIN_VERSION,
            "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
            "auth_status": "needs_login",
            "doctor": {"ok": False, "hints": [f"Grok Bot upstream probe failed (credentials unverified): {exc}"]},
            "quota_hint": None,
        }
    except ValueError as exc:
        return {
            "protocol_version": PROTOCOL_VERSION,
            "plugin_version": PLUGIN_VERSION,
            "capabilities": ["web_research", "async_jobs", "needs_input_resume", "multi_turn_session", "attachments", "quota_hint"],
            "auth_status": "needs_login",
            "doctor": {"ok": False, "hints": [str(exc)]},
            "quota_hint": None,
        }


def _handle_discover() -> dict[str, Any]:
    mode = _select_mode()
    targets: list[dict[str, Any]] = [
        {
            "id": "default",
            "label": "Grok Bot (Default Cloud Computer Teammate)",
            "billing_hint": "subscription",
            "quota_isolation": "independent_consumer",
            "resolved_model_observable": False,
        }
    ]
    if mode == "gateway":
        url_raw = os.environ.get("GROKBOT_GATEWAY_URL", "").strip()
        tok = os.environ.get("SAND_GATEWAY_TOKEN", "").strip()
        if url_raw and tok:
            try:
                gw = gc.SandGatewayClient(base_url=url_raw, token=tok)
                for bot in gw.list_agents(timeout_s=4.0):
                    if bot.get("is_room"):
                        continue
                    targets.append(
                        {
                            "id": _target_id_for_bot(bot["id"]),
                            "label": f"Grok Bot (Gateway) · {bot['name']}",
                            "billing_hint": "subscription",
                            "quota_isolation": "independent_consumer",
                            "resolved_model_observable": False,
                        }
                    )
            except Exception:
                pass
        return {"targets": targets}

    if mode == "webhook":
        targets.append(
            {
                "id": "webhook-routine",
                "label": "Grok Bot (Official Routine Webhook)",
                "billing_hint": "subscription",
                "quota_isolation": "independent_consumer",
                "resolved_model_observable": False,
            }
        )
        return {"targets": targets}

    creds = _cloud_credentials(_data_dir())
    if creds:
        try:
            client = _make_cloud_client(creds)
            for bot in client.list_bots(timeout_s=4.0):
                if bot.get("is_room"):
                    continue
                targets.append(
                    {
                        "id": _target_id_for_bot(bot["id"]),
                        "label": f"Grok Bot · {bot['name']}",
                        "billing_hint": "subscription",
                        "quota_isolation": "independent_consumer",
                        "resolved_model_observable": False,
                    }
                )
        except Exception:
            pass
    return {"targets": targets}


def _emit_progress(run_id: str, phase: str, percent: int, message: str, partial_text: str = "") -> None:
    payload: dict[str, Any] = {
        "run_id": run_id,
        "phase": phase,
        "percent": max(0, min(100, int(percent))),
        "message": message,
    }
    if partial_text:
        payload["partial_text"] = partial_text
    _send({"jsonrpc": "2.0", "method": "plugin/progress", "params": payload})


def _parse_probe_intervals() -> tuple[float, ...]:
    raw = os.environ.get("GROK_BOT_PROBE_INTERVALS_S", "180,300,600").strip()
    if not raw:
        return (180.0, 300.0, 600.0)
    vals: list[float] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            v = float(part)
            if v > 0:
                vals.append(v)
        except ValueError:
            continue
    return tuple(sorted(vals)) if vals else (180.0, 300.0, 600.0)


def _effective_watch_timeout(params: dict[str, Any]) -> float:
    env_raw = os.environ.get("GROK_BOT_WATCH_TIMEOUT_S", "").strip()
    if env_raw:
        try:
            return max(5.0, min(float(env_raw), 900.0))
        except ValueError:
            pass
    raw_param = params.get("timeout_s")
    if raw_param is not None:
        try:
            return max(5.0, min(float(raw_param), 900.0))
        except (TypeError, ValueError):
            pass
    return 600.0


def _auto_nudge_enabled() -> bool:
    return os.environ.get("GROK_BOT_AUTO_NUDGE", "0").strip().lower() in ("1", "true", "yes", "on")


def _execute_cloud(
    params: dict[str, Any],
    *,
    prompt: str,
    creds: dict[str, Any],
    data_dir: pathlib.Path | None,
) -> dict[str, Any]:
    run_id = str(params.get("run_id") or "grok-bot-run")
    target = str(params.get("target") or "default").strip() or "default"
    remote_session_id = str(params.get("remote_session_id") or "").strip() or None
    timeout_s = _effective_watch_timeout(params)
    probe_intervals = _parse_probe_intervals()
    auto_nudge = _auto_nudge_enabled()
    wake_box = os.environ.get("GROK_BOT_WAKE_SANDBOX", "1").strip().lower() not in ("0", "false", "no")

    try:
        client = _make_cloud_client(creds)
    except ValueError as exc:
        raise _RpcTypedError(str(exc), rpc_code=-32602, ao_code="CONFIG_ERROR", category="validation") from exc

    try:
        _emit_progress(run_id, "discover", 10, "Loading Grok Bot roster")
        bots = client.list_bots(timeout_s=min(15.0, timeout_s))
        bot, session_id = _resolve_bot_for_target(bots, target, remote_session_id)
        bot_id = bot["id"]

        if wake_box:
            try:
                box = client.ensure_sandbox(wake=True, timeout_s=10.0)
                _emit_progress(run_id, "sandbox", 20, f"Cloud sandbox state: {box['run_state']}")
            except cc.CloudError:
                pass

        # Capture tail cursor BEFORE sending to avoid missing fast replies.
        tail = client.list_transcript(bot_id=bot_id, session_id=session_id, limit=1, timeout_s=10.0)
        _emit_progress(run_id, "dispatch", 30, f"Sending task to Grok Bot '{bot['name']}'")
        sent = client.send_message(bot_id=bot_id, text=prompt, session_id=session_id, timeout_s=15.0)

        watch = client.watch_reply(
            bot_id=bot_id,
            session_id=session_id,
            generation=tail["generation"],
            after_updated_seq=tail["after_updated_seq"],
            sent_message_id=sent["message_id"],
            timeout_s=max(5.0, timeout_s - 10.0),
            probe_intervals_s=probe_intervals,
            auto_nudge=auto_nudge,
            on_progress=lambda phase, pct, msg, pt: _emit_progress(run_id, phase, pct, msg, pt),
        )
        try:
            quota_hint = cc.format_sand_quota_hint(client.get_sand_usage(timeout_s=5.0))
            if data_dir is not None and quota_hint and creds.get("source") == "plugin_data_dir":
                cc.save_credentials(data_dir, creds, quota_hint=quota_hint)
        except (cc.CloudError, OSError):
            quota_hint = None

        composite_sid = f"{bot_id}::{session_id}"
        _record_session(
            data_dir,
            composite_sid,
            {
                "mode": "cloud",
                "bot_id": bot_id,
                "bot_name": bot["name"],
                "session_id": session_id,
                "generation": watch["generation"],
                "after_updated_seq": watch["after_updated_seq"],
                "last_message_id": sent["message_id"],
            },
        )

        if not watch["completed"]:
            checkpoint = secrets.token_hex(16)
            _save_pending_state(
                data_dir,
                checkpoint,
                {
                    "kind": "watch_pending",
                    "bot_id": bot_id,
                    "bot_name": bot["name"],
                    "session_id": session_id,
                    "generation": watch["generation"],
                    "after_updated_seq": watch["after_updated_seq"],
                    "sent_message_id": sent["message_id"],
                    "partial_text": watch["text"],
                    "created_at": int(time.time()),
                },
            )
            return {
                "status": "needs_input",
                "input_request": {
                    "kind": "clarification",
                    "prompt": (
                        f"Grok Bot '{bot['name']}' accepted the task (delivery={sent['delivery']}) "
                        "and is still working in its cloud computer. Resume this job to collect its final reply."
                    ),
                    "choices": ["collect"],
                    "action_url": None,
                    "expires_at": _utc_iso_after(3600),
                },
                "remote_session_id": composite_sid,
                "checkpoint_token": checkpoint,
            }

        return {
            "status": "completed",
            "brief_markdown": watch["text"],
            "citations": [],
            "artifacts": [],
            "remote_session_id": composite_sid,
            "usage": {
                "billing_mode": "subscription",
                "tokens_in": None,
                "tokens_out": None,
                "estimated_usd": None,
                "served_model": f"grok-bot:{bot['name']}",
                "resolved_model_observable": False,
            },
            "quota_hint": quota_hint,
        }
    except cc.CloudError as exc:
        auth_pause = _map_cloud_error(exc, data_dir=data_dir, params=params)
        if auth_pause is not None:
            return auth_pause
        raise


def _execute_gateway(params: dict[str, Any], *, prompt: str, data_dir: pathlib.Path | None) -> dict[str, Any]:
    run_id = str(params.get("run_id") or "grok-bot-gw")
    target = str(params.get("target") or "default").strip() or "default"
    remote_session_id = str(params.get("remote_session_id") or "").strip() or None
    timeout_s = max(5.0, min(float(params.get("timeout_s") or 120.0), 180.0))

    url_raw = os.environ.get("GROKBOT_GATEWAY_URL", "").strip()
    tok = os.environ.get("SAND_GATEWAY_TOKEN", "").strip()
    if not url_raw or not tok:
        return {
            "status": "needs_input",
            "input_request": {
                "kind": "auth_login",
                "prompt": "Set GROKBOT_GATEWAY_URL and SAND_GATEWAY_TOKEN to connect to your Grok Bot sand-host gateway.",
                "choices": [],
                "action_url": "https://grok.com/",
                "expires_at": _utc_iso_after(900),
            },
            "remote_session_id": f"grok-bot-gw-pending-{secrets.token_hex(6)}",
            "checkpoint_token": secrets.token_hex(16),
        }

    try:
        gw = gc.SandGatewayClient(base_url=url_raw, token=tok)
        _emit_progress(run_id, "discover", 20, "Listing agents via sand-host gateway")
        bots = gw.list_agents(timeout_s=min(15.0, timeout_s))
        bot, _ = _resolve_bot_for_target(bots, target, remote_session_id)
        _emit_progress(run_id, "dispatch", 50, f"Sending message to '{bot['name']}' via sand-host gateway")
        res = gw.send_message(agent_id=bot["id"], message=prompt, timeout_s=timeout_s)
        text = gc._extract_text(res) or json.dumps(res, ensure_ascii=False)
        sid = f"{bot['id']}::gateway"
        _record_session(data_dir, sid, {"mode": "gateway", "bot_id": bot["id"], "bot_name": bot["name"]})
        return {
            "status": "completed",
            "brief_markdown": text,
            "citations": [],
            "artifacts": [],
            "remote_session_id": sid,
            "usage": {
                "billing_mode": "subscription",
                "tokens_in": None,
                "tokens_out": None,
                "estimated_usd": None,
                "served_model": f"grok-bot-gateway:{bot['name']}",
                "resolved_model_observable": False,
            },
            "quota_hint": {"plan": "grok-bot-gateway"},
        }
    except (ValueError, gc.GatewayWebhookError) as exc:
        code = getattr(exc, "code", "CONFIG_ERROR")
        if code == "AUTH_EXPIRED":
            raise _RpcTypedError(str(exc), rpc_code=-32010, ao_code="AUTH_EXPIRED", category="needs_input") from exc
        if code == "RATE_LIMITED":
            raise _RpcTypedError(str(exc), rpc_code=-32021, ao_code="RATE_LIMITED", category="availability") from exc
        raise _RpcTypedError(str(exc), rpc_code=-32000, ao_code=code, category="transient") from exc


def _execute_webhook(params: dict[str, Any], *, prompt: str, data_dir: pathlib.Path | None) -> dict[str, Any]:
    run_id = str(params.get("run_id") or "grok-bot-wh")
    target = str(params.get("target") or "default").strip() or "default"
    remote_session_id = str(params.get("remote_session_id") or "").strip() or None
    timeout_s = max(5.0, min(float(params.get("timeout_s") or 120.0), 180.0))

    try:
        wh = gc.RoutineWebhookClient(
            webhook_url=os.environ.get("GROK_BOT_WEBHOOK_URL", "").strip() or None,
            webhook_key=os.environ.get("GROK_BOT_WEBHOOK_KEY", "").strip() or None,
            bridge_url=os.environ.get("GROK_BOT_BRIDGE_URL", "").strip() or None,
            bridge_key=os.environ.get("GROK_BOT_BRIDGE_KEY", "").strip() or None,
        )
        _emit_progress(run_id, "dispatch", 40, "Triggering Grok Bot Routine webhook")
        res = wh.dispatch(
            prompt=prompt,
            run_id=run_id,
            target=target,
            remote_session_id=remote_session_id,
            timeout_s=timeout_s,
        )
        _record_session(data_dir, res["remote_session_id"], {"mode": res["mode"], "target": target})
        return {
            "status": "completed",
            "brief_markdown": res["text"],
            "citations": [],
            "artifacts": [],
            "remote_session_id": res["remote_session_id"],
            "usage": {
                "billing_mode": "subscription",
                "tokens_in": None,
                "tokens_out": None,
                "estimated_usd": None,
                "served_model": f"grok-bot-{res['mode']}",
                "resolved_model_observable": False,
            },
            "quota_hint": {"plan": "grok-bot-routine-webhook"},
        }
    except (ValueError, gc.GatewayWebhookError) as exc:
        code = getattr(exc, "code", "CONFIG_ERROR")
        if code == "AUTH_EXPIRED":
            raise _RpcTypedError(str(exc), rpc_code=-32010, ao_code="AUTH_EXPIRED", category="needs_input") from exc
        if code == "RATE_LIMITED":
            raise _RpcTypedError(str(exc), rpc_code=-32021, ao_code="RATE_LIMITED", category="availability") from exc
        raise _RpcTypedError(str(exc), rpc_code=-32000, ao_code=code, category="transient") from exc


def _handle_dispatch(params: dict[str, Any]) -> dict[str, Any]:
    data_dir = _data_dir()
    mode = _select_mode()
    prompt = str(params.get("prompt") or "").strip()

    if mode == "cloud":
        creds = _cloud_credentials(data_dir)
        if not creds:
            return _needs_pkce_login(data_dir=data_dir, original_params=params)
        if not prompt:
            return {
                "status": "needs_input",
                "input_request": {
                    "kind": "clarification",
                    "prompt": "Provide a non-empty task prompt for Grok Bot.",
                    "choices": [],
                    "action_url": None,
                    "expires_at": _utc_iso_after(900),
                },
                "remote_session_id": str(params.get("remote_session_id") or f"grok-bot-empty-{secrets.token_hex(6)}"),
                "checkpoint_token": secrets.token_hex(16),
            }
        return _execute_cloud(params, prompt=prompt, creds=creds, data_dir=data_dir)

    if not prompt:
        return {
            "status": "needs_input",
            "input_request": {
                "kind": "clarification",
                "prompt": "Provide a non-empty task prompt for Grok Bot.",
                "choices": [],
                "action_url": None,
                "expires_at": _utc_iso_after(900),
            },
            "remote_session_id": str(params.get("remote_session_id") or f"grok-bot-empty-{secrets.token_hex(6)}"),
            "checkpoint_token": secrets.token_hex(16),
        }

    if mode == "gateway":
        return _execute_gateway(params, prompt=prompt, data_dir=data_dir)
    return _execute_webhook(params, prompt=prompt, data_dir=data_dir)


def _handle_resume(params: dict[str, Any]) -> dict[str, Any]:
    data_dir = _data_dir()
    checkpoint = str(params.get("checkpoint_token") or "").strip()
    pending = _load_pending_state(data_dir, checkpoint) if checkpoint else None

    if pending and pending.get("kind") == "pkce_login":
        origin = cc.validate_api_origin(os.environ.get("GROK_BOT_API_ORIGIN"))
        try:
            polled = cc.poll_login_once(origin, str(pending["uuid"]), str(pending["verifier"]), timeout_s=10.0)
        except cc.CloudError as exc:
            auth_pause = _map_cloud_error(exc, data_dir=data_dir, params=pending.get("original_params") or params)
            if auth_pause is not None:
                return auth_pause
            raise
        if polled.get("status") != "authenticated":
            return {
                "status": "needs_input",
                "input_request": {
                    "kind": "auth_login",
                    "prompt": "Browser login is still pending. Complete sign-in in your browser, then resume again with --confirmed.",
                    "choices": [],
                    "action_url": (
                        f"{cc.LOGIN_ORIGIN}/loginDeepControl?"
                        + f"challenge={cc._b64url(cc.hashlib.sha256(str(pending['verifier']).encode('ascii')).digest())}"
                        + f"&uuid={pending['uuid']}&mode=login&redirectTarget=sand&supportsSelectedTeamLogin=true"
                    ),
                    "expires_at": _utc_iso_after(900),
                },
                "remote_session_id": str(params.get("remote_session_id") or f"grok-bot-auth-{checkpoint[:12]}"),
                "checkpoint_token": checkpoint,
            }
        if data_dir is not None:
            cc.save_credentials(data_dir, polled)
        _delete_pending_state(data_dir, checkpoint)
        orig = dict(pending.get("original_params") or {})
        orig_prompt = str(orig.get("prompt") or params.get("user_input") or params.get("prompt") or "").strip()
        if not orig_prompt:
            return {
                "status": "completed",
                "brief_markdown": "Grok Bot authentication succeeded and credentials were saved privately to AO_PLUGIN_DATA_DIR.",
                "citations": [],
                "artifacts": [],
                "remote_session_id": "grok-bot-authenticated",
                "usage": {"billing_mode": "subscription", "resolved_model_observable": False},
                "quota_hint": None,
            }
        return _execute_cloud({**orig, "run_id": params.get("run_id") or orig.get("run_id")}, prompt=orig_prompt, creds=polled, data_dir=data_dir)

    if pending and pending.get("kind") == "watch_pending":
        creds = _cloud_credentials(data_dir)
        if not creds:
            return _needs_pkce_login(data_dir=data_dir, original_params=params)
        run_id = str(params.get("run_id") or "grok-bot-resume")
        timeout_s = _effective_watch_timeout(params)
        client = _make_cloud_client(creds)
        bot_id = str(pending["bot_id"])
        session_id = str(pending.get("session_id") or "")
        bot_name = str(pending.get("bot_name") or bot_id)
        try:
            watch = client.watch_reply(
                bot_id=bot_id,
                session_id=session_id,
                generation=int(pending.get("generation") or 0),
                after_updated_seq=str(pending.get("after_updated_seq") or "0"),
                sent_message_id=pending.get("sent_message_id"),
                timeout_s=timeout_s,
                probe_intervals_s=_parse_probe_intervals(),
                auto_nudge=_auto_nudge_enabled(),
                on_progress=lambda phase, pct, msg, pt: _emit_progress(run_id, phase, pct, msg, pt),
            )
        except cc.CloudError as exc:
            auth_pause = _map_cloud_error(exc, data_dir=data_dir, params=params)
            if auth_pause is not None:
                return auth_pause
            raise
        if watch["completed"]:
            _delete_pending_state(data_dir, checkpoint)
            final_text = watch["text"] or str(pending.get("partial_text") or "")
            return {
                "status": "completed",
                "brief_markdown": final_text,
                "citations": [],
                "artifacts": [],
                "remote_session_id": f"{bot_id}::{session_id}",
                "usage": {
                    "billing_mode": "subscription",
                    "tokens_in": None,
                    "tokens_out": None,
                    "estimated_usd": None,
                    "served_model": f"grok-bot:{bot_name}",
                    "resolved_model_observable": False,
                },
                "quota_hint": None,
            }
        pending["generation"] = watch["generation"]
        pending["after_updated_seq"] = watch["after_updated_seq"]
        if watch["text"]:
            pending["partial_text"] = watch["text"]
        _save_pending_state(data_dir, checkpoint, pending)
        remaining_ttl = max(60, int(3600 - (time.time() - int(pending.get("created_at") or time.time()))))
        return {
            "status": "needs_input",
            "input_request": {
                "kind": "clarification",
                "prompt": f"Grok Bot '{bot_name}' is still working. Resume again shortly to collect its final reply.",
                "choices": ["collect"],
                "action_url": None,
                "expires_at": _utc_iso_after(remaining_ttl),
            },
            "remote_session_id": f"{bot_id}::{session_id}",
            "checkpoint_token": checkpoint,
        }

    # Standard multi-turn follow-up
    merged = dict(params)
    follow_up = str(params.get("user_input") or params.get("prompt") or "").strip()
    merged["prompt"] = follow_up
    return _handle_dispatch(merged)


def _handle_cancel(params: dict[str, Any]) -> dict[str, Any]:
    del params
    return {"cancelled": True, "partial_markdown": ""}


def _run_rpc_loop() -> int:
    for raw_line in sys.stdin:
        if len(raw_line.encode("utf-8")) > MAX_LINE_BYTES:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Request exceeded 4 MiB frame cap"}})
            continue
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Invalid JSON: {exc}"}})
            continue
        if not isinstance(req, dict):
            _send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request must be an object"}})
            continue

        rid = req.get("id")
        method = req.get("method")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        try:
            if method == "plugin/handshake":
                result = _handle_handshake(params)
            elif method == "plugin/discover":
                result = _handle_discover()
            elif method == "plugin/dispatch":
                result = _handle_dispatch(params)
            elif method == "plugin/resume":
                result = _handle_resume(params)
            elif method == "plugin/cancel":
                result = _handle_cancel(params)
            else:
                _send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}})
                continue
            _send({"jsonrpc": "2.0", "id": rid, "result": result})
        except _RpcTypedError as exc:
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {
                        "code": exc.rpc_code,
                        "message": str(exc),
                        "data": {
                            "ao_code": exc.ao_code,
                            "category": exc.category,
                            "retry_after_sec": exc.retry_after_sec,
                        },
                    },
                }
            )
        except Exception as exc:
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "error": {
                        "code": -32000,
                        "message": str(exc),
                        "data": {"ao_code": "INTERNAL_ERROR", "category": "transient"},
                    },
                }
            )
    return 0


def _run_cli(args: list[str]) -> int:
    cmd = args[0].strip().lower()
    data_dir = _cli_data_dir()
    origin = cc.validate_api_origin(os.environ.get("GROK_BOT_API_ORIGIN"))

    if cmd == "login":
        no_open = "--no-open" in args[1:]
        flow = cc.create_login_flow()
        print("Open this URL in your browser to authorize Grok Bot (isolated plugin login):")
        print(f"  {flow['login_url']}")
        if not no_open:
            try:
                webbrowser.open(flow["login_url"])
            except Exception:
                pass
        print("Waiting for browser authorization...", flush=True)
        res = cc.poll_login_blocking(origin, flow["uuid"], flow["verifier"], timeout_s=180.0)
        saved_path = cc.save_credentials(data_dir, res)
        client = _make_cloud_client(res)
        me = client.get_me(timeout_s=10.0)
        quota = None
        try:
            quota = cc.format_sand_quota_hint(client.get_sand_usage(timeout_s=10.0))
            if quota:
                cc.save_credentials(data_dir, res, quota_hint=quota)
        except (cc.CloudError, OSError):
            pass
        print(f"Signed in as: {me.get('email') or me.get('userId') or me.get('authId')}")
        print(f"Credentials saved (0600): {saved_path}")
        if quota:
            print(f"Grok Bot weekly quota: {json.dumps(quota, ensure_ascii=False)}")
        return 0

    if cmd == "status":
        creds = _cloud_credentials(data_dir)
        if not creds:
            print(f"Not signed in (checked GROK_BOT_ACCESS_TOKEN and {data_dir / 'credentials.json'}).")
            print("Run: python3 plugins/grok-bot/server.py login")
            return 1
        client = _make_cloud_client(creds)
        me = client.get_me(timeout_s=10.0)
        usage = cc.format_sand_quota_hint(client.get_sand_usage(timeout_s=10.0))
        if usage and creds.get("source") == "plugin_data_dir":
            try:
                cc.save_credentials(data_dir, creds, quota_hint=usage)
            except OSError:
                pass
        box = client.ensure_sandbox(wake=False, timeout_s=10.0)
        print(
            json.dumps(
                {
                    "account": me.get("email") or me.get("userId") or me.get("authId"),
                    "quota_hint": usage,
                    "sandbox_state": box["run_state"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    if cmd == "bots":
        creds = _cloud_credentials(data_dir)
        if not creds:
            print("Not signed in. Run: python3 plugins/grok-bot/server.py login", file=sys.stderr)
            return 1
        client = _make_cloud_client(creds)
        bots = client.list_bots(timeout_s=15.0)
        for b in bots:
            tag = "[room]" if b["is_room"] else "[bot]"
            print(f"{tag} {_target_id_for_bot(b['id'])}  name={b['name']!r}  id={b['id']}")
        return 0

    if cmd == "transcript":
        creds = _cloud_credentials(data_dir)
        if not creds:
            print("Not signed in. Run: python3 plugins/grok-bot/server.py login", file=sys.stderr)
            return 1
        target_arg = args[1] if len(args) > 1 and not args[1].startswith("--") else "default"
        limit = 5
        for idx, tok in enumerate(args[1:], start=1):
            if tok == "--limit" and idx + 1 < len(args):
                try:
                    limit = max(1, min(int(args[idx + 1]), 50))
                except ValueError:
                    pass
        client = _make_cloud_client(creds)
        bots = client.list_bots(timeout_s=15.0)
        bot, sess_id = _resolve_bot_for_target(bots, target_arg)
        st_rows = client.list_agent_statuses([bot["id"]], timeout_s=10.0)
        if st_rows:
            st0 = st_rows[0]
            print(
                f"Bot: {bot['name']} ({bot['id']}) | running={st0['is_running']} | "
                f"subagents={st0['has_running_subagents']} | activity={st0['activity_detail'] or 'idle'}"
            )
        tr = client.list_transcript(bot_id=bot["id"], session_id=sess_id, limit=limit, timeout_s=15.0)
        for e in sorted(tr["entries"], key=lambda x: x["seq"]):
            b = e.get("body") or {}
            msg = b.get("message") if isinstance(b.get("message"), dict) else {}
            content = str(msg.get("content") or b.get("text") or "").strip()
            if not content:
                continue
            print(f"\n--- seq={e['seq']} ({b.get('kind') or e['entry_kind']}) ---")
            print(content)
        return 0

    print("Usage: server.py [login [--no-open] | status | bots | transcript <bot> [--limit N]]", file=sys.stderr)
    return 2


def main() -> int:
    if len(sys.argv) > 1:
        return _run_cli(sys.argv[1:])
    return _run_rpc_loop()


if __name__ == "__main__":
    raise SystemExit(main())
