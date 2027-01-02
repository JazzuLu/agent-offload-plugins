#!/usr/bin/env python3
"""Official Tier-2 diagnostic plugin (`official/model-fingerprint`) for agent-offload.

Protocol v2.1 (Spec 06):
- Zero external runtime dependencies (100% Python 3.10+ stdlib).
- Zero network calls and zero API key access (Keyless Kernel-Brokered Probing).
- Methods: `plugin/handshake`, `plugin/probe_plan`, `plugin/score_probe`.
"""

from __future__ import annotations

import json
import sys
from typing import Any

import probes

PLUGIN_VERSION = "0.1.0"
PROTOCOL_VERSION = "2.1"


def _send(obj: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _error(rid: Any, code: int, message: str, ao_code: str = "PROTOCOL_ERROR") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": rid,
        "error": {
            "code": code,
            "message": message,
            "data": {"ao_code": ao_code, "retry_after_sec": None, "reset_at": None, "action_url": None},
        },
    }


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    rid = req.get("id")
    method = str(req.get("method") or "")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if method == "plugin/handshake":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocol_version": PROTOCOL_VERSION,
                "plugin_version": PLUGIN_VERSION,
                "capabilities": [
                    "self_baseline_jsd",
                    "sidechannel_probe",
                    "deterministic_iq_canary",
                    "group_mixture_aware",
                ],
                "auth_status": "not_applicable",
                "doctor": {"ok": True, "hints": []},
                "quota_hint": None,
            },
        }

    if method == "plugin/probe_plan":
        return {"jsonrpc": "2.0", "id": rid, "result": probes.build_probe_plan(params)}

    if method == "plugin/score_probe":
        return {"jsonrpc": "2.0", "id": rid, "result": probes.score_probe_samples(params)}

    if method == "plugin/cancel":
        return {"jsonrpc": "2.0", "id": rid, "result": {"cancelled": True, "partial_markdown": ""}}

    return _error(rid, -32601, f"Unsupported method: {method}", ao_code="METHOD_NOT_FOUND")


def main() -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError as exc:
            _send(_error(None, -32700, f"Invalid JSON: {exc}"))
            return 1
        if not isinstance(req, dict):
            _send(_error(None, -32600, "JSON-RPC request must be an object"))
            continue
        resp = handle_request(req)
        _send(resp)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
