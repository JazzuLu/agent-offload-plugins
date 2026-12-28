#!/usr/bin/env python3
"""Validate all plugins in this monorepo against the agent-offload Plugin Conformance Suite."""

from __future__ import annotations

import json
import os
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGINS_DIR = REPO_ROOT / "plugins"


def _find_ao_scripts() -> pathlib.Path:
    env_repo = os.environ.get("AGENT_OFFLOAD_REPO", "").strip()
    candidates = []
    if env_repo:
        candidates.append(pathlib.Path(env_repo).expanduser().resolve() / "scripts")
    candidates.append(REPO_ROOT.parent / "agent-offload" / "scripts")
    for cand in candidates:
        if (cand / "plugin_devkit.py").is_file() and (cand / "plugin_registry.py").is_file():
            return cand
    raise SystemExit(
        "Could not locate agent-offload scripts/ directory. "
        "Set AGENT_OFFLOAD_REPO=/path/to/agent-offload or clone agent-offload as a sibling directory."
    )


def main() -> int:
    ao_scripts = _find_ao_scripts()
    sys.path.insert(0, str(ao_scripts))
    import plugin_devkit  # type: ignore[import-not-found]

    plugin_dirs = sorted(p for p in PLUGINS_DIR.iterdir() if p.is_dir() and (p / "ao-plugin.json").is_file())
    if not plugin_dirs:
        print("No plugins found under plugins/", file=sys.stderr)
        return 1

    all_ok = True
    summary: list[dict[str, object]] = []
    for pdir in plugin_dirs:
        res = plugin_devkit.run_plugin_conformance(pdir, timeout_sec=10.0)
        summary.append(
            {
                "dir": pdir.name,
                "plugin_id": res.get("plugin_id"),
                "ok": res.get("ok"),
                "tree_sha256": res.get("tree_sha256"),
                "checks": len(res.get("checks") or []),
                "errors": res.get("errors") or [],
            }
        )
        status = "PASS" if res.get("ok") else "FAIL"
        print(f"[{status}] {res.get('plugin_id') or pdir.name}  tree_sha256={res.get('tree_sha256')}")
        for chk in res.get("checks") or []:
            print(f"    [{chk['status']}] {chk['name']}: {chk['detail']}")
        if not res.get("ok"):
            all_ok = False
            for err in res.get("errors") or []:
                print(f"    ERROR: {err}", file=sys.stderr)

    if "--json" in sys.argv:
        print(json.dumps({"ok": all_ok, "plugins": summary}, ensure_ascii=False, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
