# Magpie Bridge (`official/magpie-bridge`)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-magpie-bridge/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-magpie-bridge/)

Official Tier-2 (`stdio-rpc`) gateway bridge plugin for [`agent-offload`](https://github.com/JazzuLu/agent-offload)（本地 Magpie CLI 工具与路由组桥接插件）.

## What It Does

- Bridges locally installed `magpie` CLI tools (`web_search`, `web_fetch`, `get_config`, and installed Magpie plugin tools) into `agent-offload` under `trust_tier: external`.
- Exposes PII-redacted `quota` and routing-group `config` summaries without ever reading private Magpie credential files.
- Always reports `quota_isolation: "shared_gateway"` and `resolved_model_observable: false`, preserving `agent-offload`'s flagship-isolation and council diversity guardrails.

## Environment Variables (`env_allowlist`)

- `HOME` / `USERPROFILE` (standard user home lookup for locating local CLI).
- `MAGPIE_ADDR` (optional): Local Magpie address override.
- `MAGPIE_GATEWAY` (optional): Local Magpie gateway override.

## Install & Verify

```bash
# Recommended: install from the official registry (dual SHA-256 verified)
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/magpie-bridge
python3 ~/.local/share/agent-offload/scripts/offload.py plugin doctor official/magpie-bridge

# Local contributor install & conformance check
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/magpie-bridge --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/magpie-bridge --dev
```
