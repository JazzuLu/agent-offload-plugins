# Muse Personal Agent (`official/muse`)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-muse/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-muse/)

Official Tier-2 (`stdio-rpc`) personal-agent connector for [`agent-offload`](https://github.com/JazzuLu/agent-offload)（官方 Meta Model API 个人助手异步连接器）.

## What It Does

- Calls the official **Meta Model API** (`/v1/responses` with `muse-spark` and `muse-wonder-1.0`) using 100% Python stdlib and zero cookie scraping.
- Supports `needs_input(auth_login)` pointing to `https://dev.meta.ai/` when `MODEL_API_KEY` is absent or expired, and multi-turn `plugin/resume` via `previous_response_id`.

## Environment Variables (`env_allowlist`)

- `MODEL_API_KEY` (required): Official Meta Model API key.
- `MUSE_API_BASE` (optional): Custom Meta Model API base URL override.
- `MUSE_MODEL` (optional): Default Muse model override (`muse-spark` / `muse-wonder-1.0`).

## Install & Usage

```bash
export MODEL_API_KEY="..."

# Recommended: install from the official registry (dual SHA-256 verified)
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/muse
python3 ~/.local/share/agent-offload/scripts/offload.py plugin doctor official/muse

# Dispatch async research & resume any needs_input checkpoint in TTY
python3 ~/.local/share/agent-offload/scripts/offload.py start -b plugin:official/muse -s research --allow-external -p "Research topic" --json
python3 ~/.local/share/agent-offload/scripts/offload.py resume <job_id> --confirmed

# Local contributor install & conformance check
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/muse --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/muse --dev
```
