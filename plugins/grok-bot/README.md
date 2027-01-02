# Grok Bot Deep Research (`official/grok-bot`)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-grok-bot/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-grok-bot/)

Official Tier-2 (`stdio-rpc`) personal-agent connector for [`agent-offload`](https://github.com/JazzuLu/agent-offload)（官方 xAI Responses API 异步网页与 X 深度调研连接器）.

## What It Does

- Dispatches async web and X/Twitter deep research via the official xAI Responses API (`web_search` + `x_search`), with zero cookie scraping and zero third-party dependencies.
- Returns structured citations and clean Markdown briefs wrapped by `agent-offload`'s prompt-injection-resistant `handoff_capsule`.
- Supports `needs_input(auth_login)` when `XAI_API_KEY` is missing or expired, and multi-turn `plugin/resume` via `previous_response_id`.

## Environment Variables (`env_allowlist`)

- `XAI_API_KEY` (required): Official xAI API key.
- `GROK_BOT_API_BASE` (optional): Custom xAI API base URL override.
- `GROK_BOT_MODEL` (optional): Default Grok model override.

## Install & Usage

```bash
export XAI_API_KEY="xai-..."

# Recommended: install from the official registry (dual SHA-256 verified)
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/grok-bot
python3 ~/.local/share/agent-offload/scripts/offload.py plugin doctor official/grok-bot

# Dispatch async research & resume any needs_input checkpoint in TTY
python3 ~/.local/share/agent-offload/scripts/offload.py start -b plugin:official/grok-bot -s research --allow-external -p "Research recent MCP updates on web & X" --json
python3 ~/.local/share/agent-offload/scripts/offload.py resume <job_id> --confirmed

# Local contributor install & conformance check
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/grok-bot --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/grok-bot --dev
```
