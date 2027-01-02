# Gemini App Deep Research (`official/gemini-app`)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-gemini-app/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-gemini-app/)

Official Tier-2 (`stdio-rpc`) personal-agent connector for [`agent-offload`](https://github.com/JazzuLu/agent-offload)（官方 Gemini Interactions API 异步深度研究连接器）.

## What It Does

- Invokes Google's official **Gemini Interactions API** (`deep-research-pro-preview-12-2025` async background Deep Research agent and `gemini-2.5-flash` fast research) with 100% Python stdlib and zero cookie scraping.
- Streams `plugin/progress` updates during async polling, extracts source citations into Markdown briefs, and supports multi-turn follow-up via `previous_interaction_id`.
- Returns honest `needs_input(auth_login)` pointing to `https://aistudio.google.com/apikey` when `GEMINI_API_KEY` is absent or expired.

## Environment Variables (`env_allowlist`)

- `GEMINI_API_KEY` (required): Google AI Studio API key.
- `GEMINI_APP_API_BASE` (optional): Custom Interactions API base URL override.
- `GEMINI_APP_AGENT` (optional): Default Gemini agent/model override.

## Install & Usage

```bash
export GEMINI_API_KEY="AIza..."

# Recommended: install from the official registry (dual SHA-256 verified)
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/gemini-app
python3 ~/.local/share/agent-offload/scripts/offload.py plugin doctor official/gemini-app

# Dispatch async research & resume any needs_input checkpoint in TTY
python3 ~/.local/share/agent-offload/scripts/offload.py start -b plugin:official/gemini-app -s research --allow-external -p "Deep research topic" --json
python3 ~/.local/share/agent-offload/scripts/offload.py resume <job_id> --confirmed

# Local contributor install & conformance check
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/gemini-app --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/gemini-app --dev
```
