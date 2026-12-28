# Grok Bot Deep Research (`official/grok-bot`)

Official Tier-2 (`stdio-rpc`) personal-agent connector for [`agent-offload`](https://github.com/JazzuLu/agent-offload).

## What It Does

- Dispatches async web and X/Twitter deep research via the official xAI Responses API (`web_search` + `x_search`), with zero cookie scraping and zero third-party dependencies.
- Returns structured citations and clean Markdown briefs wrapped by `agent-offload`'s prompt-injection-resistant `handoff_capsule`.
- Supports `needs_input(auth_login)` when `XAI_API_KEY` is missing or expired, and multi-turn `plugin/resume` via `previous_response_id`.

## Setup & Verify

```bash
export XAI_API_KEY="xai-..."

python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/grok-bot --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/grok-bot
python3 /path/to/agent-offload/scripts/offload.py plugin doctor official/grok-bot
```
