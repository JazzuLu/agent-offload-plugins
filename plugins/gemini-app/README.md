# Gemini App Deep Research (`official/gemini-app`)

Official Tier-2 (`stdio-rpc`) personal-agent connector for [`agent-offload`](https://github.com/JazzuLu/agent-offload).

## What It Does

- Invokes Google's official **Gemini Interactions API** (`deep-research-pro-preview-12-2025` async background Deep Research agent and `gemini-2.5-flash` fast research) with 100% Python stdlib and zero cookie scraping.
- Streams `plugin/progress` updates during async polling, extracts source citations into Markdown briefs, and supports multi-turn follow-up via `previous_interaction_id`.
- Returns honest `needs_input(auth_login)` pointing to `https://aistudio.google.com/apikey` when `GEMINI_API_KEY` is absent or expired.

## Setup & Verify

```bash
export GEMINI_API_KEY="AIza..."

python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/gemini-app --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/gemini-app
python3 /path/to/agent-offload/scripts/offload.py plugin doctor official/gemini-app
```
