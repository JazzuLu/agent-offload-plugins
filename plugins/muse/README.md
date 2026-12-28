# Muse Personal Agent (`official/muse`)

Official Tier-2 (`stdio-rpc`) personal-agent connector for [`agent-offload`](https://github.com/JazzuLu/agent-offload).

## What It Does

- Calls the official **Meta Model API** (`/v1/responses` with `muse-spark` and `muse-wonder-1.0`) using 100% Python stdlib and zero cookie scraping.
- Supports `needs_input(auth_login)` pointing to `https://dev.meta.ai/` when `MODEL_API_KEY` is absent or expired, and multi-turn `plugin/resume` via `previous_response_id`.

## Setup & Verify

```bash
export MODEL_API_KEY="meta-..."

python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/muse --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/muse
python3 /path/to/agent-offload/scripts/offload.py plugin doctor official/muse
```
