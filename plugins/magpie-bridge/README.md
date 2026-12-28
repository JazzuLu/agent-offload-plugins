# Magpie Bridge (`official/magpie-bridge`)

Official Tier-2 (`stdio-rpc`) gateway bridge plugin for [`agent-offload`](https://github.com/JazzuLu/agent-offload).

## What It Does

- Bridges locally installed `magpie` CLI tools (`web_search`, `web_fetch`, `get_config`, and installed Magpie plugin tools) into `agent-offload` under `trust_tier: external`.
- Exposes PII-redacted `quota` and routing-group `config` summaries without ever reading private Magpie credential files.
- Always reports `quota_isolation: "shared_gateway"` and `resolved_model_observable: false`, preserving `agent-offload`'s flagship-isolation and council diversity guardrails.

## Install & Verify

```bash
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/magpie-bridge --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/magpie-bridge
python3 /path/to/agent-offload/scripts/offload.py plugin doctor official/magpie-bridge
```
