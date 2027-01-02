# Multi-Engine Web Search (`official/websearch`)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-websearch/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-websearch/)

Pure Python 3.10+ stdlib Tier-2 (`stdio-rpc`) multi-engine web search connector for [`agent-offload`](https://github.com/JazzuLu/agent-offload) users without Magpie（纯标准库多引擎联网搜索连接器：Tavily / Jina / Serper）.

## Supported Providers & Environment Variables (`env_allowlist`)

Set at least one explicit provider API key:

- `TAVILY_API_KEY` (provider `tavily`, or default when set)
- `JINA_API_KEY` (provider `jina`)
- `SERPER_API_KEY` (provider `serper`)
- `WEBSEARCH_PROVIDER` (optional): Default provider (`tavily` | `jina` | `serper`) when multiple keys are configured. Provider selection at dispatch time can also be passed via RPC `params["target"]` (`tavily` | `jina` | `serper`).
- `TAVILY_API_BASE` / `JINA_API_BASE` / `SERPER_API_BASE` (optional): Custom provider endpoint overrides.

## Security Guarantees

- Runs under `plugin_rpc.py` empty-environment allowlist (`env={}`) and verify-on-exec `tree_sha256`.
- Refuses HTTP redirects (`_NoRedirectHandler`) so API keys are never leaked cross-origin.
- Returns `needs_input(kind="auth_login")` when no matching API key is present.

## Install & Verify

```bash
export TAVILY_API_KEY="tvly-..."

# Recommended: install from the official registry (dual SHA-256 verified)
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/websearch
python3 ~/.local/share/agent-offload/scripts/offload.py plugin doctor official/websearch

# Local contributor install & conformance check
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/websearch --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/websearch --dev
```
