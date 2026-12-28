# official/websearch

Pure Python 3.10+ stdlib Tier-2 (`stdio-rpc`) multi-engine web search connector for `agent-offload` users without Magpie.

## Supported Providers & Environment Variables

Set any one of the following explicit API keys:

- `TAVILY_API_KEY` (`--target tavily` or `default`)
- `JINA_API_KEY` (`--target jina`)
- `SERPER_API_KEY` (`--target serper`)
- Optional: `WEBSEARCH_PROVIDER` (`tavily` | `jina` | `serper`) to pick the preferred default provider when multiple keys are set.

## Security Guarantees

- Runs under `plugin_rpc.py` empty-environment allowlist (`env={}`).
- Refuses HTTP redirects (`_NoRedirectHandler`) so API keys are never leaked cross-origin.
- Returns `needs_input(kind="auth_login")` when no matching API key is present.
