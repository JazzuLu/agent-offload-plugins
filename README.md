# agent-offload Official Plugins

> [!IMPORTANT]
> **Community plugins do not need to be submitted to this repository.**
> Keep your plugin in your own GitHub repository, validate it with `offload.py plugin validate <dir> --conformance`, and register an entry in [`JazzuLu/agent-offload`](https://github.com/JazzuLu/agent-offload) under `registry/plugins/community/` (or share it directly via `offload.py plugin add <local-dir>`).
> This monorepo holds only the **official** plugins maintained by the `agent-offload` maintainers.
>
> **社区插件无需提交到本仓库。** 请把你的插件留在你自己的 GitHub 仓库中，使用 `offload.py plugin validate <dir> --conformance` 自检后，向主仓 `registry/plugins/community/` 登记即可。本仓库仅收录由 `agent-offload` 维护者负责维护的官方（`official/*`）插件。

Official Tier-2 (`stdio-rpc`) and declarative plugins for [`agent-offload`](https://github.com/JazzuLu/agent-offload). Keeping official connectors outside the core repository preserves `agent-offload` core's zero-dependency, vendor-agnostic boundary while giving all official plugins unified CI, conformance verification, and deterministic release packaging.

## Official Plugins

| Plugin ID | Directory | Kind | Trust Tier | Quota Isolation | Summary |
|---|---|---|---|---|---|
| `official/magpie-bridge` | [`plugins/magpie-bridge`](plugins/magpie-bridge) | `connector` (`gateway-bridge`) | `external` | `shared_gateway` | Bridge local Magpie CLI tools, routing groups, and non-secret quota summaries without reading private auth files. |
| `official/grok-bot` | [`plugins/grok-bot`](plugins/grok-bot) | `connector` (`personal-agent`) | `external` | `independent_consumer` | Real Grok Bot (`sand` 24/7 cloud-computer teammates) via isolated browser PKCE Cloud RPC, `sand-host` HTTP Gateway, or Official Routine Webhooks with independent weekly quota reporting. |
| `official/gemini-app` | [`plugins/gemini-app`](plugins/gemini-app) | `connector` (`personal-agent`) | `external` | `independent_consumer` | Async Google Gemini Deep Research via the official Interactions API with background polling, citations, and `previous_interaction_id` resume. |
| `official/muse` | [`plugins/muse`](plugins/muse) | `connector` (`personal-agent`) | `external` | `independent_consumer` | Async research & agentic tasks via the official Meta Model API (`muse-spark` / `muse-wonder-1.0`) with `needs_input` auth and resume. |
| `official/pack-free-quota-personal-agents` | [`plugins/pack-free-quota-personal-agents`](plugins/pack-free-quota-personal-agents) | `pack` (`bundle`) | `external` | `independent_consumer` | Curated declarative series bundling all four official Personal Agent & bridge connectors. |
| `official/websearch` | [`plugins/websearch`](plugins/websearch) | `connector` (`gateway-bridge`) | `external` | `independent_consumer` | Pure-stdlib multi-provider web search (Tavily, Jina, Serper) for non-Magpie users with explicit env-key isolation. |
| `official/role-python-core` | [`plugins/role-python-core`](plugins/role-python-core) | `role` (`reviewer`) | `read` | `local` | Declarative specialist reviewer for Python 3.10+ stdlib idioms, resource safety, and cross-platform correctness. |
| `official/role-security-yagni` | [`plugins/role-security-yagni`](plugins/role-security-yagni) | `role` (`reviewer`) | `read` | `local` | Declarative specialist reviewer auditing trust boundaries, security invariants, and YAGNI scope discipline. |
| `official/role-dx-advocate` | [`plugins/role-dx-advocate`](plugins/role-dx-advocate) | `role` (`reviewer`) | `read` | `local` | Declarative specialist reviewer for CLI ergonomics, actionable error messages, and documentation parity. |
| `official/role-deep-research-desk` | [`plugins/role-deep-research-desk`](plugins/role-deep-research-desk) | `role` (`planner`) | `read` | `local` | Declarative specialist role for structured multi-source synthesis and `[VERIFIED]`/`[INFERRED]` citation verification. |

## Quick Start

```bash
# Clone the official plugins monorepo
git clone https://github.com/JazzuLu/agent-offload-plugins.git

# Validate any plugin offline with the agent-offload Conformance Suite
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./agent-offload-plugins/plugins/magpie-bridge --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./agent-offload-plugins/plugins/grok-bot --conformance

# Install locally (or --dev for live development)
python3 /path/to/agent-offload/scripts/offload.py plugin add ./agent-offload-plugins/plugins/magpie-bridge
python3 /path/to/agent-offload/scripts/offload.py plugin add ./agent-offload-plugins/plugins/grok-bot

# Check live health & credentials
python3 /path/to/agent-offload/scripts/offload.py plugin doctor
```

## Development & Verification

```bash
# Run plugin unit tests (100% Python 3.10+ stdlib, zero external dependencies)
python3 -m unittest discover -s tests -v

# Run full conformance validation across all plugins (requires AGENT_OFFLOAD_REPO or sibling ../agent-offload)
python3 scripts/validate_all.py

# Build deterministic release tarballs + SHA256SUMS + tree_sha256 pins
python3 scripts/package_plugins.py
```

## Security & Compliance Boundaries

- **Zero private auth scraping**: Official plugins never read third-party private credential files or scrape browser cookies (strictly aligned with `agent-offload`'s Anti-Roadmap).
- **Empty-env isolation**: All Tier-2 plugins execute under `plugin_rpc.py`'s empty-environment allowlist (`env={}`) and verify-on-exec `tree_sha256` pinning.
- **100% Python stdlib**: Official connectors run directly on Python 3.10+ across macOS, Linux, and Windows with no build step or third-party runtime packages.
