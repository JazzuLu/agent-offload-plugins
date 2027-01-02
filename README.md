# agent-offload Official Plugins

[![CI](https://github.com/JazzuLu/agent-offload-plugins/actions/workflows/ci.yml/badge.svg)](https://github.com/JazzuLu/agent-offload-plugins/actions/workflows/ci.yml)
![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(Python%203.10%2B%20stdlib)-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)
[![Release](https://img.shields.io/badge/release-v0.4.0-blue)](https://github.com/JazzuLu/agent-offload-plugins/releases)
[![Plugin Marketplace](https://img.shields.io/badge/marketplace-EN%20%7C%20%E4%B8%AD%E6%96%87-6366f1)](https://agentoffload.dev/plugins/)
[![Docs Portal](https://img.shields.io/badge/docs-agentoffload.dev-10b981)](https://agentoffload.dev/)

**[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload)** | **[Plugin Marketplace (EN)](https://agentoffload.dev/plugins/)** | **[插件市场 (中文)](https://agentoffload.dev/zh/plugins/)** | **[Plugin Architecture](https://agentoffload.dev/docs/plugins/)** | **[Authoring Guide](https://agentoffload.dev/docs/plugins/authoring/)**

> [!IMPORTANT]
> **Community plugins do not need to be submitted to this repository.**
> Keep your plugin in your own GitHub repository, validate it with `offload.py plugin validate <dir> --conformance`, and register an entry in [`JazzuLu/agent-offload`](https://github.com/JazzuLu/agent-offload) under [`registry/plugins/community/`](https://github.com/JazzuLu/agent-offload/tree/main/registry/plugins/community) (or see the [Authoring Guide](https://agentoffload.dev/docs/plugins/authoring/)).
> This monorepo holds only the **official (`official/*`)** plugins maintained by the `agent-offload` maintainers.
>
> **社区插件无需提交到本仓库。** 请把你的插件留在自己的 GitHub 仓库中，使用 `offload.py plugin validate <dir> --conformance` 自检后，向主仓 [`registry/plugins/community/`](https://github.com/JazzuLu/agent-offload/tree/main/registry/plugins/community) 提交登记即可（详见[插件开发指南](https://agentoffload.dev/zh/docs/plugins/authoring/)）。本仓库仅收录由维护者负责的官方（`official/*`）插件。

Official Tier-2 (`stdio-rpc`) and declarative plugins for [`agent-offload`](https://github.com/JazzuLu/agent-offload) (`v2.0+` / `v3.2+`). Keeping official connectors outside the core repository preserves `agent-offload` core's zero-dependency, vendor-agnostic micro-kernel boundary while giving all official plugins unified CI, conformance verification, and deterministic dual-SHA-256 release packaging.

## Official Plugins (11)

Browse interactive cards, trust disclosures, and GitHub Discussions ratings on the **[Public Plugin Marketplace](https://agentoffload.dev/plugins/)** ([中文市场](https://agentoffload.dev/zh/plugins/)):

| Plugin ID | Marketplace | Directory | Kind | Trust Tier | Quota Isolation | Summary |
| --- | --- | --- | --- | --- | --- | --- |
| `official/model-fingerprint` | [Details](https://agentoffload.dev/plugins/official-model-fingerprint/) | [`plugins/model-fingerprint`](plugins/model-fingerprint) | `diagnostic` (`fingerprint`, default optional) | `read` | `local` | Keyless, deterministic local model fingerprint & degradation oracle combining single-token JSD self-baseline drift, API side-channel checks, and randomized-seed IQ canaries. |
| `official/grok-bot` | [Details](https://agentoffload.dev/plugins/official-grok-bot/) | [`plugins/grok-bot`](plugins/grok-bot) | `connector` (`personal-agent`) | `external` | `independent_consumer` | Real Grok Bot (`sand` 24/7 cloud-computer teammates) via isolated browser PKCE Cloud RPC, `sand-host` HTTP Gateway, or Official Routine Webhooks with independent weekly quota reporting. |
| `official/gemini-app` | [Details](https://agentoffload.dev/plugins/official-gemini-app/) | [`plugins/gemini-app`](plugins/gemini-app) | `connector` (`personal-agent`) | `external` | `independent_consumer` | Async Google Gemini Deep Research via official Interactions API with background polling, citations & `previous_interaction_id` resume. |
| `official/muse` | [Details](https://agentoffload.dev/plugins/official-muse/) | [`plugins/muse`](plugins/muse) | `connector` (`personal-agent`) | `external` | `independent_consumer` | Async research & agentic tasks via official Meta Model API (`muse-spark` / `muse-wonder-1.0`) with `needs_input` auth & resume. |
| `official/websearch` | [Details](https://agentoffload.dev/plugins/official-websearch/) | [`plugins/websearch`](plugins/websearch) | `connector` (`gateway-bridge`) | `external` | `independent_consumer` | Pure-stdlib multi-provider web search (Tavily, Jina, Serper) for non-Magpie users with explicit env-key isolation. |
| `official/magpie-bridge` | [Details](https://agentoffload.dev/plugins/official-magpie-bridge/) | [`plugins/magpie-bridge`](plugins/magpie-bridge) | `connector` (`gateway-bridge`) | `external` | `shared_gateway` | Bridge local Magpie CLI tools, routing groups, and non-secret quota summaries without reading private auth files. |
| `official/pack-free-quota-personal-agents` | [Details](https://agentoffload.dev/plugins/official-pack-free-quota-personal-agents/) | [`plugins/pack-free-quota-personal-agents`](plugins/pack-free-quota-personal-agents) | `pack` (`bundle`) | `external` | `independent_consumer` | Curated declarative series bundling the 4 official Personal Agent & bridge connectors (`grok-bot`, `gemini-app`, `muse`, `magpie-bridge`). |
| `official/role-python-core` | [Details](https://agentoffload.dev/plugins/official-role-python-core/) | [`plugins/role-python-core`](plugins/role-python-core) | `role` (`reviewer`) | `read` | `local` | Declarative specialist reviewer for Python 3.10+ stdlib idioms, resource safety & cross-platform correctness. |
| `official/role-security-yagni` | [Details](https://agentoffload.dev/plugins/official-role-security-yagni/) | [`plugins/role-security-yagni`](plugins/role-security-yagni) | `role` (`reviewer`) | `read` | `local` | Declarative specialist reviewer auditing trust boundaries, security invariants & YAGNI scope discipline. |
| `official/role-dx-advocate` | [Details](https://agentoffload.dev/plugins/official-role-dx-advocate/) | [`plugins/role-dx-advocate`](plugins/role-dx-advocate) | `role` (`reviewer`) | `read` | `local` | Declarative specialist reviewer for CLI ergonomics, actionable error messages & documentation parity. |
| `official/role-deep-research-desk` | [Details](https://agentoffload.dev/plugins/official-role-deep-research-desk/) | [`plugins/role-deep-research-desk`](plugins/role-deep-research-desk) | `role` (`planner`) | `read` | `local` | Declarative specialist role for structured multi-source synthesis & `[VERIFIED]`/`[INFERRED]` citation verification. |

## Quick Start

### For End Users — Install from the Official Registry (Recommended)

Requires [`agent-offload`](https://github.com/JazzuLu/agent-offload) installed locally (e.g. `~/.local/share/agent-offload`):

```bash
# Search and install any official plugin by canonical ID (dual SHA-256 verified)
python3 ~/.local/share/agent-offload/scripts/offload.py plugin search grok
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/grok-bot
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/role-python-core

# Check live runtime health, SHA-256 pins & credentials
python3 ~/.local/share/agent-offload/scripts/offload.py plugin doctor

# Run an async Personal Agent research task (resume needs_input checkpoints in TTY)
python3 ~/.local/share/agent-offload/scripts/offload.py start -b plugin:official/grok-bot -s research --allow-external -p "Summarize recent MCP spec updates" --json
python3 ~/.local/share/agent-offload/scripts/offload.py resume <job_id> --confirmed

# Compose a multi-role review committee (shared max_rounds=2 cap)
python3 ~/.local/share/agent-offload/scripts/offload.py run -s review-diff --roles official/role-security-yagni,official/role-python-core -p "Review git diff main...HEAD"
```

### For Contributors — Local Development & Conformance Testing

```bash
# Clone the official plugins monorepo
git clone https://github.com/JazzuLu/agent-offload-plugins.git
cd agent-offload-plugins

# Validate any plugin offline + live Tier-2 RPC & canary-secret leak suite
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/grok-bot --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/websearch --conformance

# Install locally in --dev mode for rapid iteration
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/grok-bot --dev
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

- **Zero private auth scraping**: Official plugins never read third-party private credential files or scrape browser cookies (strictly aligned with [`agent-offload`'s Anti-Roadmap](https://github.com/JazzuLu/agent-offload/blob/main/ROADMAP.md#anti-roadmap-explicit-non-goals)).
- **Empty-env isolation & SHA-256 pinning**: All Tier-2 plugins execute as ephemeral per-turn subprocesses under `plugin_rpc.py`'s empty-environment allowlist (`env={}`) and verify-on-exec `tree_sha256` pinning (not a VM/seccomp sandbox).
- **100% Python stdlib**: Official connectors run directly on Python 3.10+ across macOS, Linux, and Windows with no build step or third-party runtime packages.

## Related Links

- Core Engine & CLI: [`JazzuLu/agent-offload`](https://github.com/JazzuLu/agent-offload)
- Bilingual Documentation Portal: [`agentoffload.dev`](https://agentoffload.dev/) · [`agentoffload.dev/zh/`](https://agentoffload.dev/zh/)
- Public Plugin Marketplace: [`agentoffload.dev/plugins/`](https://agentoffload.dev/plugins/) · [`agentoffload.dev/zh/plugins/`](https://agentoffload.dev/zh/plugins/)
- Plugin Authoring & Conformance Guide: [`agentoffload.dev/docs/plugins/authoring/`](https://agentoffload.dev/docs/plugins/authoring/)
