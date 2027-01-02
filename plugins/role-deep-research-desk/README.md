# Deep Research Desk (`official/role-deep-research-desk`)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-role-deep-research-desk/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-role-deep-research-desk/)

Declarative read-only specialist role for structured multi-source synthesis, citation verification, and explicit `[VERIFIED]`/`[INFERRED]` evidence separation（专注多源结构化综合、引用核验与证据分层的只读深度调研角色）.

## Install & Usage

```bash
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/role-deep-research-desk
python3 ~/.local/share/agent-offload/scripts/offload.py run --role official/role-deep-research-desk -p "Synthesize findings with citations"
```
