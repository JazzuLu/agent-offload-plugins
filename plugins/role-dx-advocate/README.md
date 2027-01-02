# Developer Experience Advocate (`official/role-dx-advocate`)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-role-dx-advocate/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-role-dx-advocate/)

Declarative read-only specialist reviewer focused on CLI ergonomics, actionable error messages, documentation parity, and zero-surprise defaults（专注 CLI 易用性、可操作报错提示与文档一致性的只读专家审查角色）.

## Install & Usage

```bash
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/role-dx-advocate
python3 ~/.local/share/agent-offload/scripts/offload.py run -s review-diff --roles official/role-dx-advocate,official/role-python-core -p "Review git diff main...HEAD"
```
