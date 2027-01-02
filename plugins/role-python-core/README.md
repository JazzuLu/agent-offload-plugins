# Python Core Reviewer (`official/role-python-core`)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-role-python-core/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-role-python-core/)

Declarative read-only specialist reviewer enforcing Python 3.10+ stdlib idioms, zero-dependency boundaries, resource safety, and cross-platform correctness（专注 Python 3.10+ 标准库惯用法、零外部依赖纪律与跨平台正确性的只读专家审查角色）.

## Install & Usage

```bash
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/role-python-core
python3 ~/.local/share/agent-offload/scripts/offload.py run -s review-diff --roles official/role-python-core,official/role-security-yagni -p "Review git diff main...HEAD"
```
