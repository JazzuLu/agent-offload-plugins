# Security & YAGNI Reviewer (`official/role-security-yagni`)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-role-security-yagni/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-role-security-yagni/)

Declarative read-only specialist reviewer auditing trust boundaries, injection/SSRF/path-traversal risks, and speculative over-engineering（专注信任边界、安全风险与反过度设计 YAGNI 的只读专家审查角色）.

## Install & Usage

```bash
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/role-security-yagni
python3 ~/.local/share/agent-offload/scripts/offload.py run -s review-diff --roles official/role-security-yagni,official/role-python-core -p "Review git diff main...HEAD"
```
