# `official/model-fingerprint`

Official default-optional diagnostic plugin for [`agent-offload`](https://github.com/JazzuLu/agent-offload) (Spec 06, Protocol v2.1).

## What It Does

Detects silent model swaps, quantization drift, suppressed reasoning, and intelligence degradation ("降智") without touching user API keys or polluting production routing scores:

1. **L1 · Self-Baseline JSD + API Side-Channels**: Single-token output distribution sampling with base-2 Jensen-Shannon Divergence (*arXiv:2607.10252* "One Token Is Enough") plus `served_model`, `tokens_in`, and `<think>` / `reasoning_tokens` inspection.
2. **L2 · Randomized-Seed Deterministic IQ Canary**: 6 freshly parameterized micro-probes generated per seed and scored deterministically on the local machine (zero LLM-as-judge).
3. **Group-Aware**: Multi-model route groups (`group:*`) are evaluated as `opaque_mixture` rather than raising false single-model swap alarms.

## Security Boundary

- **100% Python 3.10+ stdlib** (zero runtime dependencies).
- **Zero network / zero secrets**: AO Kernel executes all probes through your configured worker channels (`probe=true`) and passes only sanitized responses and usage metadata to `plugin/score_probe`.
- **Hot-pluggable & removable**: Installed by default (`default_install: true, removable: true`); toggle anytime with `offload.py plugin off/on official/model-fingerprint` or remove cleanly with `offload.py plugin rm official/model-fingerprint`.
