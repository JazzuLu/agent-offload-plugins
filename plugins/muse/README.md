# Muse Personal Agent (`official/muse` · v0.2.0)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-muse/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-muse/)

Official Tier-2 (`stdio-rpc`) Personal Agent connector for **real Meta Muse Personal Agent (Muse Secure VM)**, built with **100% Python 3.10+ stdlib** and **zero scraping of browser cookies or desktop credentials**.

> **Product Boundary**: This plugin drives **Meta Muse Personal Agent (`Muse Secure VM`)**. It is intentionally separate from:
> - Meta Model API (`api.meta.ai/v1/responses`, `MODEL_API_KEY`, tracked in `#15` `official/muse-api`)
> - Meta Muse Code CLI (`muse` / `muse exec` / `muse serve` / `@muse-code/sdk`, tracked in `#16` `official/muse-code-cli`)

## Three Supported Modes

Mode is selected automatically (`MUSE_MODE=auto`) or forced via `MUSE_MODE=link|gateway|webhook`:

### Mode A — Official Muse Link (`link`, Default, Recommended)
- **Zero-dependency Noise + WebSocket**: Implements `Noise_XX_25519_AESGCM_SHA256` (`X25519` + `AES-256-GCM` + `SHA-256` HKDF) and RFC 6455 WebSocket in 100% Python stdlib to connect directly to `wss://hatch.metaaivm.com/v1/noise?vm_id=<vm_id>` using your official Muse Gadget SDK token (`https://gadgets.muse.ai/settings/sdk-tokens`) and paired device credentials (`MUSE_NODE_ID`, `MUSE_SDK_TOKEN`, `MUSE_REFRESH_TOKEN`).
- **Credentials storage**: Saved strictly inside `AO_PLUGIN_DATA_DIR/credentials.json` (`0600` on POSIX), rotating `refresh_token` atomically on refresh.
- **Interactive CLI & Async Primitives**:
  ```bash
  python3 plugins/muse/server.py login --node-id <id> --sdk-token <mgst_...> --refresh-token <token>
  python3 plugins/muse/server.py status
  python3 plugins/muse/server.py vms
  python3 plugins/muse/server.py send default --prompt "Research topic..." --json
  python3 plugins/muse/server.py watch <run_id> --timeout 1800
  python3 plugins/muse/server.py transcript default --limit 5
  ```
- **Human-in-the-Loop Approval (`needs_input`)**: Sentinel / Muse approval pauses and unauthenticated states map cleanly to `needs_input` (`kind="approval"` or `kind="auth_login"`) with `checkpoint_token` so `offload.py resume <job_id>` can continue.

### Mode B — Local / Tailnet HTTP Gateway (`gateway`)
- `MUSE_GATEWAY_URL`: e.g. `http://127.0.0.1:8787` or `https://your-bridge.ts.net`
- `MUSE_GATEWAY_TOKEN`: Bearer token for your local `musegadget` / `MuseKnock` HTTP gateway.

### Mode C — Webhook / Callback Bridge (`webhook`)
- `MUSE_WEBHOOK_URL`: Public HTTPS webhook endpoint (or loopback HTTP for local tests).
- `MUSE_WEBHOOK_KEY`: Optional Bearer token.
- Optional synchronous callback bridge: `MUSE_BRIDGE_URL` + `MUSE_BRIDGE_KEY`.

## Async Long-Task Workflow (Non-Blocking)
- `stdio-rpc` (`plugin/dispatch` / `plugin/resume`) respects `plugin_rpc.py` timeouts (`60s` idle protected by a `25s` keepalive thread, `180s` total cap with `18s` reserve, or instant `<5s` handoff via `wait_mode="submit_only"`), and **never sends unsolicited nudge messages**.
- For long-running Muse Secure VM tasks, submit with `server.py send` and run `server.py watch <run_id>` in a background task; `AO_PLUGIN_DATA_DIR/runs/<run_id>.status.json` provides zero-network live status inspection.

## Install & Verify

```bash
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/muse
python3 ~/.local/share/agent-offload/scripts/offload.py plugin doctor official/muse

# Local contributor install & conformance check
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/muse --conformance
```
