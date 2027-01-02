# Grok Bot (`official/grok-bot` · v0.2.0)

[Core Repo (`JazzuLu/agent-offload`)](https://github.com/JazzuLu/agent-offload) | [Official Plugins](https://github.com/JazzuLu/agent-offload-plugins) | [Marketplace (EN)](https://agentoffload.dev/plugins/official-grok-bot/) | [插件市场 (中文)](https://agentoffload.dev/zh/plugins/official-grok-bot/)

Official Tier-2 (`stdio-rpc`) Personal Agent connector for **real Grok Bot (`sand` 24/7 cloud-computer teammates)** with independent weekly quota tracking (`GetSandUsageStatus`), built with **100% Python 3.10+ stdlib** and **zero scraping of official desktop app credentials**.

> **Product Boundary**: This plugin drives **Grok Bot** (cloud-computer teammates). It is intentionally separate from:
> - xAI Developer Responses API (`api.x.ai`, tracked in `#5` `grok-api`)
> - xAI native Grok Build CLI 1.x (`#6` `grok-build-cli`)
> - Cursor standalone `agent` / `cursor-agent` CLI (`#7` `cursor-agent-cli`)
> - Cursor → Grok Build Unified IDE / Cloud Coding Agents (`#8` `cursor-grok-build`)

## Three Supported Modes

Mode is selected automatically (`GROK_BOT_MODE=auto`) or forced via `GROK_BOT_MODE=cloud|gateway|webhook`:

### Mode A — Cloud `GrokBotService` (Default, Recommended)
- **Zero-scraping browser PKCE login**: Generates an isolated browser authorization link (`cursor.com/loginDeepControl`), polls `api2.cursor.sh/auth/poll`, and stores tokens strictly inside `AO_PLUGIN_DATA_DIR/credentials.json` (`0600`). Never touches macOS Keychain (`Grok Bot Safe Storage`), desktop SQLite DBs, or browser cookies.
- **Interactive CLI & Async Primitives**:
  ```bash
  python3 plugins/grok-bot/server.py login
  python3 plugins/grok-bot/server.py status
  python3 plugins/grok-bot/server.py bots
  python3 plugins/grok-bot/server.py send "写文章 2" --prompt "调研主题..." --json
  python3 plugins/grok-bot/server.py watch <run_id> --timeout 1800 [--notify-macos]
  python3 plugins/grok-bot/server.py transcript "写文章 2" --limit 5
  ```
- **Or seamless `needs_input` resume**: Dispatching a job when signed out returns `status: "needs_input"` (`kind: "auth_login"`) with the PKCE `action_url`; after signing in, run `offload.py resume <job_id> --confirmed`.
- **Capabilities**:
  - `plugin/handshake`: reports real Grok Bot weekly quota via `DashboardService/GetSandUsageStatus`.
  - `plugin/discover`: lists your cloud Grok Bots as `bot.<agentId>` targets alongside `default`.
  - `plugin/dispatch` & `plugin/resume`: wakes hibernated cloud sandbox (`EnsureSandBox`), sends idempotent `SendGrokBotUserMessage`, and streams `WatchGrokBotTranscripts` (`application/connect+json`) with a 25s keepalive thread and 90s silence watchdog.

### Mode B — `sand-host` HTTP Gateway
- `GROKBOT_GATEWAY_URL`: e.g. `http://your-host.tailnet.ts.net:1340` or `https://...`
- `SAND_GATEWAY_TOKEN`: Bearer token for the sand-host gateway.

### Mode C — Official Routine Webhook (or Callback Bridge)
- `GROK_BOT_WEBHOOK_URL`: `https://api2.cursor.sh/automations/webhook/...`
- `GROK_BOT_WEBHOOK_KEY`: `crsr_...` key.
- Optional synchronous callback bridge: `GROK_BOT_BRIDGE_URL` + `GROK_BOT_BRIDGE_KEY`.

## Environment Variables (`env_allowlist`)

- `GROK_BOT_MODE` (optional): `auto` (default) | `cloud` | `gateway` | `webhook`.
- `GROK_BOT_ACCESS_TOKEN` / `GROK_BOT_REFRESH_TOKEN` / `GROK_BOT_TEAM_ID` (optional): inject Cloud mode credentials directly via env.
- `GROK_BOT_DEFAULT_ID` (optional): pin the `default` target to a specific Bot UUID or name.
- `GROK_BOT_WAKE_SANDBOX=0` (optional): disable automatic `EnsureSandBox(wake=True)` before dispatch.
- `GROK_BOT_STALE_TIMEOUT_S` (optional): fallback silence watchdog threshold in seconds (default `90`, overridden by upstream `staleAfterMs`).
- `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` (optional): standard proxy routing for both JSON RPCs and Connect streams.

## Async Long-Task Workflow (Non-Blocking)
- `stdio-rpc` (`plugin/dispatch` / `plugin/resume`) strictly respects AO `plugin_rpc.py` timeouts (`60s` idle protected by a `25s` keepalive thread, `180s` total cap budgeted from dispatch entry with `18s` reserve, or instant `<5s` handoff via `wait_mode="submit_only"`), and **never sends unsolicited nudge messages**.
- For 3–15+ min cloud Bot tasks, submit with `server.py send` (`<5s`) and run `server.py watch <run_id>` in a non-blocking host background task: the host wakes automatically on exit `0` (`COMPLETED`) or `2` (`SUSPECT_STALL`), while `AO_PLUGIN_DATA_DIR/runs/<run_id>.status.json` provides zero-network live `activity_detail` inspection at any time.

## Install & Verify

```bash
# Recommended: install from the official registry (dual SHA-256 verified)
python3 ~/.local/share/agent-offload/scripts/offload.py plugin add official/grok-bot
python3 ~/.local/share/agent-offload/scripts/offload.py plugin doctor official/grok-bot

# Local contributor install & conformance check
python3 /path/to/agent-offload/scripts/offload.py plugin validate ./plugins/grok-bot --conformance
python3 /path/to/agent-offload/scripts/offload.py plugin add ./plugins/grok-bot --dev
```
