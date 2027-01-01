# `official/grok-bot` (v0.2.0)

Tier-2 (`stdio-rpc`) Personal Agent connector for **real Grok Bot (`sand` 24/7 cloud-computer teammates)** with independent weekly quota tracking (`GetSandUsageStatus`), built with **100% Python 3.10+ stdlib** and **zero scraping of official desktop app credentials**.

> **Product Boundary**: This plugin drives **Grok Bot** (cloud-computer teammates). It is intentionally separate from:
> - xAI Developer Responses API (`api.x.ai`, tracked in `#5` `grok-api`)
> - xAI native Grok Build CLI 1.x (`#6` `grok-build-cli`)
> - Cursor standalone `agent` / `cursor-agent` CLI (`#7` `cursor-agent-cli`)
> - Cursor → Grok Build Unified IDE / Cloud Coding Agents (`#8` `cursor-grok-build`)

## Three Supported Modes

Mode is selected automatically (`GROK_BOT_MODE=auto`) or forced via `GROK_BOT_MODE=cloud|gateway|webhook`:

### Mode A — Cloud `GrokBotService` (Default, Recommended)
- **Zero-scraping browser PKCE login**: Generates an isolated browser authorization link (`cursor.com/loginDeepControl`), polls `api2.cursor.sh/auth/poll`, and stores tokens strictly inside `AO_PLUGIN_DATA_DIR/credentials.json` (`0600`). Never touches macOS Keychain (`Grok Bot Safe Storage`), desktop SQLite DBs, or browser cookies.
- **Interactive CLI login**:
  ```bash
  python3 plugins/grok-bot/server.py login
  python3 plugins/grok-bot/server.py status
  python3 plugins/grok-bot/server.py bots
  python3 plugins/grok-bot/server.py transcript <bot_id_or_name> --limit 5
  ```
- **Or seamless `needs_input` resume**: Dispatching a job when signed out returns `status: "needs_input"` (`kind: "auth_login"`) with the PKCE `action_url`; after signing in, run `offload.py resume <job_id> --confirmed`.
- **Capabilities**:
  - `plugin/handshake`: reports real Grok Bot weekly quota via `DashboardService/GetSandUsageStatus`.
  - `plugin/discover`: lists your cloud Grok Bots as `bot.<agentId>` targets alongside `default`.
  - `plugin/dispatch` & `plugin/resume`: wakes hibernated cloud sandbox (`EnsureSandBox`), sends idempotent `SendGrokBotUserMessage`, and streams `WatchGrokBotTranscripts` (`application/connect+json`) as live `plugin/progress` heartbeats.

### Mode B — `sand-host` HTTP Gateway
Set both env vars to talk directly to a running Grok Bot host gateway (local or over Tailscale):
- `GROKBOT_GATEWAY_URL` (e.g. `http://your-host.tailnet.ts.net:1340` or `https://...`)
- `SAND_GATEWAY_TOKEN`

### Mode C — Official Routine Webhook (or Callback Bridge)
- `GROK_BOT_WEBHOOK_URL` (`https://api2.cursor.sh/automations/webhook/...`)
- `GROK_BOT_WEBHOOK_KEY` (`crsr_...`)
- Optional synchronous callback bridge: `GROK_BOT_BRIDGE_URL` + `GROK_BOT_BRIDGE_KEY`

## Optional Environment Variables

- `GROK_BOT_ACCESS_TOKEN` / `GROK_BOT_REFRESH_TOKEN` / `GROK_BOT_TEAM_ID`: inject Cloud mode credentials directly via env.
- `GROK_BOT_DEFAULT_ID`: pin the `default` target to a specific Bot UUID or name.
- `GROK_BOT_WAKE_SANDBOX=0`: disable automatic `EnsureSandBox(wake=True)` before dispatch.
- `GROK_BOT_WATCH_TIMEOUT_S`: max stream wait budget in seconds (default `600`, max `900`) with automatic cursor reconnect.
- `GROK_BOT_PROBE_INTERVALS_S`: comma-separated staged status-probe thresholds in seconds (default `180,300,600` = 3m / 5m / 10m), emitting live `activity.detail` progress via `ListGrokBotAgentStatuses`.
- `GROK_BOT_AUTO_NUDGE=1`: opt-in single gentle status check if a probe sees the Bot is completely idle (not running and no subagents) with no reply yet; never interrupts a busy Bot.
- `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`: standard proxy routing for both JSON RPCs and Connect streams.
