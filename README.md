# MCP Verified (`@foundermode/mcp-verify`)

Deterministic MCP server verification harness, split dataset builder, and live check Worker API.

- **Package / harness version:** `2.1.0`
- **Published dataset schema:** `2.1.0`
- **Built by:** [FounderMode](https://foundermode.network) ([leaderboard](https://foundermode.network/mcp-verified))

## Layout

- `packages/core/src/` — shared prober, tool analyzer, scoring rubric, URL policy, PSL classifier, and contract/view-model builders.
- `src/` — Bun CLI (`cli.ts`), corpus curator (`curate.ts`), pinned-IP SSRF-safe HTTP client (`safe-http.ts`), and split Pages payload builder (`build-data.ts`).
- `worker/` — Cloudflare Worker API (`/healthz`, `/v1/check`, `/v1/submit`, `/internal/*`) backed by D1 (`worker/migrations/0001_init.sql`).
- `tests/` — Bun test suite covering core, analyzer, scoring, prober, `build-data`, and the Worker (against real SQLite with `0001_init.sql`).

## Commands

Install dependencies:

```bash
bun install --frozen-lockfile
```

Local checks (same checks run in `.github/workflows/ci.yml`):

```bash
bun run typecheck
bun run lint
bun run check:unused
bun run test
bun run build-data
```

Worker checks (requires Node `^22.19.0 || ^24.11.0 || >=26.0.0`, no Cloudflare login or secrets needed):

```bash
cd worker && npm ci && npm run check
```

Audit a single MCP server URL:

```bash
bun run verify-url https://api.foundermode.network/mcp
```

Dataset pipeline commands:

```bash
# Curate public MCP corpus -> data/corpus.json
bun run curate

# Run live verification batch -> data/results.json (schema v2.1.0)
bun run verify

# Build sanitized split Pages output -> dist-data/
# Produces data/index.json, data/servers/<slug>.json, llms.txt, robots.txt, _redirects, _headers
bun run build-data

# Stage opaque community sync outcomes from data/community-sync.json (produced by `bun run verify`) in Worker D1
# Requires COMMUNITY_FEED_URL or COMMUNITY_STAGE_URL + COMMUNITY_READ_TOKEN
bun run stage-sync

# Confirm live Pages generationId and commit staged D1 sync (requires COMMUNITY_SYNC_URL + COMMUNITY_SYNC_TOKEN)
bun run sync-community
```

## Methodology (v2.1.0)

- **Dual token measurement:** Reports model-facing tokens (`name`, `title`, `description`, `inputSchema`) separately from full wire payload tokens (including `outputSchema`). Context efficiency is scored on model-facing tokens.
- **Latency:** Measures 3 sequential requests (`fastest_of_3`) over a reused keep-alive connection to a pinned, validated IP in daily runs (2 samples in live Worker checks), alongside country-only `probeLocation`.
- **Protocol negotiation:** Probes `2026-07-28` (`server/discover`) first, then steps down through `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05` (`initialize`).
- **OAuth 2.1 / RFC 9728 discovery:** Distinguishes `works`, `works_with_detour` (well-known fallback), `broken`, `api_key`, and `not_required`.
- **Ungraded states:** HTTP 402 (`payment_required`), timeouts/network errors (`timeout`, `network_error`), non-MCP or HTTP error responses (`non_mcp`, `http_error`), `static_manifest` stdio entries, and partial live checks (`completeness: "partial"`, when live Worker budgets stop inspection early) receive `grade: "N/A"`.
- **Security checks (`FM-01..08`):** Deterministic checks on tool metadata, annotations, OAuth discovery, and transport hygiene. Never executes untrusted third-party stdio packages.

## Daily Workflow

[`.github/workflows/daily-verify.yml`](.github/workflows/daily-verify.yml) runs daily at `03:00 UTC` (and on `workflow_dispatch`) in three jobs:

1. **`reconcile`** — checks the live Pages `data/index.json` and commits any previously unacknowledged generation (`bun run sync-community -- --reconcile-live`).
2. **`probe`** — runs `typecheck` and `test`, probes curated and eligible community servers (`bun run verify --concurrency=16 --retry-delay=60`), refreshes the opt-out blocklist and builds `dist-data/` (`bun run build-data -- --refresh-blocklist`), stages opaque outcomes via `bun run stage-sync`, and uploads only sanitized `dist-data/` (raw `data/results.json` is never published).
3. **`publish`** — deploys `dist-data/` to Cloudflare Pages, verifies the live `generationId`, and commits the staged D1 sync via `bun run sync-community`.

Repository configuration used by `daily-verify.yml`:

- **Secrets:** `CLOUDFLARE_API_TOKEN` (Cloudflare Pages Edit), `CLOUDFLARE_ACCOUNT_ID`, `COMMUNITY_READ_TOKEN`, `COMMUNITY_SYNC_TOKEN`.
- **Variables:** `CF_PAGES_PROJECT`, `COMMUNITY_FEED_URL`, `COMMUNITY_SYNC_URL`.
