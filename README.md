# MCP Verified (`@foundermode/mcp-verify`)

**Live Executable MCP Server Compatibility, OAuth 2.1, Latency, Model-Facing Token Bloat & Security Leaderboard**

Built by [FounderMode](https://foundermode.network).

## Quick Start

```bash
# 1. Curate real public MCP corpus -> data/corpus.json
bun run curate

# 2. Run deterministic live verification batch -> data/results.json (schema v2.0.0)
bun run verify

# 3. Audit a single MCP server URL
npx @foundermode/mcp-verify verify-url https://api.foundermode.network/mcp

# 4. Build static leaderboard site -> dist/
bun run build-site

# 5. Run tests & typecheck
bun test && bun run typecheck
```

## Key Methodology Guarantees (v2.0.0)
- **Dual Token Measurement:** Reports BOTH *model-facing tokens* (`name`, `title`, `description`, `inputSchema`) and *full wire payload tokens* (including `outputSchema`). Context Efficiency is scored strictly on model-facing tokens (~3.6–4.0 chars/token BPE calibration).
- **Honest Single-Run Latency:** Measures 3 sequential requests over a reused TLS keep-alive connection to the pinned, validated IP (`fastestMs` / `medianMs` / `slowestMs`, labeled `fastest_of_3`) alongside the runner's country-only `probeLocation`. Sample 1 includes initial TCP/TLS setup; samples 2–3 reuse the warm connection so `fastestMs` reflects warm MCP round-trip time (matching persistent MCP clients).
- **Only Grade Live MCP Servers:** HTTP 402 paywalls (`payment_required`), no-answer timeouts/network errors (`timeout`, `network_error`), and non-MCP / HTTP 404/405/5xx endpoints (`http_error`, `non_mcp`) all receive `grade: "N/A"` rather than `F`. OAuth metadata fetches automatically retry on transient network errors so no-answer glitches never count as broken sign-in.
- **Latest MCP Spec Versions:** Probes `2026-07-28` (`server/discover`) first and falls back to `2025-11-25` (`initialize`), recording the exact version each server negotiates.
- **3-State OAuth Discovery:** Distinguishes `works`, `works_with_detour` (well-known fallback), and `broken` (404 header pointer or unreachable metadata).
- **FounderMode Check IDs (`FM-01..08`):** Deterministic checks inspired by the OWASP Top 10 for Agentic Applications and the MCP Authorization Specification.
- **Zero Untrusted Code Execution:** Never runs `npx` or `uvx` on third-party stdio packages.

## Automated Daily Hosting (Hard $0 — Cloudflare Pages)
The included [`.github/workflows/daily-verify.yml`](.github/workflows/daily-verify.yml) runs daily at `03:00 UTC` on public GitHub Actions (unlimited free minutes) and deploys `dist/` (`data/results.json`, `llms.txt`, `_headers`) to **Cloudflare Pages Free tier** (unlimited static bandwidth, no overage billing).

Configure on the repo:
- **Repository Secret `CLOUDFLARE_API_TOKEN`:** Scoped strictly to `Account → Cloudflare Pages: Edit` (no DNS, Workers, R2, or billing access)
- **Repository Secret `CLOUDFLARE_ACCOUNT_ID`:** Your Cloudflare account ID
- **Repository Variable `CF_PAGES_PROJECT`:** Target Cloudflare Pages project name (e.g. `mcp-verified`)

