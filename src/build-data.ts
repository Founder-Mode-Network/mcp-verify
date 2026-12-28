import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { BenchmarkReport } from "./types.ts";

const SITE_URL = "https://foundermode.network/mcp-verified";

function buildLlmsTxt(report: BenchmarkReport): string {
  const s = report.summary;
  const top15 = report.results
    .filter((r) => r.status !== "static_manifest")
    .slice(0, 15)
    .map(
      (r, i) =>
        `${i + 1}. ${r.name} (${r.url}) — Score ${r.score.total}/100 (${r.score.grade}), ${r.status}, fastest=${r.latency.fastestMs ?? "n/a"}ms${r.tools.accessible ? `, ${r.tools.toolCount} tools / ~${r.tools.estimatedModelTokens} model tok (~${r.tools.estimatedFullTokens} full)` : ""}`,
    )
    .join("\n");

  const worstBloat = report.results
    .filter((r) => r.tools.accessible)
    .sort((a, b) => b.tools.estimatedModelTokens - a.tools.estimatedModelTokens)
    .slice(0, 8)
    .map(
      (r) =>
        `- ${r.name} (${r.url}): ~${r.tools.estimatedModelTokens.toLocaleString()} model tokens (~${r.tools.estimatedFullTokens.toLocaleString()} full payload) across ${r.tools.toolCount} tools`,
    )
    .join("\n");

  return `# MCP Verified — Live Executable MCP Server Leaderboard

> Deterministic live benchmark dataset built by FounderMode (${SITE_URL}).
> Package: @foundermode/mcp-verify v${report.harnessVersion}
> Last verified batch: ${report.generatedAt} (measured from ${report.probeLocation.label})

## Dataset Summary
- Total MCP servers indexed: ${s.totalServers} (${s.remoteProbed} live remote HTTP/SSE + ${s.staticManifestCount} static stdio manifests)
- Reachable & verified remote servers: ${s.reachableRemote} (${s.verifiedOpen} open with tools/list inspected, ${s.verifiedOAuth} OAuth 2.1, ${s.authBroken} broken OAuth, ${s.verifiedApiKey} API key)
- OAuth 2.1 3-state discovery: ${s.oauthWorksCount} works directly, ${s.oauthDetourCount} works with well-known detour, ${s.oauthBrokenCount} broken
- Total tools inspected: ${s.totalToolsInspected} across ${s.toolsInspectedServers} open servers
- Model-facing context tokens (name, description, inputSchema): median ~${s.medianModelContextTokens ?? "n/a"} tokens (max ~${s.maxModelContextTokens ?? "n/a"})
- Full tools/list wire payload (incl. outputSchema): median ~${s.medianFullPayloadTokens ?? "n/a"} tokens (max ~${s.maxFullPayloadTokens ?? "n/a"})
- Median fastest-of-3 latency from ${report.probeLocation.label}: ${s.medianFastestMs ?? "n/a"}ms
- FM-01..08 security findings (inspired by OWASP Agentic Top 10): ${s.securityCriticalFindings} critical, ${s.securityHighFindings} high, ${s.securityMediumFindings} medium, ${s.securityLowFindings} low

## Top 15 Live Verified Remote MCP Servers
${top15}

## Highest Model-Facing Context-Window Token Bloat
${worstBloat}

## Key URLs
- Leaderboard: ${SITE_URL}
- Methodology: ${SITE_URL}/methodology
- Raw Deterministic JSON Dataset: https://mcp-verified.pages.dev/data/results.json
`;
}

/**
 * Builds a strict data-only Cloudflare Pages payload in `dist-data/`:
 * - NO HTML pages, NO sitemap.xml — never competes with foundermode.network SEO
 * - `robots.txt` disallows all crawlers + `X-Robots-Tag: noindex, nofollow` on every path
 * - Serves only `/data/results.json` and `/llms.txt` with CORS + edge caching for FounderMode's UI
 */
function main() {
  const root = process.cwd();
  const resultsPath = join(root, "data", "results.json");
  const outDir = join(root, "dist-data");
  const report = JSON.parse(readFileSync(resultsPath, "utf8")) as BenchmarkReport;

  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(join(outDir, "data"), { recursive: true });

  copyFileSync(resultsPath, join(outDir, "data", "results.json"));
  writeFileSync(join(outDir, "llms.txt"), buildLlmsTxt(report), "utf8");
  writeFileSync(join(outDir, "robots.txt"), "User-agent: *\nDisallow: /\n", "utf8");
  writeFileSync(join(outDir, "_redirects"), "/ https://foundermode.network/mcp 302\n", "utf8");
  writeFileSync(
    join(outDir, "_headers"),
    `/*
  X-Robots-Tag: noindex, nofollow, noarchive

/data/results.json
  Access-Control-Allow-Origin: *
  Cache-Control: public, max-age=300, stale-while-revalidate=3600
  Content-Type: application/json; charset=utf-8

/llms.txt
  Access-Control-Allow-Origin: *
  Cache-Control: public, max-age=300, stale-while-revalidate=3600
  Content-Type: text/plain; charset=utf-8
`,
    "utf8",
  );

  console.log(
    `Built data-only non-indexed payload in ${outDir}: data/results.json, llms.txt, robots.txt (Disallow: /), _headers (X-Robots-Tag: noindex)`,
  );
}

main();
