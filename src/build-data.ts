import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { IndexFile, IndexTotals } from "../packages/core/src/contract.ts";
import { SCANNER_VERSION } from "../packages/core/src/contract.ts";
import {
  buildIndexRow,
  buildServerDetailFile,
  placeLabel,
  rankRows,
} from "../packages/core/src/model.ts";
import type { BenchmarkReport, CorpusFile, CorpusServer } from "../packages/core/src/types.ts";

const SITE_URL = "https://foundermode.network/mcp-verified";

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? Math.round((sorted[mid - 1] + sorted[mid]) / 2)
    : Math.round(sorted[mid]);
}

function normalizeHost(h: string): string {
  return h.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}

function isUrlBlocked(url: string, blockedUrls: Set<string>, blockedHosts: Set<string>): boolean {
  if (blockedUrls.has(url)) return true;
  try {
    const parsed = new URL(url);
    const host = normalizeHost(parsed.hostname);
    if (blockedUrls.has(`${parsed.protocol}//${host}${parsed.pathname}`)) return true;
    if (blockedHosts.has(host)) return true;
    for (const bh of blockedHosts) {
      const cleanBh = normalizeHost(bh);
      if (cleanBh && (host === cleanBh || host.endsWith(`.${cleanBh}`))) return true;
    }
  } catch {
    return false;
  }
  return false;
}

async function fetchLatestBlocklist(): Promise<{
  blockedUrls: Set<string>;
  blockedHosts: Set<string>;
}> {
  const blockedUrls = new Set<string>();
  const blockedHosts = new Set<string>();
  const feedUrl = process.env.COMMUNITY_FEED_URL || "";
  const token = process.env.COMMUNITY_READ_TOKEN || "";
  const requireFeed = process.env.REQUIRE_COMMUNITY_FEED === "1";

  if (!feedUrl || !token) {
    if (requireFeed) {
      throw new Error(
        "REQUIRE_COMMUNITY_FEED=1 is set, but COMMUNITY_FEED_URL or COMMUNITY_READ_TOKEN is missing during pre-publish blocklist refresh.",
      );
    }
    return { blockedUrls, blockedHosts };
  }

  const res = await fetch(feedUrl, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    throw new Error(`Pre-publish blocklist refresh failed (${res.status})`);
  }
  const data = (await res.json()) as {
    ok?: boolean;
    blockedHosts?: unknown;
    blockedUrls?: unknown;
  };
  if (
    !data ||
    data.ok !== true ||
    !Array.isArray(data.blockedHosts) ||
    !Array.isArray(data.blockedUrls)
  ) {
    throw new Error(
      "Malformed community feed response during pre-publish blocklist refresh (missing ok/blockedHosts/blockedUrls)",
    );
  }
  for (const u of data.blockedUrls) {
    if (typeof u === "string") blockedUrls.add(u);
  }
  for (const h of data.blockedHosts) {
    if (typeof h === "string") blockedHosts.add(normalizeHost(h));
  }
  return { blockedUrls, blockedHosts };
}

function buildTotals(report: BenchmarkReport, rankedRows: ReturnType<typeof rankRows>): IndexTotals {
  const st = (k: string) => rankedRows.filter((r) => r.st === k).length;
  const scored = rankedRows.filter((r) => r.p !== null);
  const openRows = rankedRows.filter((r) => r.st === "open" && r.t !== null);

  const downCounts = new Map<string, number>();
  for (const r of rankedRows) {
    if (r.st === "down" && r.x) {
      downCounts.set(r.x, (downCounts.get(r.x) ?? 0) + 1);
    }
  }
  const downReasons = [...downCounts.entries()].sort((a, b) => b[1] - a[1]);

  const biggestDiff = [...report.results]
    .filter((r) => r.tools.accessible)
    .sort(
      (a, b) =>
        b.tools.estimatedFullTokens -
        b.tools.estimatedModelTokens -
        (a.tools.estimatedFullTokens - a.tools.estimatedModelTokens),
    )[0];

  const grades: IndexTotals["grades"] = {
    "A+": 0,
    A: 0,
    B: 0,
    C: 0,
    D: 0,
    F: 0,
  };
  for (const r of scored) {
    if (r.gr in grades) {
      grades[r.gr as keyof IndexTotals["grades"]]++;
    }
  }

  return {
    all: rankedRows.length,
    asked: rankedRows.length - st("local"),
    answered: scored.length,
    down: st("down"),
    pay: st("pay"),
    local: st("local"),
    newest: rankedRows.filter((r) => r.v === "2026-07-28").length,
    gate: st("ok") + st("detour") + st("no") + st("key"),
    ok: st("ok"),
    detour: st("detour"),
    no: st("no"),
    open: st("open"),
    key: st("key"),
    tools: openRows.reduce((n, r) => n + (r.k ?? 0), 0),
    midTokens: median(openRows.map((r) => r.t!).filter((n) => n !== null)),
    midMs: median(scored.map((r) => r.ms!).filter((n) => n !== null)),
    grades,
    downReasons,
    biggestFullPayload: biggestDiff
      ? {
          name: biggestDiff.slug === "foundermode" ? "Founder Mode" : biggestDiff.name,
          slug: biggestDiff.slug,
          estimatedFullTokens: biggestDiff.tools.estimatedFullTokens,
          estimatedModelTokens: biggestDiff.tools.estimatedModelTokens,
        }
      : null,
  };
}

function buildLlmsTxt(indexFile: IndexFile): string {
  const t = indexFile.totals;
  const top15 = indexFile.rows
    .filter((r) => r.p !== null)
    .slice(0, 15)
    .map(
      (r, i) =>
        `${i + 1}. ${r.n} (${r.u}) — Score ${r.p}/100 (${r.gr}), ${r.st}, fastest=${
          r.ms ?? "n/a"
        }ms${r.k !== null && r.t !== null ? `, ${r.k} tools / ~${r.t} model tok` : ""}`,
    )
    .join("\n");

  const worstBloat = indexFile.rows
    .filter((r) => r.t !== null && r.k !== null)
    .sort((a, b) => (b.t ?? 0) - (a.t ?? 0))
    .slice(0, 8)
    .map(
      (r) =>
        `- ${r.n} (${r.u}): ~${(r.t ?? 0).toLocaleString()} model tokens across ${r.k} tools`,
    )
    .join("\n");

  return `# MCP Verified — Live Executable MCP Server Leaderboard

> Deterministic live benchmark dataset built by FounderMode (${SITE_URL}).
> Package: @foundermode/mcp-verify v${indexFile.scannerVersion}
> Generation: ${indexFile.generationId}
> Last verified batch: ${indexFile.checkedAt} (measured from ${indexFile.place})

## Dataset Summary
- Total MCP servers indexed: ${t.all} (${t.asked} live remote HTTP/SSE + ${t.local} static stdio manifests)
- Scored remote servers: ${t.answered} (${t.open} open, ${t.ok} OAuth works, ${t.detour} OAuth detour, ${t.no} OAuth fails, ${t.key} API key)
- Total tools inspected: ${t.tools}
- Median model-facing context tokens: ~${t.midTokens ?? "n/a"} tokens
- Median fastest-of-3 latency from ${indexFile.place}: ${t.midMs ?? "n/a"}ms

## Top 15 Live Verified Remote MCP Servers
${top15}

## Highest Model-Facing Context-Window Token Bloat
${worstBloat}

## Key URLs
- Leaderboard: ${SITE_URL}
- Methodology: ${SITE_URL}/methodology
- Compact Leaderboard Index JSON: https://mcp-verified.pages.dev/data/index.json
- Per-Server Detail JSON: https://mcp-verified.pages.dev/data/servers/<slug>.json
`;
}

/**
 * Builds the strictly allowlisted, sanitized, non-indexed Cloudflare Pages payload in `dist-data/`:
 * - `/data/index.json` (compact index with `generationId` + `totals` + ranked `rows[]`)
 * - `/data/servers/<slug>.json` (strictly allowlisted, sanitized per-server detail)
 * - `/llms.txt` (generated strictly from allowlisted index rows)
 * - `/robots.txt` (`Disallow: /`), `/_redirects`, `/_headers` (`X-Robots-Tag: noindex`)
 * Raw `results.json` is intentionally NOT exported to Pages so untrusted scanner internals never leak.
 */
export async function buildDataPayload(
  root = process.cwd(),
  options: { refreshBlocklist?: boolean } = {},
): Promise<{
  generationId: string;
  serverCount: number;
  scoredCount: number;
  indexBytes: number;
}> {
  const resultsPath = join(root, "data", "results.json");
  const corpusPath = join(root, "data", "corpus.json");
  const outDir = join(root, "dist-data");

  const report = JSON.parse(readFileSync(resultsPath, "utf8")) as BenchmarkReport;
  const generationId =
    report.generationId || `gen_${report.generatedAt.replace(/[^0-9]/g, "").slice(0, 14)}`;
  report.generationId = generationId;

  const { blockedUrls, blockedHosts } = options.refreshBlocklist
    ? await fetchLatestBlocklist()
    : { blockedUrls: new Set<string>(), blockedHosts: new Set<string>() };

  const blockedResultIds = new Set<string>();
  const filteredResults = report.results.filter((r) => {
    if (isUrlBlocked(r.url, blockedUrls, blockedHosts)) {
      blockedResultIds.add(r.id);
      return false;
    }
    return true;
  });
  const filteredReport: BenchmarkReport = { ...report, results: filteredResults };

  // Also strip ANY newly blocked server IDs (both published AND unpublished!) from local community-sync.json before staging
  const syncPath = join(root, "data", "community-sync.json");
  const urlMapPath = join(root, "data", "community-url-map.json");
  const communityUrlMap: Record<string, string> = existsSync(urlMapPath)
    ? (JSON.parse(readFileSync(urlMapPath, "utf8")) as Record<string, string>)
    : {};
  if ((blockedUrls.size > 0 || blockedHosts.size > 0) && existsSync(syncPath)) {
    const syncPayload = JSON.parse(readFileSync(syncPath, "utf8")) as {
      generationId: string;
      generatedAt: string;
      outcomes: Array<{ id: string; previousStatus: string; outcome: string }>;
    };
    syncPayload.outcomes = (syncPayload.outcomes ?? []).filter((o) => {
      if (blockedResultIds.has(o.id)) return false;
      const mappedUrl = communityUrlMap[o.id];
      if (mappedUrl && isUrlBlocked(mappedUrl, blockedUrls, blockedHosts)) return false;
      return true;
    });
    writeFileSync(syncPath, JSON.stringify(syncPayload) + "\n", "utf8");
  }

  const corpusBySlug = new Map<string, CorpusServer>();
  if (existsSync(corpusPath)) {
    const corpus = JSON.parse(readFileSync(corpusPath, "utf8")) as CorpusFile;
    for (const s of corpus.servers) {
      corpusBySlug.set(s.slug, s);
    }
  }

  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(join(outDir, "data", "servers"), { recursive: true });

  const place = placeLabel(filteredReport.probeLocation);
  const rawRows = filteredResults.map((r) => buildIndexRow(r));
  const rankedRows = rankRows(rawRows);
  const rowBySlug = new Map(rankedRows.map((r) => [r.s, r]));
  const scoredTotal = rankedRows.filter((r) => r.p !== null).length;

  const indexFile: IndexFile = {
    schemaVersion: "2.1.0",
    generationId,
    checkedAt: filteredReport.generatedAt,
    scannerVersion: filteredReport.harnessVersion || SCANNER_VERSION,
    place,
    probeCountry: filteredReport.probeLocation?.country ?? null,
    totals: buildTotals(filteredReport, rankedRows),
    rows: rankedRows,
  };

  const indexJson = JSON.stringify(indexFile);
  writeFileSync(join(outDir, "data", "index.json"), indexJson, "utf8");

  for (const res of filteredResults) {
    const row = rowBySlug.get(res.slug);
    if (!row) continue;
    const detail = buildServerDetailFile({
      result: res,
      row,
      corpus: corpusBySlug.get(res.slug),
      generationId,
      scannerVersion: filteredReport.harnessVersion || SCANNER_VERSION,
      place,
      scoredTotal,
    });
    writeFileSync(
      join(outDir, "data", "servers", `${res.slug}.json`),
      JSON.stringify(detail),
      "utf8",
    );
  }

  writeFileSync(join(outDir, "llms.txt"), buildLlmsTxt(indexFile), "utf8");
  writeFileSync(join(outDir, "robots.txt"), "User-agent: *\nDisallow: /\n", "utf8");
  writeFileSync(join(outDir, "_redirects"), "/ https://foundermode.network/mcp-verified 301\n", "utf8");
  writeFileSync(
    join(outDir, "_headers"),
    `/*
  X-Robots-Tag: noindex, nofollow, noarchive

/data/*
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

  return {
    generationId,
    serverCount: rankedRows.length,
    scoredCount: scoredTotal,
    indexBytes: Buffer.byteLength(indexJson, "utf8"),
  };
}

if (import.meta.main) {
  const refreshBlocklist = process.argv.includes("--refresh-blocklist");
  const res = await buildDataPayload(process.cwd(), { refreshBlocklist });
  console.log(
    `Built allowlisted split payload in dist-data/: generationId=${res.generationId}, ${res.serverCount} servers (${res.scoredCount} scored), index.json=${(
      res.indexBytes / 1024
    ).toFixed(1)} KB, servers/*.json, llms.txt, robots.txt`,
  );
}
