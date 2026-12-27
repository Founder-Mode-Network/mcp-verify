#!/usr/bin/env bun
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { normalizeCategoryGroup } from "./categories.ts";
import { probeServer } from "./probe.ts";
import type {
  BenchmarkReport,
  CorpusFile,
  CorpusServer,
  ProbeLocation,
  VerificationResult,
} from "./types.ts";

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? Math.round((sorted[mid - 1] + sorted[mid]) / 2)
    : Math.round(sorted[mid]);
}

async function detectProbeLocation(): Promise<ProbeLocation> {
  try {
    const res = await fetch("https://1.1.1.1/cdn-cgi/trace", {
      signal: AbortSignal.timeout(4000),
    });
    if (res.ok) {
      const txt = await res.text();
      const loc = txt.match(/^loc=([A-Z]{2})/m)?.[1] ?? null;
      if (loc) {
        // Country only (no colo) to avoid revealing runner city/edge location
        return { colo: null, country: loc, label: loc };
      }
    }
  } catch {
    // fallback
  }
  return { colo: null, country: null, label: "Unknown" };
}

function summarizeResults(results: VerificationResult[]): BenchmarkReport["summary"] {
  const remote = results.filter((r) => r.status !== "static_manifest");
  const staticCount = results.length - remote.length;

  const verifiedOpen = remote.filter((r) => r.status === "verified_open").length;
  const verifiedOAuth = remote.filter((r) => r.status === "verified_oauth").length;
  const verifiedApiKey = remote.filter((r) => r.status === "verified_auth_apikey").length;
  const authBroken = remote.filter((r) => r.status === "auth_broken").length;
  const legacySse = remote.filter((r) => r.status === "legacy_sse").length;
  const reachable = remote.filter((r) =>
    ["verified_open", "verified_oauth", "verified_auth_apikey", "auth_broken", "legacy_sse"].includes(r.status),
  );
  const paymentRequired = remote.filter((r) => r.status === "payment_required");
  const unreachableOrError = remote.length - reachable.length - paymentRequired.length;

  const oauthRequired = remote.filter((r) => r.oauth.required);
  const oauthWorksCount = oauthRequired.filter((r) => r.oauth.discoveryStatus === "works").length;
  const oauthDetourCount = oauthRequired.filter((r) => r.oauth.discoveryStatus === "works_with_detour").length;
  const oauthBrokenCount = oauthRequired.filter((r) => r.oauth.discoveryStatus === "broken").length;
  const rfc9728CompliantCount = oauthRequired.filter((r) => r.oauth.rfc9728Compliant).length;
  const dcrSupportedCount = oauthRequired.filter((r) => r.oauth.hasDynamicClientRegistration).length;
  const cimdSupportedCount = oauthRequired.filter((r) => r.oauth.hasClientIdMetadataSupport).length;
  const pkceSupportedCount = oauthRequired.filter((r) => r.oauth.hasPkceS256).length;

  const toolsInspected = remote.filter((r) => r.tools.accessible);
  const totalToolsInspected = toolsInspected.reduce((acc, r) => acc + r.tools.toolCount, 0);
  const modelTokenCounts = toolsInspected
    .filter((r) => r.tools.toolCount > 0)
    .map((r) => r.tools.estimatedModelTokens);
  const fullTokenCounts = toolsInspected
    .filter((r) => r.tools.toolCount > 0)
    .map((r) => r.tools.estimatedFullTokens);

  const fastests = reachable
    .map((r) => r.latency.fastestMs)
    .filter((n): n is number => n !== null);
  const avgScoreReachable =
    reachable.length > 0
      ? Math.round((reachable.reduce((acc, r) => acc + r.score.total, 0) / reachable.length) * 10) / 10
      : 0;

  let securityCriticalFindings = 0;
  let securityHighFindings = 0;
  let securityMediumFindings = 0;
  let securityLowFindings = 0;
  const protocolVersions: Record<string, number> = {};
  const categoryGroups: Record<string, number> = {};
  const categories: Record<string, number> = {};

  for (const r of results) {
    categories[r.category] = (categories[r.category] ?? 0) + 1;
    categoryGroups[r.categoryGroup] = (categoryGroups[r.categoryGroup] ?? 0) + 1;
    if (r.protocolVersion) {
      protocolVersions[r.protocolVersion] = (protocolVersions[r.protocolVersion] ?? 0) + 1;
    }
    for (const f of r.securityFindings) {
      if (f.severity === "critical") securityCriticalFindings++;
      else if (f.severity === "high") securityHighFindings++;
      else if (f.severity === "medium") securityMediumFindings++;
      else if (f.severity === "low") securityLowFindings++;
    }
  }

  return {
    totalServers: results.length,
    remoteProbed: remote.length,
    staticManifestCount: staticCount,
    reachableRemote: reachable.length,
    verifiedOpen,
    verifiedOAuth,
    verifiedApiKey,
    authBroken,
    legacySse,
    unreachableOrError,
    oauthRequiredCount: oauthRequired.length,
    oauthWorksCount,
    oauthDetourCount,
    oauthBrokenCount,
    rfc9728CompliantCount,
    dcrSupportedCount,
    cimdSupportedCount,
    pkceSupportedCount,
    toolsInspectedServers: toolsInspected.length,
    totalToolsInspected,
    avgScoreReachable,
    medianFastestMs: median(fastests),
    medianModelContextTokens: median(modelTokenCounts),
    maxModelContextTokens: modelTokenCounts.length > 0 ? Math.max(...modelTokenCounts) : null,
    medianFullPayloadTokens: median(fullTokenCounts),
    maxFullPayloadTokens: fullTokenCounts.length > 0 ? Math.max(...fullTokenCounts) : null,
    securityCriticalFindings,
    securityHighFindings,
    securityMediumFindings,
    securityLowFindings,
    protocolVersions,
    categoryGroups,
    categories,
  };
}

async function runPool<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let cursor = 0;
  const hostLocks = new Map<string, Promise<void>>();

  async function withHostPoliteness<X>(item: T, fn: () => Promise<X>): Promise<X> {
    const url = (item as { url?: string }).url;
    let hostKey = "";
    try {
      if (url && url.startsWith("http")) hostKey = new URL(url).hostname.toLowerCase();
    } catch {
      hostKey = "";
    }
    if (!hostKey) return fn();

    const prev = hostLocks.get(hostKey) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    hostLocks.set(hostKey, prev.then(() => next));

    await prev;
    try {
      return await fn();
    } finally {
      await Bun.sleep(120);
      release();
    }
  }

  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (true) {
      const idx = cursor++;
      if (idx >= items.length) break;
      results[idx] = await withHostPoliteness(items[idx], () => worker(items[idx], idx));
    }
  });

  await Promise.all(runners);
  return results;
}

async function cmdVerify(args: string[]) {
  const corpusPath = join(process.cwd(), "data", "corpus.json");
  const outPath = join(process.cwd(), "data", "results.json");
  const limitArg = args.find((a) => a.startsWith("--limit="));
  const concArg = args.find((a) => a.startsWith("--concurrency="));
  const retryDelayArg = args.find((a) => a.startsWith("--retry-delay="));
  const limit = limitArg ? Number(limitArg.split("=")[1]) : undefined;
  const concurrency = concArg ? Math.max(1, Number(concArg.split("=")[1])) : 16;
  const retryDelaySec = retryDelayArg ? Math.max(0, Number(retryDelayArg.split("=")[1])) : 15;

  const corpus = JSON.parse(readFileSync(corpusPath, "utf8")) as CorpusFile;
  const targetServers = limit ? corpus.servers.slice(0, limit) : corpus.servers;
  const probeLocation = await detectProbeLocation();

  console.log(
    `@foundermode/mcp-verify v2.0.0 — Probing ${targetServers.length} servers from ${probeLocation.label} (concurrency=${concurrency}, 3 latency samples)...`,
  );

  let completed = 0;
  const startedAt = Date.now();

  const results = await runPool(targetServers, concurrency, async (srv) => {
    const res = await probeServer(srv, { timeoutMs: 8000, latencySamples: 3 });
    completed++;
    if (completed % 25 === 0 || completed === targetServers.length) {
      const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(1);
      console.log(
        `  [${completed}/${targetServers.length}] (${elapsedSec}s) last=${srv.name} -> ${res.status} (${res.score.grade} ${res.score.total}/100)`,
      );
    }
    return res;
  });

  // Retry transient timeout / network_error servers up to 2 additional passes
  for (let retryRound = 1; retryRound <= 2; retryRound++) {
    const retryIndices = results
      .map((r, i) => (r.status === "timeout" || r.status === "network_error" ? i : -1))
      .filter((i) => i >= 0);
    if (retryIndices.length === 0) break;

    if (retryDelaySec > 0) {
      console.log(
        `  Retry round ${retryRound}/2: waiting ${retryDelaySec}s before re-probing ${retryIndices.length} timeout/network_error server(s)...`,
      );
      await Bun.sleep(retryDelaySec * 1000);
    }
    const retryServers = retryIndices.map((i) => targetServers[i]);
    const retried = await runPool(retryServers, Math.min(concurrency, 8), (srv) =>
      probeServer(srv, { timeoutMs: 10000, latencySamples: 3 }),
    );
    let recovered = 0;
    for (let k = 0; k < retryIndices.length; k++) {
      const origIdx = retryIndices[k];
      results[origIdx] = retried[k];
      if (retried[k].status !== "timeout" && retried[k].status !== "network_error") {
        recovered++;
      }
    }
    console.log(
      `  Retry round ${retryRound}/2 complete: ${recovered}/${retryIndices.length} recovered.`,
    );
  }

  const statusRank = (s: VerificationResult["status"]): number => {
    switch (s) {
      case "verified_open":
      case "verified_oauth":
      case "verified_auth_apikey":
      case "auth_broken":
      case "legacy_sse":
        return 0;
      case "payment_required":
        return 1;
      case "timeout":
      case "network_error":
        return 2;
      case "http_error":
      case "non_mcp":
        return 3;
      case "static_manifest":
        return 4;
    }
  };

  results.sort((a, b) => {
    const rDiff = statusRank(a.status) - statusRank(b.status);
    if (rDiff !== 0) return rDiff;
    if (b.score.total !== a.score.total) return b.score.total - a.score.total;
    const latA = a.latency.fastestMs ?? 999999;
    const latB = b.latency.fastestMs ?? 999999;
    if (latA !== latB) return latA - latB;
    return a.slug.localeCompare(b.slug);
  });

  const report: BenchmarkReport = {
    schemaVersion: "2.0.0",
    harnessVersion: "2.0.0",
    packageName: "@foundermode/mcp-verify",
    generatedAt: new Date().toISOString(),
    probeLocation,
    summary: summarizeResults(results),
    results,
  };

  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n", "utf8");

  console.log("\n=== Benchmark Summary ===");
  console.log(JSON.stringify(report.summary, null, 2));
  console.log(`\nSaved deterministic report -> ${outPath}`);
}

async function cmdVerifyUrl(args: string[]) {
  const url = args.find((a) => !a.startsWith("--"));
  const allowLocal = args.includes("--allow-local");
  const jsonOnly = args.includes("--json");

  if (!url) {
    console.error(
      "Usage: npx @foundermode/mcp-verify verify-url <https://your-server/mcp> [--json] [--allow-local]",
    );
    process.exit(1);
  }

  let hostName = "Custom MCP";
  try {
    hostName = new URL(url).hostname;
  } catch {
    console.error(`Invalid URL: ${url}`);
    process.exit(1);
  }

  const srv: CorpusServer = {
    id: hostName.replace(/[^a-z0-9]+/gi, "-").toLowerCase(),
    slug: hostName.replace(/[^a-z0-9]+/gi, "-").toLowerCase(),
    name: hostName,
    vendor: hostName,
    category: "Custom",
    categoryGroup: normalizeCategoryGroup("Custom", hostName),
    description: `Ad-hoc live probe of ${url}`,
    url,
    transport: url.endsWith("/sse") ? "sse" : "streamable-http",
    authDeclared: "unknown",
    source: "featured",
  };

  const res = await probeServer(srv, { timeoutMs: 9000, latencySamples: 3, allowLocal });

  if (jsonOnly) {
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  console.log(`\n@foundermode/mcp-verify — ${res.url}`);
  console.log(`Status:   ${res.status} (HTTP ${res.httpStatus ?? "n/a"})`);
  console.log(`Score:    ${res.score.total}/100 (Grade ${res.score.grade}, mode=${res.score.mode})`);
  console.log(
    `Protocol: ${res.protocolVersion ?? "n/a"} (${res.handshakeMode}) | Transport: ${res.transportObserved} | Auth: ${res.authObserved}`,
  );
  console.log(
    `Latency:  fastest=${res.latency.fastestMs ?? "n/a"}ms | median=${res.latency.medianMs ?? "n/a"}ms (${res.latency.sampleCount} samples)`,
  );
  if (res.oauth.required) {
    console.log(
      `OAuth:    status=${res.oauth.discoveryStatus} | RFC 9728=${res.oauth.rfc9728Compliant ? "PASS" : "DETOUR/FAIL"} | PRM=${res.oauth.prmValid ? "OK" : "MISSING"} | ASM=${res.oauth.asmValid ? "OK" : "MISSING"} | PKCE S256=${res.oauth.hasPkceS256 ? "YES" : "NO"} | DCR=${res.oauth.hasDynamicClientRegistration ? "YES" : "NO"} | CIMD=${res.oauth.hasClientIdMetadataSupport ? "YES" : "NO"}`,
    );
    if (res.oauth.issues.length > 0) {
      console.log("OAuth Notes:");
      for (const issue of res.oauth.issues) console.log(`  - ${issue}`);
    }
  }
  if (res.tools.accessible) {
    console.log(
      `Tools:    ${res.tools.toolCount} tools | Model tokens: ~${res.tools.estimatedModelTokens.toLocaleString()} (${res.tools.bloatTier}) | Full payload: ~${res.tools.estimatedFullTokens.toLocaleString()} tok | Schema valid: ${res.tools.schemaValidityPct}% | Annotations: ${res.tools.annotationCoveragePct}%`,
    );
  }
  if (res.securityFindings.length > 0) {
    console.log("Security Findings (FM-01..08):");
    for (const f of res.securityFindings) {
      console.log(`  - [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title} — ${f.detail}`);
    }
  }
  console.log("Rubric Breakdown:");
  for (const c of res.score.categories) {
    console.log(`  - ${c.label}: ${c.score}/${c.max} (${c.notes})`);
  }
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "verify") {
    await cmdVerify(rest);
  } else if (cmd === "verify-url") {
    await cmdVerifyUrl(rest);
  } else if (cmd === "summary") {
    const report = JSON.parse(
      readFileSync(join(process.cwd(), "data", "results.json"), "utf8"),
    ) as BenchmarkReport;
    console.log(JSON.stringify(report.summary, null, 2));
  } else {
    console.log("@foundermode/mcp-verify v2.0.0 — Live Executable MCP Server Verification Harness\n");
    console.log("Commands:");
    console.log("  npx @foundermode/mcp-verify verify [--limit=N] [--concurrency=16]   Probe corpus and write data/results.json");
    console.log("  npx @foundermode/mcp-verify verify-url <url> [--json]               Audit a single live MCP endpoint");
    console.log("  npx @foundermode/mcp-verify summary                                 Print summary metrics from data/results.json");
  }
}

main().catch((err) => {
  console.error("@foundermode/mcp-verify error:", err);
  process.exit(1);
});
