#!/usr/bin/env bun
import { randomUUID } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { normalizeCategoryGroup } from "../packages/core/src/categories.ts";
import {
  type CommunityServerEntry,
  SCANNER_VERSION,
} from "../packages/core/src/contract.ts";
import type {
  BenchmarkReport,
  CorpusFile,
  CorpusServer,
  ProbeLocation,
  VerificationResult,
} from "../packages/core/src/types.ts";
import { validatePublicUrl } from "../packages/core/src/url-policy.ts";
import { probeServer } from "./probe.ts";

interface CommunityFeedResponse {
  ok: true;
  servers: CommunityServerEntry[];
  blockedHosts: string[];
  blockedUrls: string[];
  capacity?: {
    activeOrPendingGlobal: number;
    byDomain: Record<string, number>;
    byProvider: Record<string, number>;
  };
}

/** Opaque sync outcome — contains ZERO URLs, ZERO hostnames, ZERO slugs */
interface OpaqueCommunitySyncOutcome {
  id: string;
  previousStatus: CommunityServerEntry["status"];
  outcome: "verified_eligible" | "transient_failure" | "ineligible";
}

interface CommunitySyncPayload {
  generationId: string;
  generatedAt: string;
  outcomes: OpaqueCommunitySyncOutcome[];
}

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
    ["verified_open", "verified_oauth", "verified_auth_apikey", "auth_broken", "legacy_sse"].includes(
      r.status,
    ),
  );
  const paymentRequired = remote.filter((r) => r.status === "payment_required");
  const unreachableOrError = remote.length - reachable.length - paymentRequired.length;

  const oauthRequired = remote.filter((r) => r.oauth.required);
  const oauthWorksCount = oauthRequired.filter((r) => r.oauth.discoveryStatus === "works").length;
  const oauthDetourCount = oauthRequired.filter(
    (r) => r.oauth.discoveryStatus === "works_with_detour",
  ).length;
  const oauthBrokenCount = oauthRequired.filter((r) => r.oauth.discoveryStatus === "broken").length;
  const rfc9728CompliantCount = oauthRequired.filter((r) => r.oauth.rfc9728Compliant).length;
  const dcrSupportedCount = oauthRequired.filter(
    (r) => r.oauth.hasDynamicClientRegistration,
  ).length;
  const cimdSupportedCount = oauthRequired.filter(
    (r) => r.oauth.hasClientIdMetadataSupport,
  ).length;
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
      ? Math.round((reachable.reduce((acc, r) => acc + r.score.total, 0) / reachable.length) * 10) /
        10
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

async function fetchCommunityFeed(
  communityUrl: string,
  readToken: string,
): Promise<CommunityFeedResponse> {
  const res = await fetch(communityUrl, {
    headers: {
      Authorization: `Bearer ${readToken}`,
      Accept: "application/json",
    },
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch community feed (${res.status})`);
  }
  const data = (await res.json()) as CommunityFeedResponse;
  if (
    !data ||
    data.ok !== true ||
    !Array.isArray(data.servers) ||
    !Array.isArray(data.blockedHosts) ||
    !Array.isArray(data.blockedUrls)
  ) {
    throw new Error("Malformed community feed response (missing ok:true/servers/blockedHosts/blockedUrls)");
  }
  return data;
}

function normalizeHostForBlocklist(h: string): string {
  return h.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}

function isBlocked(url: string, blockedUrls: Set<string>, blockedHosts: Set<string>): boolean {
  if (blockedUrls.has(url)) return true;
  try {
    const parsed = new URL(url);
    const host = normalizeHostForBlocklist(parsed.hostname);
    if (blockedUrls.has(`${parsed.protocol}//${host}${parsed.pathname}`)) return true;
    if (blockedHosts.has(host)) return true;
    for (const bh of blockedHosts) {
      const cleanBh = normalizeHostForBlocklist(bh);
      if (cleanBh && (host === cleanBh || host.endsWith(`.${cleanBh}`))) return true;
    }
  } catch {
    return false;
  }
  return false;
}

async function cmdVerify(args: string[]) {
  const corpusPath = join(process.cwd(), "data", "corpus.json");
  const outPath = join(process.cwd(), "data", "results.json");
  const syncPath = join(process.cwd(), "data", "community-sync.json");

  const limitArg = args.find((a) => a.startsWith("--limit="));
  const concArg = args.find((a) => a.startsWith("--concurrency="));
  const retryDelayArg = args.find((a) => a.startsWith("--retry-delay="));
  const communityArg = args.find((a) => a.startsWith("--community-url="));

  const limit = limitArg ? Number(limitArg.split("=")[1]) : undefined;
  const concurrency = concArg ? Math.max(1, Number(concArg.split("=")[1])) : 16;
  const retryDelaySec = retryDelayArg ? Math.max(0, Number(retryDelayArg.split("=")[1])) : 15;
  const communityUrl = communityArg
    ? communityArg.slice("--community-url=".length)
    : process.env.COMMUNITY_FEED_URL || "";
  const readToken = process.env.COMMUNITY_READ_TOKEN || "";
  const requireCommunityFeed = process.env.REQUIRE_COMMUNITY_FEED === "1";

  if (requireCommunityFeed && (!communityUrl || !readToken)) {
    throw new Error(
      "REQUIRE_COMMUNITY_FEED=1 is set, but COMMUNITY_FEED_URL or COMMUNITY_READ_TOKEN is missing — refusing to skip opt-out blocklist enforcement.",
    );
  }

  const corpus = JSON.parse(readFileSync(corpusPath, "utf8")) as CorpusFile;
  const blockedUrls = new Set<string>();
  const blockedHosts = new Set<string>();
  const communityById = new Map<string, CommunityServerEntry>();

  let communityEntries: CommunityServerEntry[] = [];
  let feedCapacity: CommunityFeedResponse["capacity"] | undefined;
  if (communityUrl && readToken) {
    console.log("Fetching community registry & opt-out blocklist...");
    const feed = await fetchCommunityFeed(communityUrl, readToken);
    communityEntries = feed.servers;
    feedCapacity = feed.capacity;
    for (const u of feed.blockedUrls ?? []) blockedUrls.add(u);
    for (const h of feed.blockedHosts ?? []) blockedHosts.add(normalizeHostForBlocklist(h));
    console.log(
      `  Loaded ${communityEntries.length} community candidate(s) and ${
        blockedHosts.size + blockedUrls.size
      } blocklist rule(s).`,
    );
  }

  const curatedUrls = new Set<string>();
  const curatedSlugs = new Set<string>();
  const targetServers: CorpusServer[] = [];

  for (const srv of corpus.servers) {
    if (isBlocked(srv.url, blockedUrls, blockedHosts)) {
      console.log(`  Skipping opted-out curated server: ${srv.slug}`);
      continue;
    }
    curatedUrls.add(srv.url);
    curatedSlugs.add(srv.slug);
    targetServers.push(srv);
  }

  for (const entry of communityEntries) {
    if (isBlocked(entry.canonicalUrl, blockedUrls, blockedHosts)) continue;
    if (curatedUrls.has(entry.canonicalUrl) || curatedSlugs.has(entry.slug)) continue;
    const check = validatePublicUrl(entry.canonicalUrl, { allowQuery: false });
    if (!check.ok) continue;

    communityById.set(entry.id, entry);
    targetServers.push({
      id: entry.id,
      slug: entry.slug,
      name: entry.hostname,
      vendor: entry.hostname,
      category: "Other & Vertical",
      categoryGroup: "Other & Vertical",
      description: `Community-submitted MCP endpoint at ${entry.hostname}.`,
      url: entry.canonicalUrl,
      transport: "streamable-http",
      authDeclared: "unknown",
      source: "community",
    });
  }

  const boundedTargets = limit ? targetServers.slice(0, limit) : targetServers;
  const probeLocation = await detectProbeLocation();
  const generationId = `gen_${new Date()
    .toISOString()
    .replace(/[^0-9]/g, "")
    .slice(0, 14)}_${randomUUID().slice(0, 8)}`;

  console.log(
    `@foundermode/mcp-verify v${SCANNER_VERSION} (${generationId}) — Probing ${boundedTargets.length} servers from ${probeLocation.label} (concurrency=${concurrency}, 3 latency samples)...`,
  );

  let completed = 0;
  const startedAt = Date.now();

  const results = await runPool(boundedTargets, concurrency, async (srv) => {
    const res = await probeServer(srv, {
      timeoutMs: 8000,
      latencySamples: 3,
      strictPublicPolicy: srv.source === "community",
      isBlockedDestination: (destUrl, destHost) => isBlocked(destUrl, blockedUrls, blockedHosts),
    });
    completed++;
    if (completed % 25 === 0 || completed === boundedTargets.length) {
      const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(1);
      // Never print unpublished community server names or URLs in public CI logs
      const label = srv.source === "community" ? "community-entry" : srv.name;
      console.log(
        `  [${completed}/${boundedTargets.length}] (${elapsedSec}s) last=${label} -> ${res.status} (${res.score.grade} ${res.score.total}/100)`,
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
    const retryServers = retryIndices.map((i) => boundedTargets[i]);
    const retried = await runPool(retryServers, Math.min(concurrency, 8), (srv) =>
      probeServer(srv, {
        timeoutMs: 10000,
        latencySamples: 3,
        strictPublicPolicy: srv.source === "community",
        isBlockedDestination: (destUrl, destHost) => isBlocked(destUrl, blockedUrls, blockedHosts),
      }),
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

  // Track authoritative active+pending capacity (including <6h pending rows from D1!) so recovering suspended servers never exceed caps before D1 approves
  let activeOrPendingGlobal = 0;
  const activeOrPendingByDomain = new Map<string, number>();
  const activeOrPendingByProvider = new Map<string, number>();
  if (feedCapacity) {
    activeOrPendingGlobal = feedCapacity.activeOrPendingGlobal;
    for (const [dom, cnt] of Object.entries(feedCapacity.byDomain)) {
      activeOrPendingByDomain.set(dom, cnt);
    }
    for (const [prov, cnt] of Object.entries(feedCapacity.byProvider)) {
      activeOrPendingByProvider.set(prov, cnt);
    }
  } else {
    for (const entry of communityEntries) {
      if (entry.status === "active" || entry.status === "pending") {
        activeOrPendingGlobal++;
        activeOrPendingByDomain.set(
          entry.registrableDomain,
          (activeOrPendingByDomain.get(entry.registrableDomain) ?? 0) + 1,
        );
        if (entry.sharedProviderSuffix) {
          activeOrPendingByProvider.set(
            entry.sharedProviderSuffix,
            (activeOrPendingByProvider.get(entry.sharedProviderSuffix) ?? 0) + 1,
          );
        }
      }
    }
  }

  // Evaluate community admission & retention; NEVER include pending/rejected identifiers in public artifacts
  const communityOutcomes: OpaqueCommunitySyncOutcome[] = [];
  const communityUrlMap: Record<string, string> = {};
  const publishableResults: VerificationResult[] = [];

  for (const r of results) {
    if (r.source !== "community") {
      publishableResults.push(r);
      continue;
    }
    const entry = communityById.get(r.id);
    if (!entry) continue;
    communityUrlMap[entry.id] = entry.canonicalUrl;

    const isEligible =
      r.admissionEvidence === "handshake_verified" || r.admissionEvidence === "oauth_mcp_strict";
    const isTransient = r.status === "timeout" || r.status === "network_error";

    if (isEligible) {
      if (entry.status === "suspended") {
        // Mirror D1's recovery capacity caps BEFORE publishing to Pages so Pages & D1 stay strictly consistent
        const domCount = activeOrPendingByDomain.get(entry.registrableDomain) ?? 0;
        const provCount = entry.sharedProviderSuffix
          ? (activeOrPendingByProvider.get(entry.sharedProviderSuffix) ?? 0)
          : 0;
        if (activeOrPendingGlobal >= 1_500 || domCount >= 3 || (entry.sharedProviderSuffix && provCount >= 25)) {
          communityOutcomes.push({
            id: entry.id,
            previousStatus: entry.status,
            outcome: "transient_failure",
          });
          continue;
        }
        activeOrPendingGlobal++;
        activeOrPendingByDomain.set(entry.registrableDomain, domCount + 1);
        if (entry.sharedProviderSuffix) {
          activeOrPendingByProvider.set(entry.sharedProviderSuffix, provCount + 1);
        }
      }
      communityOutcomes.push({
        id: entry.id,
        previousStatus: entry.status,
        outcome: "verified_eligible",
      });
      publishableResults.push(r);
    } else if (isTransient) {
      communityOutcomes.push({
        id: entry.id,
        previousStatus: entry.status,
        outcome: "transient_failure",
      });
      if (entry.status === "active" && entry.consecutiveFailures + 1 < 5) {
        publishableResults.push(r);
      }
    } else {
      communityOutcomes.push({
        id: entry.id,
        previousStatus: entry.status,
        outcome: "ineligible",
      });
      if (entry.status === "active" && entry.consecutiveFailures + 1 < 5) {
        publishableResults.push(r);
      }
    }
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

  publishableResults.sort((a, b) => {
    const rDiff = statusRank(a.status) - statusRank(b.status);
    if (rDiff !== 0) return rDiff;
    if (b.score.total !== a.score.total) return b.score.total - a.score.total;
    const latA = a.latency.fastestMs ?? 999999;
    const latB = b.latency.fastestMs ?? 999999;
    if (latA !== latB) return latA - latB;
    return a.slug.localeCompare(b.slug);
  });

  const generatedAt = new Date().toISOString();
  const report: BenchmarkReport = {
    schemaVersion: "2.1.0",
    harnessVersion: SCANNER_VERSION,
    packageName: "@foundermode/mcp-verify",
    generationId,
    generatedAt,
    probeLocation,
    summary: summarizeResults(publishableResults),
    results: publishableResults,
  };

  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n", "utf8");

  const syncPayload: CommunitySyncPayload = {
    generationId,
    generatedAt,
    outcomes: communityOutcomes,
  };
  writeFileSync(syncPath, JSON.stringify(syncPayload) + "\n", "utf8");
  // Local-only lookup map (never uploaded to dist-data/) so pre-publish blocklist refresh filters unpublished outcomes too
  writeFileSync(
    join(process.cwd(), "data", "community-url-map.json"),
    JSON.stringify(communityUrlMap) + "\n",
    "utf8",
  );

  // Emit ONLY the public generation_id to GITHUB_OUTPUT (ZERO pending IDs or base64 payloads in CI outputs/env!)
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, `generation_id=${generationId}\n`, "utf8");
  }

  console.log("\n=== Benchmark Summary ===");
  console.log(JSON.stringify(report.summary, null, 2));
  console.log(`\nSaved deterministic report -> ${outPath} (generationId=${generationId})`);
}

async function cmdStageSync(args: string[]) {
  const syncPath = join(process.cwd(), "data", "community-sync.json");
  const stageUrlArg = args.find((a) => a.startsWith("--stage-url="));
  const feedUrl = process.env.COMMUNITY_FEED_URL || "";
  const derivedStageUrl = feedUrl
    ? feedUrl.replace(/\/internal\/community\/?$/, "/internal/stage-sync")
    : "";
  const stageUrl = stageUrlArg
    ? stageUrlArg.slice("--stage-url=".length)
    : process.env.COMMUNITY_STAGE_URL || derivedStageUrl;
  const readToken = process.env.COMMUNITY_READ_TOKEN || "";
  const requireFeed = process.env.REQUIRE_COMMUNITY_FEED === "1";

  if (!existsSync(syncPath)) {
    if (requireFeed) {
      throw new Error("Missing data/community-sync.json while REQUIRE_COMMUNITY_FEED=1.");
    }
    console.log("No data/community-sync.json found; skipping stage-sync.");
    return;
  }

  if (!stageUrl || !readToken) {
    if (requireFeed) {
      throw new Error(
        "REQUIRE_COMMUNITY_FEED=1 is set, but COMMUNITY_STAGE_URL/COMMUNITY_FEED_URL or COMMUNITY_READ_TOKEN is missing.",
      );
    }
    console.log("COMMUNITY_STAGE_URL or COMMUNITY_READ_TOKEN not configured; skipping stage-sync.");
    return;
  }

  const syncData = JSON.parse(readFileSync(syncPath, "utf8")) as CommunitySyncPayload;
  let lastErr = "unknown error";
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(stageUrl, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${readToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(syncData),
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) {
        console.log(
          `Staged ${syncData.outcomes.length} opaque outcome(s) in D1 for generationId=${syncData.generationId}.`,
        );
        return;
      }
      lastErr = `HTTP ${res.status}`;
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err);
    }
    if (attempt < 3) await Bun.sleep(attempt * 2_000);
  }
  throw new Error(`stage-sync failed after 3 attempts (${lastErr})`);
}

async function cmdSyncCommunity(args: string[]) {
  const reconcileLive = args.includes("--reconcile-live");
  const pagesUrlArg = args.find((a) => a.startsWith("--pages-url="));
  const syncUrlArg = args.find((a) => a.startsWith("--sync-url="));
  const genArg = args.find((a) => a.startsWith("--generation-id="));

  const pagesUrl = pagesUrlArg
    ? pagesUrlArg.slice("--pages-url=".length)
    : process.env.PAGES_INDEX_URL || "https://mcp-verified.pages.dev/data/index.json";
  const rawSyncUrl = syncUrlArg
    ? syncUrlArg.slice("--sync-url=".length)
    : process.env.COMMUNITY_SYNC_URL || "";
  const commitUrl = rawSyncUrl
    ? rawSyncUrl.replace(/\/internal\/sync-results\/?$/, "/internal/commit-sync")
    : "";
  const syncToken = process.env.COMMUNITY_SYNC_TOKEN || "";
  const requireSync = process.env.REQUIRE_COMMUNITY_SYNC === "1";

  if (!commitUrl || !syncToken) {
    if (requireSync) {
      throw new Error(
        "REQUIRE_COMMUNITY_SYNC=1 is set, but COMMUNITY_SYNC_URL or COMMUNITY_SYNC_TOKEN is missing.",
      );
    }
    console.log("COMMUNITY_SYNC_URL or COMMUNITY_SYNC_TOKEN not configured; skipping sync.");
    return;
  }

  const expectedGenId = genArg
    ? genArg.slice("--generation-id=".length)
    : process.env.GENERATION_ID || "";

  let liveIndex: {
    generationId?: string;
    checkedAt?: string;
    rows?: Array<{ s: string }>;
  } | null = null;
  let lastFetchStatus = 0;

  const maxAttempts = reconcileLive ? 3 : 6;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await fetch(`${pagesUrl}?t=${Date.now()}`, {
        headers: { "Cache-Control": "no-cache" },
        signal: AbortSignal.timeout(10_000),
      });
      lastFetchStatus = res.status;
      if (res.ok) {
        const parsed = (await res.json()) as {
          generationId?: string;
          checkedAt?: string;
          rows?: Array<{ s: string }>;
        };
        if (reconcileLive) {
          liveIndex = parsed;
          break;
        }
        if (!expectedGenId || parsed.generationId === expectedGenId) {
          liveIndex = parsed;
          break;
        }
        console.log(
          `  Attempt ${attempt}/${maxAttempts}: live generationId=${parsed.generationId} != expected ${expectedGenId}, waiting 5s...`,
        );
      } else if (reconcileLive && res.status === 404) {
        console.log("No live index.json published yet (HTTP 404); nothing to reconcile.");
        return;
      } else {
        console.log(`  Attempt ${attempt}/${maxAttempts}: live index returned HTTP ${res.status}, waiting 5s...`);
      }
    } catch (err) {
      lastFetchStatus = 0;
      console.log(
        `  Attempt ${attempt}/${maxAttempts}: live index fetch failed (${err instanceof Error ? err.message : String(err)}), waiting 5s...`,
      );
    }
    if (attempt < maxAttempts) await Bun.sleep(5_000);
  }

  if (!liveIndex) {
    throw new Error(
      reconcileLive
        ? `Reconciliation failed: could not read live Pages index.json (last HTTP ${lastFetchStatus})`
        : `Refusing to acknowledge community sync: live Pages did not confirm generationId=${expectedGenId} (last HTTP ${lastFetchStatus})`,
    );
  }
  if (!liveIndex.generationId) {
    throw new Error(
      `Refusing to acknowledge community sync: live Pages index returned HTTP 200 without generationId`,
    );
  }

  const publishedSlugs = Array.isArray(liveIndex.rows)
    ? liveIndex.rows.map((r) => r.s).filter((s): s is string => typeof s === "string")
    : [];

  let lastErr = "unknown error";
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const ackRes = await fetch(commitUrl, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${syncToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          generationId: liveIndex.generationId,
          generatedAt: liveIndex.checkedAt || new Date().toISOString(),
          publishedSlugs,
        }),
        signal: AbortSignal.timeout(15_000),
      });
      if (ackRes.ok) {
        const body = (await ackRes.json()) as {
          alreadySynced?: boolean;
          usedStagedBatch?: boolean;
          updated?: number;
        };
        console.log(
          `${reconcileLive ? "Reconciled" : "Committed"} live generationId=${liveIndex.generationId} (alreadySynced=${Boolean(body.alreadySynced)}, usedStagedBatch=${Boolean(body.usedStagedBatch)}, updated=${body.updated ?? 0}).`,
        );
        return;
      }
      lastErr = `HTTP ${ackRes.status}`;
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err);
    }
    if (attempt < 3) await Bun.sleep(attempt * 2_000);
  }
  throw new Error(`commit-sync failed after 3 attempts (${lastErr})`);
}

async function cmdVerifyUrl(args: string[]) {
  const url = args.find((a) => !a.startsWith("--"));
  const allowLocal = args.includes("--allow-local");
  const jsonOnly = args.includes("--json");

  if (!url) {
    console.error("Usage: bun run verify-url <https://your-server/mcp> [--json] [--allow-local]");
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

  console.log(`\n@foundermode/mcp-verify v${SCANNER_VERSION} — ${res.url}`);
  console.log(`Status:    ${res.status} (HTTP ${res.httpStatus ?? "n/a"})`);
  console.log(`Admission: ${res.admissionEvidence}`);
  console.log(`Score:     ${res.score.total}/100 (Grade ${res.score.grade}, mode=${res.score.mode})`);
  console.log(
    `Protocol:  ${res.protocolVersion ?? "n/a"} (${res.handshakeMode}) | Transport: ${res.transportObserved} | Auth: ${res.authObserved}`,
  );
  console.log(
    `Latency:   fastest=${res.latency.fastestMs ?? "n/a"}ms | median=${res.latency.medianMs ?? "n/a"}ms (${res.latency.sampleCount} samples)`,
  );
  if (res.oauth.required) {
    console.log(
      `OAuth:     status=${res.oauth.discoveryStatus} | RFC 9728=${res.oauth.rfc9728Compliant ? "PASS" : "DETOUR/FAIL"} | PRM=${res.oauth.prmValid ? "OK" : "MISSING"} | ASM=${res.oauth.asmValid ? "OK" : "MISSING"} | IssuerMatch=${res.oauth.asmIssuerMatchesAuthServer ? "YES" : "NO"} | PKCE S256=${res.oauth.hasPkceS256 ? "YES" : "NO"}`,
    );
  }
  if (res.tools.accessible) {
    console.log(
      `Tools:     ${res.tools.toolCount} tools | Model tokens: ~${res.tools.estimatedModelTokens.toLocaleString()} (${res.tools.bloatTier}) | Schema valid: ${res.tools.schemaValidityPct}% | Annotations: ${res.tools.annotationCoveragePct}%`,
    );
  }
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "verify") {
    await cmdVerify(rest);
  } else if (cmd === "verify-url") {
    await cmdVerifyUrl(rest);
  } else if (cmd === "stage-sync") {
    await cmdStageSync(rest);
  } else if (cmd === "sync-community") {
    await cmdSyncCommunity(rest);
  } else if (cmd === "summary") {
    const report = JSON.parse(
      readFileSync(join(process.cwd(), "data", "results.json"), "utf8"),
    ) as BenchmarkReport;
    console.log(JSON.stringify(report.summary, null, 2));
  } else {
    console.log(
      `@foundermode/mcp-verify v${SCANNER_VERSION} — Live Executable MCP Server Verification Harness\n`,
    );
    console.log("Commands:");
    console.log("  bun run verify [--limit=N] [--concurrency=16]");
    console.log("  bun run verify-url <url> [--json] [--allow-local]");
    console.log("  bun run sync-community");
    console.log("  bun run summary");
  }
}

main().catch((err) => {
  console.error("@foundermode/mcp-verify error:", err);
  process.exit(1);
});
