import { analyzeTools } from "../../packages/core/src/analyzer.ts";
import { normalizeCategoryGroup } from "../../packages/core/src/categories.ts";
import {
  type CheckErrorCode,
  type CheckErrorResponse,
  type CheckResponse,
  type IndexFile,
  SCANNER_VERSION,
  type ServerDetailFile,
  type SubmitErrorCode,
  type SubmitErrorResponse,
  type SubmitResponse,
} from "../../packages/core/src/contract.ts";
import { buildCheckResult } from "../../packages/core/src/model.ts";
import {
  defaultOAuthAudit,
  probeServerCore,
  SharedRequestBudget,
  WORKER_LIVE_BUDGET,
} from "../../packages/core/src/probe-core.ts";
import { classifyDomain } from "../../packages/core/src/psl.ts";
import { computeScore } from "../../packages/core/src/scoring.ts";
import type {
  CorpusServer,
  McpToolDefinition,
  VerificationResult,
} from "../../packages/core/src/types.ts";
import { isFounderModeOwnHost, validatePublicUrl } from "../../packages/core/src/url-policy.ts";
import {
  applySyncResults,
  commitStagedSync,
  type D1DatabaseLike,
  getCommunityFeedForDailyRun,
  getRemainingDailyChecks,
  isTargetBlocked,
  lookupCommunityByHash,
  purgeExpiredQuotaCounters,
  reserveCheckQuota,
  stageSyncBatch,
  submitCommunityServer,
  type SyncResultsPayload,
  utcDayString,
} from "./db.ts";
import {
  computeDailyVisitorKey,
  constantTimeEqual,
  sha256Hex,
  signSubmitToken,
  verifySubmitToken,
} from "./token.ts";
import { verifyTurnstileToken } from "./turnstile.ts";
import { createWorkerHttpTransport } from "./worker-transport.ts";

export interface WorkerEnv {
  DB: D1DatabaseLike;
  ALLOWED_ORIGINS: string;
  TURNSTILE_ALLOWED_HOSTNAMES: string;
  PAGES_DATA_URL: string;
  KILL_SWITCH?: string;
  GLOBAL_DAILY_CHECK_CAP?: string;
  PER_IP_DAILY_CHECK_CAP?: string;
  GLOBAL_DAILY_SUBMIT_CAP?: string;
  PER_IP_DAILY_SUBMIT_CAP?: string;
  TARGET_COOLDOWN_SEC?: string;
  // Required secrets (bound via `cf workers secrets`, never committed; Worker fails closed if missing)
  TURNSTILE_SECRET: string;
  SUBMIT_TOKEN_SECRET: string;
  QUOTA_HMAC_SECRET: string;
  /** Read-only token for Job 1 (`GET /internal/community`, `GET /internal/bench`) */
  COMMUNITY_READ_TOKEN: string;
  /** Write-only token for Job 2 (`POST /internal/sync-results`) */
  COMMUNITY_SYNC_TOKEN: string;
}

const MAX_REQUEST_BODY_BYTES = 4_096;
const INDEX_CACHE_TTL_MS = 5 * 60 * 1000;

interface CachedIndexLookup {
  fetchedAt: number;
  byExactUrl: Map<string, string>;
}

let cachedIndex: CachedIndexLookup | null = null;

function canonicalIndexKey(url: string): string {
  try {
    const u = new URL(url);
    u.hash = "";
    return u.href;
  } catch {
    return url.trim();
  }
}

async function getExistingSlugForUrl(
  pagesBaseUrl: string,
  canonicalUrl: string,
  fetchImpl: typeof fetch,
  sharedBudget?: SharedRequestBudget,
): Promise<string | null> {
  const now = Date.now();
  if (!cachedIndex || now - cachedIndex.fetchedAt > INDEX_CACHE_TTL_MS) {
    const remMs = sharedBudget ? sharedBudget.remainingMs() : 2_500;
    if (remMs > 150 && (!sharedBudget || sharedBudget.tryReserve())) {
      try {
        const timeoutMs = sharedBudget ? Math.min(2_500, remMs) : 2_500;
        const res = await fetchImpl(`${pagesBaseUrl.replace(/\/$/, "")}/data/index.json`, {
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (res.ok) {
          const idx = (await res.json()) as IndexFile;
          const map = new Map<string, string>();
          for (const row of idx.rows ?? []) {
            if (row.st === "local") continue;
            const full = row.u.startsWith("http") ? row.u : `https://${row.u}`;
            map.set(canonicalIndexKey(full), row.s);
          }
          cachedIndex = { fetchedAt: now, byExactUrl: map };
        }
      } catch {
        // Non-fatal: keep stale cache or miss gracefully
      }
    }
  }
  return cachedIndex?.byExactUrl.get(canonicalIndexKey(canonicalUrl)) ?? null;
}

function allowedOriginsList(env: WorkerEnv): string[] {
  return (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function corsHeadersForRequest(req: Request, env: WorkerEnv): Record<string, string> {
  const origin = req.headers.get("Origin");
  const base: Record<string, string> = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    Vary: "Origin",
  };
  if (origin && allowedOriginsList(env).includes(origin)) {
    base["Access-Control-Allow-Origin"] = origin;
    base["Access-Control-Allow-Methods"] = "POST, OPTIONS";
    base["Access-Control-Allow-Headers"] = "Content-Type";
    base["Access-Control-Max-Age"] = "600";
  }
  return base;
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function checkError(
  code: CheckErrorCode,
  message: string,
  status: number,
  headers: Record<string, string>,
  retryAfterSec?: number,
): Response {
  const body: CheckErrorResponse = {
    ok: false,
    code,
    message,
    ...(retryAfterSec !== undefined ? { retryAfterSec } : {}),
  };
  return jsonResponse(body, status, headers);
}

function submitError(
  code: SubmitErrorCode,
  message: string,
  status: number,
  headers: Record<string, string>,
  retryAfterSec?: number,
): Response {
  const body: SubmitErrorResponse = {
    ok: false,
    code,
    message,
    ...(retryAfterSec !== undefined ? { retryAfterSec } : {}),
  };
  return jsonResponse(body, status, headers);
}

async function readBoundedJson(
  req: Request,
  maxBytes: number,
  timeoutMs = 2_000,
): Promise<Record<string, unknown> | null> {
  const contentLength = Number(req.headers.get("Content-Length") ?? "0");
  if (contentLength > maxBytes) return null;
  if (!req.body) return null;

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  const deadline = Date.now() + Math.max(50, timeoutMs);

  try {
    while (true) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        void reader.cancel().catch(() => {});
        return null;
      }

      let timer: ReturnType<typeof setTimeout> | undefined;
      let timedOut = false;
      const readResult = await Promise.race([
        reader.read(),
        new Promise<{ done: true; value: undefined }>((resolve) => {
          timer = setTimeout(() => {
            timedOut = true;
            resolve({ done: true, value: undefined });
          }, remainingMs);
        }),
      ]);
      if (timer !== undefined) clearTimeout(timer);

      if (timedOut) {
        // Fire-and-forget cancel so a stalling cancel() callback cannot extend past the body deadline
        void reader.cancel().catch(() => {});
        return null;
      }

      const { done, value } = readResult;
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    combined.set(c, offset);
    offset += c.byteLength;
  }
  try {
    const parsed = JSON.parse(new TextDecoder().decode(combined));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function verifyBearerToken(req: Request, expectedToken: string | undefined): boolean {
  if (!expectedToken || expectedToken.length < 16) return false;
  const auth = req.headers.get("Authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return false;
  const provided = auth.slice("Bearer ".length).trim();
  return provided.length > 0 && constantTimeEqual(provided, expectedToken);
}

function hasPublicSecretsConfigured(env: WorkerEnv): boolean {
  return Boolean(
    env.TURNSTILE_SECRET &&
      env.SUBMIT_TOKEN_SECRET &&
      env.QUOTA_HMAC_SECRET &&
      env.TURNSTILE_ALLOWED_HOSTNAMES &&
      env.ALLOWED_ORIGINS,
  );
}

function buildIneligibleReason(
  evidence: VerificationResult["admissionEvidence"],
  res: VerificationResult,
  isTunnel: boolean,
): string | null {
  if (isTunnel) {
    return "Temporary tunnel domains cannot be added to the daily leaderboard.";
  }
  if (evidence === "handshake_verified" || evidence === "oauth_mcp_strict") return null;
  if (evidence === "oauth_partial") {
    if (res.oauth.discoveryStatus === "works_with_detour") {
      return "Sign-in only works via a fallback address. Add WWW-Authenticate resource_metadata with an exact resource match to qualify automatically.";
    }
    if (res.oauth.required && !res.oauth.asmIssuerMatchesAuthServer) {
      return "Authorization server metadata issuer did not match authorization_servers[0].";
    }
    if (res.oauth.required && !res.oauth.prmResourceExactMatch) {
      return "Protected Resource Metadata resource field must match this exact endpoint URL.";
    }
    return "Sign-in discovery did not pass every strict MCP OAuth 2.1 check yet.";
  }
  if (res.httpStatus === 402) return "Payment-gated endpoints (HTTP 402) cannot join automatically.";
  if (res.status === "verified_auth_apikey") {
    return "API-key endpoints without an MCP handshake or RFC 9728 OAuth cannot join automatically.";
  }
  return "Only endpoints that confirm MCP protocol behavior can join the daily leaderboard.";
}

/**
 * Generates a realistic 256 KiB / 150-tool JSON-RPC payload for the full-pipeline
 * deployed Workers Free CPU benchmark (decoding -> JSON.parse -> analyzeTools -> computeScore -> buildCheckResult -> JSON.stringify).
 */
function build256KiBBenchmarkBytes(): Uint8Array {
  const padding = "Detailed schema guidance for deterministic MCP workspace queries. ".repeat(24);
  const tools = Array.from({ length: 150 }, (_, i) => ({
    name: `delete_or_query_item_${i}`,
    description: `Executes validated workspace action ${i}. ${padding.slice(0, 1200)}`,
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Unique resource identifier for the workspace record" },
        filter: { type: "string", description: "Optional structured filter expression for matching rows" },
        limit: { type: "integer", description: "Maximum number of items returned per page" },
        cursor: { type: "string", description: "Opaque pagination cursor returned by prior call" },
        scope: { type: "string", description: "Optional team or project namespace scope identifier" },
      },
      required: ["id"],
    },
    annotations: i % 3 === 0 ? undefined : { readOnlyHint: true, destructiveHint: false },
  }));
  const raw = JSON.stringify({ jsonrpc: "2.0", id: 2, result: { tools } });
  return new TextEncoder().encode(raw);
}

async function serveFounderModeCachedCheck(
  env: WorkerEnv,
  canonicalUrl: string,
  ipKey: string,
  now: Date,
  corsHeaders: Record<string, string>,
  fetchImpl: typeof fetch,
  sharedBudget: SharedRequestBudget,
): Promise<Response> {
  try {
    const remMs = sharedBudget.remainingMs();
    if (remMs <= 100 || !sharedBudget.tryReserve()) {
      return checkError("service_unavailable", "Live check request budget exhausted.", 503, corsHeaders);
    }
    const [res, quota] = await Promise.all([
      fetchImpl(`${env.PAGES_DATA_URL.replace(/\/$/, "")}/data/servers/foundermode.json`, {
        signal: AbortSignal.timeout(Math.min(3_500, remMs)),
      }),
      getRemainingDailyChecks(env.DB, ipKey, Number(env.PER_IP_DAILY_CHECK_CAP || "10"), now),
    ]);
    if (!res.ok) {
      return checkError(
        "service_unavailable",
        "Could not load Founder Mode's latest daily check right now.",
        503,
        corsHeaders,
      );
    }
    const detail = (await res.json()) as ServerDetailFile;
    const response: CheckResponse = {
      ok: true,
      meta: {
        source: "daily",
        provisional: false,
        canonicalUrl: detail.url || canonicalUrl,
        checkedAt: detail.checkedAt,
        scannerVersion: detail.scannerVersion || SCANNER_VERSION,
        probeColo: null,
        probeCountry: null,
        completeness: "full",
        partialCode: null,
        partialReason: null,
        existingSlug: "foundermode",
      },
      result: detail.result,
      admission: {
        evidence: detail.admissionEvidence || "oauth_mcp_strict",
        eligible: false,
        alreadyListed: true,
        alreadyPending: false,
        ineligibleReason: null,
        submitToken: null,
        submitTokenExpiresAt: null,
      },
      quota,
    };
    return jsonResponse(response, 200, corsHeaders);
  } catch {
    return checkError(
      "service_unavailable",
      "Could not load Founder Mode's latest daily check right now.",
      503,
      corsHeaders,
    );
  }
}

export async function handleWorkerRequest(
  req: Request,
  env: WorkerEnv,
  deps: { fetchImpl?: typeof fetch; now?: Date; colo?: string | null } = {},
): Promise<Response> {
  const requestStartedAt = Date.now();
  const fetchImpl = deps.fetchImpl ?? fetch;
  const now = deps.now ?? new Date();
  const url = new URL(req.url);
  const path = url.pathname;

  if (req.method === "GET" && path === "/healthz") {
    return jsonResponse(
      { ok: true, service: "mcp-verify-api", version: SCANNER_VERSION },
      200,
      { "Cache-Control": "no-store" },
    );
  }

  // Internal endpoints (separate least-privilege read vs sync tokens, zero browser CORS)
  if (path.startsWith("/internal/")) {
    const internalHeaders = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };

    if (req.method === "GET" && path === "/internal/community") {
      if (!verifyBearerToken(req, env.COMMUNITY_READ_TOKEN)) {
        return jsonResponse({ ok: false, error: "Unauthorized" }, 401, internalHeaders);
      }
      const feed = await getCommunityFeedForDailyRun(env.DB, now);
      return jsonResponse({ ok: true, ...feed }, 200, internalHeaders);
    }

    if (req.method === "POST" && path === "/internal/stage-sync") {
      if (!verifyBearerToken(req, env.COMMUNITY_READ_TOKEN)) {
        return jsonResponse({ ok: false, error: "Unauthorized" }, 401, internalHeaders);
      }
      const payload = (await readBoundedJson(req, 512_000)) as SyncResultsPayload | null;
      if (
        !payload ||
        typeof payload.generationId !== "string" ||
        !payload.generationId ||
        !Array.isArray(payload.outcomes)
      ) {
        return jsonResponse({ ok: false, error: "Invalid stage-sync payload" }, 400, internalHeaders);
      }
      const result = await stageSyncBatch(
        env.DB,
        {
          generationId: payload.generationId,
          generatedAt:
            typeof payload.generatedAt === "string" && payload.generatedAt
              ? payload.generatedAt
              : now.toISOString(),
          outcomes: payload.outcomes,
        },
        now,
      );
      return jsonResponse({ ok: true, ...result }, 200, internalHeaders);
    }

    if (req.method === "POST" && path === "/internal/commit-sync") {
      if (!verifyBearerToken(req, env.COMMUNITY_SYNC_TOKEN)) {
        return jsonResponse({ ok: false, error: "Unauthorized" }, 401, internalHeaders);
      }
      const payload = (await readBoundedJson(req, 512_000)) as {
        generationId?: string;
        generatedAt?: string;
        publishedSlugs?: string[];
      } | null;
      if (
        !payload ||
        typeof payload.generationId !== "string" ||
        !payload.generationId ||
        typeof payload.generatedAt !== "string" ||
        !payload.generatedAt ||
        !Array.isArray(payload.publishedSlugs)
      ) {
        return jsonResponse(
          { ok: false, error: "Invalid commit-sync payload (requires generationId, generatedAt, publishedSlugs)" },
          400,
          internalHeaders,
        );
      }
      const result = await commitStagedSync(
        env.DB,
        {
          generationId: payload.generationId,
          generatedAt: payload.generatedAt,
          publishedSlugs: payload.publishedSlugs.filter((s): s is string => typeof s === "string"),
        },
        now,
      );
      return jsonResponse({ ok: true, ...result }, 200, internalHeaders);
    }

    if (req.method === "POST" && path === "/internal/sync-results") {
      if (!verifyBearerToken(req, env.COMMUNITY_SYNC_TOKEN)) {
        return jsonResponse({ ok: false, error: "Unauthorized" }, 401, internalHeaders);
      }
      const payload = (await readBoundedJson(req, 512_000)) as SyncResultsPayload | null;
      if (!payload || typeof payload.generationId !== "string" || !Array.isArray(payload.outcomes)) {
        return jsonResponse({ ok: false, error: "Invalid sync payload" }, 400, internalHeaders);
      }
      const result = await applySyncResults(env.DB, payload, now);
      return jsonResponse({ ok: true, ...result }, 200, internalHeaders);
    }

    if (req.method === "GET" && path === "/internal/bench") {
      if (!verifyBearerToken(req, env.COMMUNITY_READ_TOKEN)) {
        return jsonResponse({ ok: false, error: "Unauthorized" }, 401, internalHeaders);
      }
      const iters = Math.max(1, Math.min(5, Number(url.searchParams.get("iters") || "1")));
      const rawBytes = build256KiBBenchmarkBytes();
      const decoder = new TextDecoder("utf-8", { fatal: false });

      let lastOutputBytes = 0;
      let lastBillCount = 0;
      let lastToolCount = 0;
      let lastModelBytes = 0;

      const t0 = performance.now();
      for (let run = 0; run < iters; run++) {
        const decoded = decoder.decode(rawBytes);
        const parsed = JSON.parse(decoded) as { result: { tools: McpToolDefinition[] } };
        const { toolsAudit, toolFindings } = analyzeTools(parsed.result.tools, {
          maxDepth: WORKER_LIVE_BUDGET.maxSchemaDepth,
          maxStringLen: WORKER_LIVE_BUDGET.maxStringLen,
        });
        const latency = {
          samplesMs: [80, 65],
          sampleCount: 2,
          metricLabel: "fastest_of_2" as const,
          fastestMs: 65,
          medianMs: 73,
          slowestMs: 80,
          initializeMs: 80,
          toolsListMs: 95,
        };
        const headers = {
          https: true,
          hsts: false,
          xContentTypeOptions: true,
          corsAllowOrigin: null,
          serverHeader: null,
        };
        const oauth = defaultOAuthAudit();
        const fakeResult: VerificationResult = {
          id: "bench",
          slug: "bench",
          name: "mcp.bench.example",
          vendor: "mcp.bench.example",
          category: "Developer Tools",
          categoryGroup: "Developer Tools",
          description: "",
          url: "https://mcp.bench.example/mcp",
          source: "community",
          transportDeclared: "streamable-http",
          transportObserved: "streamable-http",
          authDeclared: "unknown",
          authObserved: "open",
          status: "verified_open",
          verifiedAt: now.toISOString(),
          httpStatus: 200,
          error: null,
          handshakeMode: "stateless-discover",
          protocolVersion: "2026-07-28",
          supportedProtocolVersions: ["2026-07-28"],
          serverInfo: { name: "bench", version: "1.0.0" },
          capabilities: ["tools"],
          sessionIdReturned: false,
          contentType: "application/json",
          latency,
          securityHeaders: headers,
          oauth,
          tools: toolsAudit,
          securityFindings: toolFindings,
          score: computeScore({
            status: "verified_open",
            protocolVersion: "2026-07-28",
            serverInfo: { name: "bench", version: "1.0.0" },
            capabilities: ["tools"],
            latency,
            securityHeaders: headers,
            oauth,
            tools: toolsAudit,
            securityFindings: toolFindings,
          }),
          admissionEvidence: "handshake_verified",
          completeness: "full",
          partialCode: null,
          partialReason: null,
        };
        const ui = buildCheckResult(fakeResult, true);
        const serialized = JSON.stringify(ui);
        lastOutputBytes = serialized.length;
        lastBillCount = ui.bill.length;
        lastToolCount = toolsAudit.toolCount;
        lastModelBytes = toolsAudit.modelSchemaBytes;
      }
      const elapsedMs = Math.round((performance.now() - t0) * 100) / 100;

      return jsonResponse(
        {
          ok: true,
          iterations: iters,
          inputPayloadBytes: rawBytes.byteLength,
          toolCount: lastToolCount,
          modelSchemaBytes: lastModelBytes,
          outputBytes: lastOutputBytes,
          billCount: lastBillCount,
          elapsedMs,
        },
        200,
        internalHeaders,
      );
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404, internalHeaders);
  }

  // Public browser endpoints (/v1/check, /v1/submit)
  const corsHeaders = corsHeadersForRequest(req, env);

  if (req.method === "OPTIONS" && (path === "/v1/check" || path === "/v1/submit")) {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return jsonResponse(
      { ok: false, code: "invalid_url", message: "Method not allowed." },
      405,
      corsHeaders,
    );
  }

  if (env.KILL_SWITCH === "1") {
    return path === "/v1/submit"
      ? submitError("service_paused", "Submitting is temporarily paused.", 503, corsHeaders)
      : checkError("service_paused", "Live checks are temporarily paused.", 503, corsHeaders);
  }

  // Fail closed if required secrets/config are missing (zero insecure dev fallbacks)
  if (!hasPublicSecretsConfigured(env)) {
    return path === "/v1/submit"
      ? submitError("service_unavailable", "Verification service is not configured.", 503, corsHeaders)
      : checkError("service_unavailable", "Verification service is not configured.", 503, corsHeaders);
  }

  const body = await readBoundedJson(req, MAX_REQUEST_BODY_BYTES, 2_000);
  if (!body) {
    return path === "/v1/submit"
      ? submitError(
          "invalid_or_expired_token",
          "Invalid or oversized request body.",
          400,
          corsHeaders,
        )
      : checkError("invalid_url", "Invalid or oversized request body.", 400, corsHeaders);
  }

  const cfIp = req.headers.get("CF-Connecting-IP");
  const utcDay = utcDayString(now);
  const ipKey = await computeDailyVisitorKey(cfIp, env.QUOTA_HMAC_SECRET, utcDay);

  if (path === "/v1/check") {
    // One shared aggregate request & deadline budget starting at request arrival (including body read, Turnstile, Pages, probe, redirects)
    const sharedBudget = new SharedRequestBudget(
      WORKER_LIVE_BUDGET.maxSubrequests,
      WORKER_LIVE_BUDGET.deadlineMs,
      requestStartedAt,
    );

    const rawUrl = typeof body.url === "string" ? body.url : "";
    const turnstileToken = typeof body.turnstileToken === "string" ? body.turnstileToken : "";

    const urlCheck = validatePublicUrl(rawUrl, { allowBareHost: false, allowQuery: false });
    if (!urlCheck.ok) {
      return checkError(urlCheck.code, urlCheck.message, 400, corsHeaders);
    }

    const allowedHosts = (env.TURNSTILE_ALLOWED_HOSTNAMES || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const tsCheck = await verifyTurnstileToken({
      token: turnstileToken,
      secret: env.TURNSTILE_SECRET,
      allowedHostnames: allowedHosts,
      remoteIp: cfIp,
      sharedBudget,
      fetchImpl,
    });
    if (!tsCheck.ok) {
      return checkError(
        "turnstile_failed",
        "Human verification failed. Please try again.",
        403,
        corsHeaders,
      );
    }

    const blocked = await isTargetBlocked(env.DB, urlCheck.canonicalUrl, urlCheck.hostname);
    if (blocked) {
      return checkError(
        "blocked_target",
        "This server is opted out or blocked from live checks.",
        403,
        corsHeaders,
      );
    }

    if (isFounderModeOwnHost(urlCheck.hostname)) {
      if (urlCheck.hostname === "api.foundermode.network" && urlCheck.url.pathname === "/mcp") {
        return serveFounderModeCachedCheck(
          env,
          urlCheck.canonicalUrl,
          ipKey,
          now,
          corsHeaders,
          fetchImpl,
          sharedBudget,
        );
      }
      return checkError(
        "blocked_target",
        "Founder Mode internal hosts cannot be probed directly.",
        403,
        corsHeaders,
      );
    }

    const urlHash = await sha256Hex(urlCheck.canonicalUrl);
    const quotaRes = await reserveCheckQuota(env.DB, {
      now,
      ipKey,
      urlHash,
      globalCap: Number(env.GLOBAL_DAILY_CHECK_CAP || "1000"),
      ipCap: Number(env.PER_IP_DAILY_CHECK_CAP || "10"),
      targetCooldownSec: Number(env.TARGET_COOLDOWN_SEC || "120"),
    });
    if (!quotaRes.ok) {
      return checkError(quotaRes.code, quotaRes.message, 429, corsHeaders, quotaRes.retryAfterSec);
    }

    const srv: CorpusServer = {
      id: urlHash.slice(0, 16),
      slug: urlHash.slice(0, 16),
      name: urlCheck.hostname,
      vendor: urlCheck.hostname,
      category: "Other & Vertical",
      categoryGroup: normalizeCategoryGroup("Other & Vertical", urlCheck.hostname),
      description: "",
      url: urlCheck.canonicalUrl,
      transport: urlCheck.url.pathname.endsWith("/sse") ? "sse" : "streamable-http",
      authDeclared: "unknown",
      source: "community",
    };

    const transport = createWorkerHttpTransport({
      fetchImpl,
      sharedBudget,
      isBlockedDestination: (destUrl, destHost) => isTargetBlocked(env.DB, destUrl, destHost),
    });
    const probeRes = await probeServerCore(srv, transport, {
      ...WORKER_LIVE_BUDGET,
      sharedBudget,
    });

    const [existingSlug, communityRow] = await Promise.all([
      getExistingSlugForUrl(env.PAGES_DATA_URL, urlCheck.canonicalUrl, fetchImpl, sharedBudget),
      lookupCommunityByHash(env.DB, urlHash),
    ]);

    const alreadyListed = Boolean(existingSlug) || communityRow?.status === "active";
    const resolvedSlug =
      existingSlug ?? (communityRow?.status === "active" ? communityRow.slug : null);
    const alreadyPending = !alreadyListed && communityRow?.status === "pending";

    const domainInfo = classifyDomain(urlCheck.hostname);
    const evidence = probeRes.admissionEvidence;
    const isAdmissibleTier =
      !domainInfo.isEphemeralTunnel &&
      (evidence === "handshake_verified" || evidence === "oauth_mcp_strict");
    const eligible = isAdmissibleTier && !alreadyListed && !alreadyPending;

    let submitToken: string | null = null;
    let submitTokenExpiresAt: string | null = null;
    if (eligible) {
      const signed = await signSubmitToken(
        {
          canonicalUrl: urlCheck.canonicalUrl,
          evidenceTier: evidence as "handshake_verified" | "oauth_mcp_strict",
          scannerVersion: SCANNER_VERSION,
          nowSec: Math.floor(now.getTime() / 1000),
        },
        env.SUBMIT_TOKEN_SECRET,
      );
      submitToken = signed.token;
      submitTokenExpiresAt = signed.expiresAt;
    }

    const cfObj = (req as Request & { cf?: { colo?: string } }).cf;
    const probeColo = deps.colo !== undefined ? deps.colo : (cfObj?.colo ?? null);

    const response: CheckResponse = {
      ok: true,
      meta: {
        source: "live",
        provisional: true,
        canonicalUrl: urlCheck.canonicalUrl,
        checkedAt: probeRes.verifiedAt,
        scannerVersion: SCANNER_VERSION,
        probeColo,
        probeCountry: null,
        completeness: probeRes.completeness,
        partialCode: probeRes.partialCode,
        partialReason: probeRes.partialReason,
        existingSlug: resolvedSlug,
      },
      result: buildCheckResult(probeRes, true),
      admission: {
        evidence,
        eligible,
        alreadyListed,
        alreadyPending,
        ineligibleReason: buildIneligibleReason(evidence, probeRes, domainInfo.isEphemeralTunnel),
        submitToken,
        submitTokenExpiresAt,
      },
      quota: {
        remainingToday: quotaRes.remainingToday,
        resetsAt: quotaRes.resetsAt,
      },
    };

    return jsonResponse(response, 200, corsHeaders);
  }

  if (path === "/v1/submit") {
    const rawCanonicalUrl = typeof body.canonicalUrl === "string" ? body.canonicalUrl : "";
    const rawToken = typeof body.submitToken === "string" ? body.submitToken : "";

    const urlCheck = validatePublicUrl(rawCanonicalUrl, { allowBareHost: false, allowQuery: false });
    if (!urlCheck.ok) {
      const code = urlCheck.code === "invalid_url" ? "invalid_or_expired_token" : urlCheck.code;
      return submitError(code, urlCheck.message, 400, corsHeaders);
    }

    const tokenRes = await verifySubmitToken(
      rawToken,
      urlCheck.canonicalUrl,
      env.SUBMIT_TOKEN_SECRET,
      Math.floor(now.getTime() / 1000),
    );
    if (!tokenRes.ok) {
      return submitError(
        "invalid_or_expired_token",
        "This check has expired or is invalid. Please check the server again.",
        401,
        corsHeaders,
      );
    }

    if (isFounderModeOwnHost(urlCheck.hostname)) {
      return submitError("blocked_target", "Founder Mode hosts are managed internally.", 403, corsHeaders);
    }

    const blocked = await isTargetBlocked(env.DB, urlCheck.canonicalUrl, urlCheck.hostname);
    if (blocked) {
      return submitError(
        "blocked_target",
        "This server is opted out or blocked from the leaderboard.",
        403,
        corsHeaders,
      );
    }

    const domainInfo = classifyDomain(urlCheck.hostname);
    if (domainInfo.isEphemeralTunnel) {
      return submitError(
        "ephemeral_tunnel_blocked",
        "Temporary tunnel domains cannot be added to the daily leaderboard.",
        400,
        corsHeaders,
      );
    }

    const existingSlug = await getExistingSlugForUrl(
      env.PAGES_DATA_URL,
      urlCheck.canonicalUrl,
      fetchImpl,
    );
    if (existingSlug) {
      const resp: SubmitResponse = { ok: true, status: "listed", existingSlug };
      return jsonResponse(resp, 200, corsHeaders);
    }

    const urlHash = await sha256Hex(urlCheck.canonicalUrl);
    const submitRes = await submitCommunityServer(env.DB, {
      now,
      canonicalUrl: urlCheck.canonicalUrl,
      urlHash,
      hostname: urlCheck.hostname,
      path: urlCheck.url.pathname,
      registrableDomain: domainInfo.registrableDomain,
      sharedProviderSuffix: domainInfo.sharedProviderSuffix,
      evidenceTier: tokenRes.claims.evidenceTier,
      ipKey,
      globalSubmitCap: Number(env.GLOBAL_DAILY_SUBMIT_CAP || "25"),
      ipSubmitCap: Number(env.PER_IP_DAILY_SUBMIT_CAP || "5"),
    });

    if (!submitRes.ok) {
      const status =
        submitRes.code === "rate_limited" || submitRes.code === "daily_admission_cap_reached"
          ? 429
          : submitRes.code === "blocked_target"
            ? 403
            : 400;
      return submitError(
        submitRes.code,
        submitRes.message,
        status,
        corsHeaders,
        submitRes.retryAfterSec,
      );
    }

    if (submitRes.status === "listed" && submitRes.existingSlug) {
      const resp: SubmitResponse = {
        ok: true,
        status: "listed",
        existingSlug: submitRes.existingSlug,
      };
      return jsonResponse(resp, 200, corsHeaders);
    }

    const resp: SubmitResponse = {
      ok: true,
      status: "pending",
      submissionId: submitRes.submissionId!,
      reviewEligibleAt: submitRes.reviewEligibleAt!,
      nextReviewHint:
        "Queued for our daily independent verification run (at least 6 hours after submission).",
    };
    return jsonResponse(resp, submitRes.created ? 201 : 200, corsHeaders);
  }

  return jsonResponse({ ok: false, code: "invalid_url", message: "Not found." }, 404, corsHeaders);
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    try {
      return await handleWorkerRequest(request, env);
    } catch {
      const corsHeaders = corsHeadersForRequest(request, env);
      return checkError(
        "service_unavailable",
        "The live verification service hit an unexpected error.",
        500,
        corsHeaders,
      );
    }
  },

  async scheduled(_controller: unknown, env: WorkerEnv): Promise<void> {
    await purgeExpiredQuotaCounters(env.DB, new Date());
  },
};
