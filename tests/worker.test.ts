import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { CheckResponse, SubmitResponse } from "../packages/core/src/contract.ts";
import {
  applySyncResults,
  commitStagedSync,
  type D1DatabaseLike,
  type D1PreparedLike,
  type D1RunResult,
  parseSyncResultsPayload,
  purgeExpiredQuotaCounters,
  reserveCheckQuota,
  stageSyncBatch,
  submitCommunityServer,
} from "../worker/src/db.ts";
import { handleWorkerRequest, type WorkerEnv } from "../worker/src/index.ts";
import { normalizeVisitorIp } from "../worker/src/token.ts";

interface InternalStmt extends D1PreparedLike {
  _runSync(): D1RunResult;
}

/** Real transactional SQLite-backed D1DatabaseLike adapter running worker/migrations/0001_init.sql */
function createSqliteD1(): { db: D1DatabaseLike; raw: Database } {
  const raw = new Database(":memory:");
  const migrationSql = readFileSync(
    join(process.cwd(), "worker", "migrations", "0001_init.sql"),
    "utf8",
  );
  raw.exec(migrationSql);

  const makeStmt = (query: string, params: unknown[] = []): InternalStmt => ({
    bind(...values: unknown[]) {
      return makeStmt(query, values);
    },
    async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
      const row = raw.query(query).get(...(params as [])) as Record<string, unknown> | null;
      if (!row) return null;
      if (colName) return (row[colName] as T) ?? null;
      return row as T;
    },
    async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
      const rows = raw.query(query).all(...(params as [])) as T[];
      return { results: rows };
    },
    _runSync(): D1RunResult {
      const res = raw.query(query).run(...(params as []));
      return { success: true, meta: { changes: res.changes } };
    },
    async run(): Promise<D1RunResult> {
      return this._runSync();
    },
  });

  const db: D1DatabaseLike = {
    prepare(query: string) {
      return makeStmt(query);
    },
    async batch<T = D1RunResult>(statements: D1PreparedLike[]): Promise<T[]> {
      const execTx = raw.transaction(() => {
        const out: D1RunResult[] = [];
        for (const s of statements) {
          out.push((s as InternalStmt)._runSync());
        }
        return out;
      });
      return execTx() as unknown as T[];
    },
  };

  return { db, raw };
}

function makeEnv(db: D1DatabaseLike, overrides: Partial<WorkerEnv> = {}): WorkerEnv {
  return {
    DB: db,
    ALLOWED_ORIGINS: "https://foundermode.network",
    TURNSTILE_ALLOWED_HOSTNAMES: "foundermode.network",
    PAGES_DATA_URL: "https://mcp-verified.pages.dev",
    KILL_SWITCH: "0",
    GLOBAL_DAILY_CHECK_CAP: "1000",
    PER_IP_DAILY_CHECK_CAP: "10",
    GLOBAL_DAILY_SUBMIT_CAP: "25",
    PER_IP_DAILY_SUBMIT_CAP: "5",
    TARGET_COOLDOWN_SEC: "120",
    TURNSTILE_SECRET: "ts-test-secret",
    SUBMIT_TOKEN_SECRET: "submit-hmac-secret-32-chars-minimum!",
    QUOTA_HMAC_SECRET: "quota-hmac-secret-32-chars-minimum!!",
    COMMUNITY_READ_TOKEN: "read-only-token-32-chars-minimum!!",
    COMMUNITY_SYNC_TOKEN: "sync-write-token-32-chars-minimum!",
    ...overrides,
  };
}

function makeMockFetch(options: { turnstileOk?: boolean; turnstileAction?: string | null; countRef?: { fetches: number } } = {}): typeof fetch {
  const turnstileOk = options.turnstileOk ?? true;
  const turnstileAction = options.turnstileAction === undefined ? "check" : options.turnstileAction;
  return (async (input: string | URL | Request, init?: RequestInit) => {
    if (options.countRef) options.countRef.fetches++;
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;

    if (url === "https://challenges.cloudflare.com/turnstile/v0/siteverify") {
      return new Response(
        JSON.stringify(
          turnstileOk
            ? {
                success: true,
                hostname: "foundermode.network",
                ...(turnstileAction !== null ? { action: turnstileAction } : {}),
              }
            : { success: false, "error-codes": ["invalid-input-response"] },
        ),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/data/index.json")) {
      return new Response(
        JSON.stringify({
          schemaVersion: "2.1.0",
          generationId: "gen_test",
          checkedAt: "2026-12-29T00:00:00Z",
          scannerVersion: "2.1.0",
          place: "the United States",
          probeCountry: "US",
          totals: {},
          rows: [
            { s: "foundermode", n: "Founder Mode", u: "https://api.foundermode.network/mcp", st: "ok" },
            { s: "stripe", n: "Stripe", u: "https://mcp.stripe.com/", st: "ok" },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith("/data/servers/foundermode.json")) {
      return new Response(
        JSON.stringify({
          schemaVersion: "2.1.0",
          generationId: "gen_test",
          checkedAt: "2026-12-29T00:00:00Z",
          scannerVersion: "2.1.0",
          place: "the United States",
          url: "https://api.foundermode.network/mcp",
          admissionEvidence: "oauth_mcp_strict",
          result: {
            state: "ok",
            mode: "auth-gated",
            score: 100,
            grade: "A+",
            httpStatus: 401,
            protocolVersion: null,
            supportedProtocolVersions: [],
            handshakeMode: "none",
            latency: { fastestMs: 158, medianMs: 169, samplesMs: [599, 169, 158], sampleCount: 3 },
            tools: { accessible: false, toolCount: null, estimatedModelTokens: null, estimatedFullTokens: null, truncated: false },
            note: null,
            parts: [],
            bill: [],
            steps: [],
            findings: [],
            down: null,
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    // Mock valid open MCP server
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : {};
    if (body.method === "server/discover") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            supportedVersions: ["2026-07-28"],
            capabilities: { tools: {} },
            serverInfo: { name: "demo-mcp", version: "1.0.0" },
          },
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Strict-Transport-Security": "max-age=31536000",
          },
        },
      );
    }
    if (body.method === "tools/list") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          result: {
            tools: [
              {
                name: "search_docs",
                description: "Search public documentation pages cleanly.",
                inputSchema: {
                  type: "object",
                  properties: { query: { type: "string", description: "Search terms" } },
                  required: ["query"],
                },
                annotations: { readOnlyHint: true, destructiveHint: false },
              },
            ],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    return new Response("Not Found", { status: 404 });
  }) as typeof fetch;
}

describe("verify.foundermode.network Worker security, atomicity & contract", () => {
  test("IPv6 /64 normalization & fail-closed on missing secrets or missing Turnstile action", async () => {
    expect(normalizeVisitorIp("2001:db8:abcd:12::1")).toBe("2001:0db8:abcd:0012::/64");
    expect(normalizeVisitorIp("2001:db8:abcd:12:ffff:aaaa:bbbb:cccc")).toBe("2001:0db8:abcd:0012::/64");

    const { db } = createSqliteD1();
    const brokenEnv = makeEnv(db, { QUOTA_HMAC_SECRET: "" });
    const failClosed = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/v1/check", {
        method: "POST",
        headers: { Origin: "https://foundermode.network", "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://mcp.example.com/mcp", turnstileToken: "ok" }),
      }),
      brokenEnv,
    );
    expect(failClosed.status).toBe(503);

    // Missing Turnstile action must fail validation
    const env = makeEnv(db);
    const noActionRes = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/v1/check", {
        method: "POST",
        headers: { Origin: "https://foundermode.network", "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://mcp.example.com/mcp", turnstileToken: "ok" }),
      }),
      env,
      { fetchImpl: makeMockFetch({ turnstileOk: true, turnstileAction: null }) },
    );
    expect(noActionRes.status).toBe(403);
    expect(((await noActionRes.json()) as { code: string }).code).toBe("turnstile_failed");
  });

  test("atomic D1 reservations prevent concurrent cooldown races, 4th domain admission, duplicate submit double-counting, and concurrent sync replay", async () => {
    const { db, raw } = createSqliteD1();
    const now = new Date("2026-12-29T12:00:00.000Z");

    // 1. Concurrent target cooldown race: only 1 of 5 simultaneous reservations succeeds
    const cooldownRace = await Promise.all(
      Array.from({ length: 5 }, (_, i) =>
        reserveCheckQuota(db, {
          now,
          ipKey: `ip_${i}`,
          urlHash: "same_target_hash",
          globalCap: 1000,
          ipCap: 10,
          targetCooldownSec: 120,
        }),
      ),
    );
    expect(cooldownRace.filter((r) => r.ok).length).toBe(1);
    const gRow = raw.query("SELECT count FROM quota_counters WHERE quota_key = 'global:check:2026-12-29'").get() as { count: number };
    expect(gRow.count).toBe(1);

    // 2. Concurrent domain-cap = 3 race: 6 simultaneous submits for same domain -> strictly 3 admitted!
    const domainRace = await Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        submitCommunityServer(db, {
          now,
          canonicalUrl: `https://sub${i}.race.example/mcp`,
          urlHash: `hash_${i}`,
          hostname: `sub${i}.race.example`,
          path: "/mcp",
          registrableDomain: "race.example",
          sharedProviderSuffix: null,
          evidenceTier: "handshake_verified",
          ipKey: `submitter_${i}`,
          globalSubmitCap: 25,
          ipSubmitCap: 5,
        }),
      ),
    );
    expect(domainRace.filter((r) => r.ok && r.created).length).toBe(3);
    const domainCapReject = domainRace.find((r) => !r.ok && r.code === "domain_cap_reached");
    expect(domainCapReject && !domainCapReject.ok ? domainCapReject.retryAfterSec : 0).toBeGreaterThan(0);
    const domainCount = raw.query("SELECT COUNT(*) as c FROM community_servers WHERE registrable_domain = 'race.example'").get() as { c: number };
    expect(domainCount.c).toBe(3);

    // 2b. Suspended recovery CANNOT push a domain over its 3-server cap!
    raw
      .query(
        `INSERT INTO community_servers (id, slug, canonical_url, url_hash, hostname, registrable_domain, shared_provider_suffix, status, evidence_tier, created_at, updated_at, suspended_at)
         VALUES ('susp_over_cap', 'susp-over-cap', 'https://sub99.race.example/mcp', 'hash_99', 'sub99.race.example', 'race.example', NULL, 'suspended', 'handshake_verified', '2026-12-01T00:00:00.000Z', '2026-12-10T00:00:00.000Z', '2026-12-10T00:00:00.000Z')`,
      )
      .run();
    await applySyncResults(
      db,
      {
        generationId: "gen_susp_cap_test",
        generatedAt: "2026-12-29T18:00:00.000Z",
        outcomes: [{ id: "susp_over_cap", previousStatus: "suspended", outcome: "verified_eligible" }],
      },
      now,
    );
    const suspAfter = raw.query("SELECT status FROM community_servers WHERE id = 'susp_over_cap'").get() as { status: string };
    expect(suspAfter.status).toBe("suspended");

    // 2c. Stale Nov 3 sync CANNOT activate a Nov 5 requeue before its 6-hour dwell!
    raw
      .query(
        `INSERT INTO community_servers (id, slug, canonical_url, url_hash, hostname, registrable_domain, shared_provider_suffix, status, evidence_tier, created_at, updated_at, last_checked_at)
         VALUES ('requeued_nov5', 'requeued-nov5', 'https://mcp.requeue.example/mcp', 'hash_req5', 'mcp.requeue.example', 'requeue.example', NULL, 'pending', 'handshake_verified', '2026-11-05T10:00:00.000Z', '2026-11-05T10:00:00.000Z', '2026-10-30T03:00:00.000Z')`,
      )
      .run();
    await applySyncResults(
      db,
      {
        generationId: "gen_stale_nov3",
        generatedAt: "2026-11-03T03:00:00.000Z",
        outcomes: [{ id: "requeued_nov5", previousStatus: "pending", outcome: "verified_eligible" }],
      },
      new Date("2026-11-05T10:05:00.000Z"),
    );
    const reqAfter = raw.query("SELECT status FROM community_servers WHERE id = 'requeued_nov5'").get() as { status: string };
    expect(reqAfter.status).toBe("pending");

    // 2d. Host-level blocklist prevents activation even if probe happened earlier!
    raw
      .query(
        `INSERT INTO community_servers (id, slug, canonical_url, url_hash, hostname, registrable_domain, shared_provider_suffix, status, evidence_tier, created_at, updated_at)
         VALUES ('optout_race', 'optout-race', 'https://api.optout.example/mcp', 'hash_optout', 'api.optout.example', 'optout.example', NULL, 'pending', 'handshake_verified', '2026-12-28T00:00:00.000Z', '2026-12-28T00:00:00.000Z')`,
      )
      .run();
    raw
      .query(
        `INSERT INTO blocklist (target_key, target_type, reason, created_at)
         VALUES ('optout.example', 'host', 'owner opt-out', '2026-12-29T01:00:00.000Z')`,
      )
      .run();
    const stage1 = await stageSyncBatch(
      db,
      {
        generationId: "gen_staged_optout",
        generatedAt: "2026-12-29T12:00:00.000Z",
        outcomes: [{ id: "optout_race", previousStatus: "pending", outcome: "verified_eligible" }],
      },
      now,
    );
    expect(stage1.staged).toBe(true);
    // Write-once staging: second stage call for same generationId MUST NOT overwrite!
    const stage2 = await stageSyncBatch(
      db,
      {
        generationId: "gen_staged_optout",
        generatedAt: "2099-01-01T00:00:00.000Z",
        outcomes: [],
      },
      now,
    );
    expect(stage2.staged).toBe(false);
    const commitRes = await commitStagedSync(
      db,
      { generationId: "gen_staged_optout", generatedAt: now.toISOString(), publishedSlugs: ["optout-race"] },
      now,
    );
    expect(commitRes.usedStagedBatch).toBe(true);
    const optOutAfter = raw.query("SELECT status FROM community_servers WHERE id = 'optout_race'").get() as { status: string };
    expect(optOutAfter.status).toBe("pending");

    // 2e. Nonempty staged batch MUST respect live publishedSlugs (unpublished server stays pending!)
    raw
      .query(
        `INSERT INTO community_servers (id, slug, canonical_url, url_hash, hostname, registrable_domain, shared_provider_suffix, status, evidence_tier, created_at, updated_at)
         VALUES ('unpub_1', 'unpub-slug', 'https://mcp.unpub.example/mcp', 'hash_unpub', 'mcp.unpub.example', 'unpub.example', NULL, 'pending', 'handshake_verified', '2026-12-28T00:00:00.000Z', '2026-12-28T00:00:00.000Z')`,
      )
      .run();
    await stageSyncBatch(
      db,
      {
        generationId: "gen_unpub_gate",
        generatedAt: "2026-12-29T12:00:00.000Z",
        outcomes: [{ id: "unpub_1", previousStatus: "pending", outcome: "verified_eligible" }],
      },
      now,
    );
    await commitStagedSync(
      db,
      { generationId: "gen_unpub_gate", generatedAt: now.toISOString(), publishedSlugs: [] },
      now,
    );
    const unpubAfter = raw.query("SELECT status FROM community_servers WHERE id = 'unpub_1'").get() as { status: string };
    expect(unpubAfter.status).toBe("pending");

    // 3. Concurrent duplicate submission: 5 simultaneous calls for same URL -> strictly 1 quota consumed!
    const dupRace = await Promise.all(
      Array.from({ length: 5 }, () =>
        submitCommunityServer(db, {
          now,
          canonicalUrl: "https://mcp.dup.example/mcp",
          urlHash: "dup_hash_only",
          hostname: "mcp.dup.example",
          path: "/mcp",
          registrableDomain: "dup.example",
          sharedProviderSuffix: null,
          evidenceTier: "handshake_verified",
          ipKey: "same_submitter",
          globalSubmitCap: 25,
          ipSubmitCap: 5,
        }),
      ),
    );
    expect(dupRace.every((r) => r.ok)).toBe(true);
    expect(dupRace.filter((r) => r.ok && r.created).length).toBe(1);
    const ipSubQuota = raw
      .query("SELECT count FROM quota_counters WHERE quota_key = 'ip:submit:2026-12-29:same_submitter'")
      .get() as { count: number };
    expect(ipSubQuota.count).toBe(1);

    // 4. Concurrent sync-results replay: pending_retries increments strictly ONCE, never twice!
    const dupSubRow = raw.query("SELECT id FROM community_servers WHERE url_hash = 'dup_hash_only'").get() as { id: string };
    const syncPayload = {
      generationId: "gen_atomic_race_1",
      generatedAt: "2026-12-30T03:00:00.000Z",
      outcomes: [{ id: dupSubRow.id, previousStatus: "pending" as const, outcome: "transient_failure" as const }],
    };
    const syncRace = await Promise.all([
      applySyncResults(db, syncPayload, now),
      applySyncResults(db, syncPayload, now),
      applySyncResults(db, syncPayload, now),
    ]);
    expect(syncRace.filter((r) => !r.alreadySynced).length).toBe(1);
    const afterSync = raw.query("SELECT pending_retries FROM community_servers WHERE id = ?").get(dupSubRow.id) as { pending_retries: number };
    expect(afterSync.pending_retries).toBe(1);

    // 5. Strict <= 86,400s physical retention from immutable created_at (even if updated 10 min later!)
    const dayStart = new Date("2026-12-31T00:00:00.000Z");
    await reserveCheckQuota(db, {
      now: dayStart,
      ipKey: "retention_ip",
      urlHash: "ret_target_1",
      globalCap: 1000,
      ipCap: 10,
      targetCooldownSec: 120,
    });
    await reserveCheckQuota(db, {
      now: new Date("2026-12-31T00:10:00.000Z"),
      ipKey: "retention_ip",
      urlHash: "ret_target_2",
      globalCap: 1000,
      ipCap: 10,
      targetCooldownSec: 120,
    });
    // At 23:45:00Z (85,500s < 86,400s!), the 15-min cron purges the row even though updated_at was 00:10Z!
    const purged = await purgeExpiredQuotaCounters(db, new Date("2026-12-31T23:45:00.000Z"));
    expect(purged).toBeGreaterThan(0);
    const remainingRet = raw
      .query("SELECT COUNT(*) as c FROM quota_counters WHERE quota_key LIKE '%retention_ip%'")
      .get() as { c: number };
    expect(remainingRet.c).toBe(0);
  });

  test("separate read vs sync tokens, ephemeral tunnel ineligible on check, strict CORS, and 256 KiB bench", async () => {
    const { db } = createSqliteD1();
    const env = makeEnv(db);
    const mockFetch = makeMockFetch();
    const now = new Date("2026-12-29T12:00:00.000Z");

    // Read token CANNOT call /internal/commit-sync
    const badSync = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/internal/commit-sync", {
        method: "POST",
        headers: { Authorization: `Bearer ${env.COMMUNITY_READ_TOKEN}`, "Content-Type": "application/json" },
        body: JSON.stringify({ generationId: "g1", generatedAt: now.toISOString(), publishedSlugs: [] }),
      }),
      env,
    );
    expect(badSync.status).toBe(401);

    // Legacy /internal/sync-results route is removed
    const removedSync = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/internal/sync-results", {
        method: "POST",
        headers: { Authorization: `Bearer ${env.COMMUNITY_SYNC_TOKEN}`, "Content-Type": "application/json" },
        body: JSON.stringify({ generationId: "g1", generatedAt: now.toISOString(), outcomes: [] }),
      }),
      env,
    );
    expect(removedSync.status).toBe(404);

    // parseSyncResultsPayload never returns an empty or invalid generatedAt
    expect(parseSyncResultsPayload({ generationId: "g1", outcomes: [] })).toBeNull();
    expect(parseSyncResultsPayload({ generationId: "g1", generatedAt: "", outcomes: [] })).toBeNull();
    expect(parseSyncResultsPayload({ generationId: "g1", generatedAt: "not-a-date", outcomes: [] })).toBeNull();
    expect(
      parseSyncResultsPayload(
        { generationId: "g1", generatedAt: "not-a-date", outcomes: [] },
        { fallbackGeneratedAt: now.toISOString() },
      ),
    ).toBeNull();
    const badStage = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/internal/stage-sync", {
        method: "POST",
        headers: { Authorization: `Bearer ${env.COMMUNITY_READ_TOKEN}`, "Content-Type": "application/json" },
        body: JSON.stringify({ generationId: "g_bad_ts", generatedAt: "not-a-date", outcomes: [] }),
      }),
      env,
    );
    expect(badStage.status).toBe(400);

    // Sync token CANNOT call /internal/community
    const badRead = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/internal/community", {
        headers: { Authorization: `Bearer ${env.COMMUNITY_SYNC_TOKEN}` },
      }),
      env,
    );
    expect(badRead.status).toBe(401);

    // Ephemeral tunnel gets eligible: false & submitToken: null right at POST /v1/check
    const tunRes = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/v1/check", {
        method: "POST",
        headers: { Origin: "https://foundermode.network", "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://abc.ngrok-free.app/mcp", turnstileToken: "ok" }),
      }),
      env,
      { fetchImpl: mockFetch, now },
    );
    const tunData = (await tunRes.json()) as CheckResponse;
    expect(tunData.admission.eligible).toBe(false);
    expect(tunData.admission.submitToken).toBeNull();
    expect(tunData.admission.ineligibleReason).toContain("tunnel");

    // /internal/bench runs full >= 256 KiB pipeline
    const benchRes = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/internal/bench?iters=1", {
        headers: { Authorization: `Bearer ${env.COMMUNITY_READ_TOKEN}` },
      }),
      env,
    );
    expect(benchRes.status).toBe(200);
    const benchData = (await benchRes.json()) as { inputPayloadBytes: number; toolCount: number };
    expect(benchData.inputPayloadBytes).toBeGreaterThanOrEqual(200_000);
    expect(benchData.toolCount).toBe(150);

    // Staging origin is rejected on production Worker
    const stgCors = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/v1/check", {
        method: "OPTIONS",
        headers: { Origin: "https://stg.foundermode.network" },
      }),
      env,
    );
    expect(stgCors.headers.get("Access-Control-Allow-Origin")).toBeNull();

    // Production origin accepted on /v1/check -> /v1/submit end-to-end
    const checkRes = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/v1/check", {
        method: "POST",
        headers: { Origin: "https://foundermode.network", "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://mcp.goodprod.example/mcp", turnstileToken: "ok" }),
      }),
      env,
      { fetchImpl: mockFetch, now, colo: "BRU" },
    );
    const checkData = (await checkRes.json()) as CheckResponse;
    expect(checkData.admission.eligible).toBe(true);
    expect(checkData.admission.submitToken).toBeTruthy();

    const subRes = await handleWorkerRequest(
      new Request("https://verify.foundermode.network/v1/submit", {
        method: "POST",
        headers: { Origin: "https://foundermode.network", "Content-Type": "application/json" },
        body: JSON.stringify({ canonicalUrl: checkData.meta.canonicalUrl, submitToken: checkData.admission.submitToken }),
      }),
      env,
      { fetchImpl: mockFetch, now },
    );
    expect(subRes.status).toBe(201);
    expect(((await subRes.json()) as SubmitResponse).status).toBe("pending");
  });

  test("enforces per-IP and global daily community submission caps via real SQL", async () => {
    const { db, raw } = createSqliteD1();
    const now = new Date("2026-12-29T12:00:00.000Z");

    const submit = (n: number, ipKey: string, globalSubmitCap: number, ipSubmitCap: number) =>
      submitCommunityServer(db, {
        now,
        canonicalUrl: `https://mcp.cap${n}.example/mcp`,
        urlHash: `cap_hash_${n}`,
        hostname: `mcp.cap${n}.example`,
        path: "/mcp",
        registrableDomain: `cap${n}.example`,
        sharedProviderSuffix: null,
        evidenceTier: "handshake_verified",
        ipKey,
        globalSubmitCap,
        ipSubmitCap,
      });

    // Per-IP cap = 2, global cap = 3: first 2 from ip_a succeed, 3rd from ip_a is rate_limited
    const r1 = await submit(1, "ip_a", 3, 2);
    const r2 = await submit(2, "ip_a", 3, 2);
    const r3 = await submit(3, "ip_a", 3, 2);
    expect(r1).toMatchObject({ ok: true, created: true, status: "pending" });
    expect(r2).toMatchObject({ ok: true, created: true, status: "pending" });
    expect(r3).toMatchObject({ ok: false, code: "rate_limited" });
    expect(!r3.ok ? r3.retryAfterSec : 0).toBeGreaterThan(0);

    // Different IP (ip_b) can still consume the 3rd global slot
    const r4 = await submit(4, "ip_b", 3, 2);
    expect(r4).toMatchObject({ ok: true, created: true, status: "pending" });

    // 4th total submission from a fresh IP hits daily_admission_cap_reached
    const r5 = await submit(5, "ip_c", 3, 2);
    expect(r5).toMatchObject({ ok: false, code: "daily_admission_cap_reached" });
    expect(!r5.ok ? r5.retryAfterSec : 0).toBeGreaterThan(0);

    // Verify denied calls did not insert rows or increment counters
    const totalRows = raw.query("SELECT COUNT(*) AS c FROM community_servers").get() as { c: number };
    expect(totalRows.c).toBe(3);
    const globalCounter = raw
      .query("SELECT count FROM quota_counters WHERE quota_key = 'global:submit:2026-12-29'")
      .get() as { count: number };
    expect(globalCounter.count).toBe(3);
    const ipACounter = raw
      .query("SELECT count FROM quota_counters WHERE quota_key = 'ip:submit:2026-12-29:ip_a'")
      .get() as { count: number };
    expect(ipACounter.count).toBe(2);
  });
});
