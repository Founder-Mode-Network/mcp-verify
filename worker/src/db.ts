import type {
  CommunityServerEntry,
  SubmitErrorCode,
} from "../../packages/core/src/contract.ts";
import { makeSafeSlug } from "../../packages/core/src/url-policy.ts";

export interface D1RunResult {
  success: boolean;
  meta?: { changes?: number };
}

export interface D1PreparedLike {
  bind(...values: unknown[]): D1PreparedLike;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<D1RunResult>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedLike;
  batch<T = D1RunResult>(statements: D1PreparedLike[]): Promise<T[]>;
}

export const REGISTRY_ACTIVE_CAP = 1_500;
export const DOMAIN_CAP = 3;
export const SHARED_PROVIDER_CAP = 25;
export const MIN_DWELL_HOURS = 6;
export const MAX_PENDING_RETRIES = 3;
export const MAX_ACTIVE_CONSECUTIVE_FAILURES = 5;
// 23h 40m retention threshold + 15-min free cron guarantees strictly <= 86,400s (24h) physical retention even with cron jitter
export const QUOTA_RETENTION_SEC = 23 * 3600 + 40 * 60;
export const SUSPENDED_RECHECK_DAYS = 7;
export const SUSPENDED_ARCHIVE_DAYS = 30;

export function utcDayString(now = new Date()): string {
  return now.toISOString().slice(0, 10);
}

export function secondsUntilUtcMidnight(now = new Date()): {
  retryAfterSec: number;
  resetsAt: string;
} {
  const nextMidnight = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0),
  );
  const retryAfterSec = Math.max(1, Math.ceil((nextMidnight.getTime() - now.getTime()) / 1000));
  return { retryAfterSec, resetsAt: nextMidnight.toISOString() };
}

function hostBlockCandidates(hostname: string): string[] {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const labels = host.split(".").filter(Boolean);
  const out: string[] = [];
  for (let i = 0; i <= Math.max(0, labels.length - 2); i++) {
    out.push(labels.slice(i).join("."));
  }
  return out.length > 0 ? out : [host];
}

export async function isTargetBlocked(
  db: D1DatabaseLike,
  canonicalUrl: string,
  hostname: string,
): Promise<boolean> {
  const hostCandidates = hostBlockCandidates(hostname);
  const placeholders = hostCandidates.map(() => "?").join(", ");
  const row = await db
    .prepare(
      `SELECT target_key FROM blocklist
       WHERE (target_type = 'url' AND target_key = ?)
          OR (target_type = 'host' AND RTRIM(LOWER(target_key), '.') IN (${placeholders}))
       LIMIT 1`,
    )
    .bind(canonicalUrl, ...hostCandidates)
    .first();
  return row !== null;
}

/**
 * Purges expired quota counters strictly within 24 hours from immutable `created_at`:
 * - Day-scoped counters (`ip:*`, `global:*`): purged as soon as `utc_day < currentUtcDay` OR `created_at <= nowSec - 85200` (23h 40m).
 *   Because `created_at` is NEVER bumped on updates, a counter created at 00:00 and updated at 00:10 is purged at 23:45 (85,500s < 86,400s)
 *   by the free 15-minute cron (`* /15 * * * *`), guaranteeing strictly <= 86,400s physical lifetime even under cron jitter.
 * - Target cooldown counters (`target:cooldown:*`): purged after 5 minutes (`updated_at < nowSec - 300`).
 * - Also purges staged sync batches older than 7 days (`created_at < nowSec - 604800`).
 */
export async function purgeExpiredQuotaCounters(
  db: D1DatabaseLike,
  now = new Date(),
): Promise<number> {
  const nowSec = Math.floor(now.getTime() / 1000);
  const currentUtcDay = utcDayString(now);
  const dayCutoffSec = nowSec - QUOTA_RETENTION_SEC;
  const cooldownCutoffSec = nowSec - 300;
  const stagedCutoffSec = nowSec - 7 * 86_400;

  const res = await db
    .prepare(
      `DELETE FROM quota_counters
       WHERE (quota_key NOT LIKE 'target:cooldown:%' AND (utc_day < ? OR COALESCE(NULLIF(created_at, 0), updated_at) <= ?))
          OR (quota_key LIKE 'target:cooldown:%' AND updated_at < ?)`,
    )
    .bind(currentUtcDay, dayCutoffSec, cooldownCutoffSec)
    .run();

  try {
    await db
      .prepare(`DELETE FROM staged_sync_batches WHERE created_at < ?`)
      .bind(stagedCutoffSec)
      .run();
  } catch {
    // Table may not exist on older test fixtures before migration
  }

  return res.meta?.changes ?? 0;
}

export async function getRemainingDailyChecks(
  db: D1DatabaseLike,
  ipKey: string,
  ipCap: number,
  now = new Date(),
): Promise<{ remainingToday: number; resetsAt: string }> {
  const utcDay = utcDayString(now);
  const { resetsAt } = secondsUntilUtcMidnight(now);
  const row = await db
    .prepare(`SELECT count FROM quota_counters WHERE quota_key = ? LIMIT 1`)
    .bind(`ip:check:${utcDay}:${ipKey}`)
    .first<{ count: number }>();
  return {
    remainingToday: Math.max(0, ipCap - (row?.count ?? 0)),
    resetsAt,
  };
}

export type ReserveCheckQuotaResult =
  | { ok: true; remainingToday: number; resetsAt: string }
  | {
      ok: false;
      code: "global_quota_exhausted" | "rate_limited" | "target_cooldown";
      retryAfterSec: number;
      message: string;
    };

/**
 * Strictly atomic single-transaction D1 quota & cooldown reservation:
 * Inside ONE `db.batch()` SQLite transaction:
 * 1. Conditionally upserts `target:cooldown:<url_hash>` stamping a unique `:nonce` ONLY IF
 *    globalCount < globalCap AND ipCount < ipCap AND target cooldown elapsed.
 * 2. Upserts `global:check:<day>` ONLY IF step 1 stamped `:nonce` (zero leaked count on failure).
 * 3. Upserts `ip:check:<day>:<ipKey>` ONLY IF step 1 stamped `:nonce`.
 * 4. Deletes quota counters strictly older than 24 hours (`updated_at < nowSec - 86400`).
 */
export async function reserveCheckQuota(
  db: D1DatabaseLike,
  params: {
    now?: Date;
    ipKey: string;
    urlHash: string;
    globalCap: number;
    ipCap: number;
    targetCooldownSec: number;
  },
): Promise<ReserveCheckQuotaResult> {
  const now = params.now ?? new Date();
  const nowSec = Math.floor(now.getTime() / 1000);
  const cutoffSec = nowSec - QUOTA_RETENTION_SEC;
  const utcDay = utcDayString(now);
  const { retryAfterSec: midnightSec, resetsAt } = secondsUntilUtcMidnight(now);

  const globalKey = `global:check:${utcDay}`;
  const ipKey = `ip:check:${utcDay}:${params.ipKey}`;
  const targetKey = `target:cooldown:${params.urlHash}`;
  const nonce = crypto.randomUUID();

  const batchResults = await db.batch<D1RunResult>([
    db
      .prepare(
        `INSERT INTO quota_counters (quota_key, utc_day, count, created_at, updated_at, last_nonce)
         SELECT ?, ?, 1, ?, ?, ?
         WHERE COALESCE((SELECT count FROM quota_counters WHERE quota_key = ?), 0) < ?
           AND COALESCE((SELECT count FROM quota_counters WHERE quota_key = ?), 0) < ?
           AND (? - COALESCE((SELECT updated_at FROM quota_counters WHERE quota_key = ?), 0)) >= ?
         ON CONFLICT(quota_key) DO UPDATE SET
           utc_day = excluded.utc_day,
           count = quota_counters.count + 1,
           updated_at = excluded.updated_at,
           last_nonce = excluded.last_nonce
         WHERE COALESCE((SELECT count FROM quota_counters WHERE quota_key = ?), 0) < ?
           AND COALESCE((SELECT count FROM quota_counters WHERE quota_key = ?), 0) < ?
           AND (? - quota_counters.updated_at) >= ?`,
      )
      .bind(
        targetKey,
        utcDay,
        nowSec,
        nowSec,
        nonce,
        globalKey,
        params.globalCap,
        ipKey,
        params.ipCap,
        nowSec,
        targetKey,
        params.targetCooldownSec,
        globalKey,
        params.globalCap,
        ipKey,
        params.ipCap,
        nowSec,
        params.targetCooldownSec,
      ),
    db
      .prepare(
        `INSERT INTO quota_counters (quota_key, utc_day, count, created_at, updated_at, last_nonce)
         SELECT ?, ?, 1, ?, ?, ?
         WHERE EXISTS (SELECT 1 FROM quota_counters WHERE quota_key = ? AND last_nonce = ?)
         ON CONFLICT(quota_key) DO UPDATE SET
           count = quota_counters.count + 1,
           updated_at = excluded.updated_at,
           last_nonce = excluded.last_nonce`,
      )
      .bind(globalKey, utcDay, nowSec, nowSec, nonce, targetKey, nonce),
    db
      .prepare(
        `INSERT INTO quota_counters (quota_key, utc_day, count, created_at, updated_at, last_nonce)
         SELECT ?, ?, 1, ?, ?, ?
         WHERE EXISTS (SELECT 1 FROM quota_counters WHERE quota_key = ? AND last_nonce = ?)
         ON CONFLICT(quota_key) DO UPDATE SET
           count = quota_counters.count + 1,
           updated_at = excluded.updated_at,
           last_nonce = excluded.last_nonce`,
      )
      .bind(ipKey, utcDay, nowSec, nowSec, nonce, targetKey, nonce),
    db
      .prepare(
        `DELETE FROM quota_counters
         WHERE (quota_key NOT LIKE 'target:cooldown:%' AND (utc_day < ? OR COALESCE(NULLIF(created_at, 0), updated_at) <= ?))
            OR (quota_key LIKE 'target:cooldown:%' AND updated_at < ?)`,
      )
      .bind(utcDay, cutoffSec, nowSec - 300),
  ]);

  const wonReservation = (batchResults[0]?.meta?.changes ?? 0) > 0;
  if (wonReservation) {
    const ipRow = await db
      .prepare(`SELECT count FROM quota_counters WHERE quota_key = ? LIMIT 1`)
      .bind(ipKey)
      .first<{ count: number }>();
    return {
      ok: true,
      remainingToday: Math.max(0, params.ipCap - (ipRow?.count ?? 1)),
      resetsAt,
    };
  }

  // Determine exact failure reason after atomic denial
  const rows = await db
    .prepare(`SELECT quota_key, count, updated_at FROM quota_counters WHERE quota_key IN (?, ?, ?)`)
    .bind(globalKey, ipKey, targetKey)
    .all<{ quota_key: string; count: number; updated_at: number }>();

  let globalCount = 0;
  let ipCount = 0;
  let lastTargetSec = 0;
  for (const r of rows.results) {
    if (r.quota_key === globalKey) globalCount = r.count;
    else if (r.quota_key === ipKey) ipCount = r.count;
    else if (r.quota_key === targetKey) lastTargetSec = r.updated_at;
  }

  if (globalCount >= params.globalCap) {
    return {
      ok: false,
      code: "global_quota_exhausted",
      retryAfterSec: midnightSec,
      message: "Daily global live-check budget has been reached.",
    };
  }
  if (ipCount >= params.ipCap) {
    return {
      ok: false,
      code: "rate_limited",
      retryAfterSec: midnightSec,
      message: "You have reached your daily live-check limit.",
    };
  }
  const waitSec = Math.max(1, params.targetCooldownSec - Math.max(0, nowSec - lastTargetSec));
  return {
    ok: false,
    code: "target_cooldown",
    retryAfterSec: waitSec,
    message: `This server was just checked. Wait ${waitSec} seconds before checking again.`,
  };
}

export async function lookupCommunityByHash(
  db: D1DatabaseLike,
  urlHash: string,
): Promise<{
  id: string;
  slug: string;
  status: CommunityServerEntry["status"];
  created_at: string;
} | null> {
  return db
    .prepare(
      `SELECT id, slug, status, created_at FROM community_servers WHERE url_hash = ? LIMIT 1`,
    )
    .bind(urlHash)
    .first<{
      id: string;
      slug: string;
      status: CommunityServerEntry["status"];
      created_at: string;
    }>();
}

export type SubmitCommunityResult =
  | {
      ok: true;
      created: boolean;
      status: "pending" | "listed";
      submissionId?: string;
      reviewEligibleAt?: string;
      existingSlug?: string;
    }
  | {
      ok: false;
      code: SubmitErrorCode;
      message: string;
      retryAfterSec?: number;
    };

/**
 * Strictly atomic single-transaction D1 community admission:
 * Inside ONE `db.batch()` transaction:
 * 1. Inserts (or re-queues rejected/suspended) into `community_servers` ONLY IF all caps
 *    (blocklist, registry 1,500, domain 3, provider 25, daily global 25, daily IP 5) hold!
 * 2. Increments `global:submit` and `ip:submit` ONLY IF step 1 actually wrote this request's nonce/id!
 * Under concurrent duplicate or domain-cap bursts, zero extra rows can slip through and zero
 * extra submit quotas are ever burned.
 */
export async function submitCommunityServer(
  db: D1DatabaseLike,
  params: {
    now?: Date;
    canonicalUrl: string;
    urlHash: string;
    hostname: string;
    path: string;
    registrableDomain: string;
    sharedProviderSuffix: string | null;
    evidenceTier: "handshake_verified" | "oauth_mcp_strict";
    ipKey: string;
    globalSubmitCap: number;
    ipSubmitCap: number;
  },
): Promise<SubmitCommunityResult> {
  const now = params.now ?? new Date();
  const nowIso = now.toISOString();
  const nowSec = Math.floor(now.getTime() / 1000);
  const utcDay = utcDayString(now);
  const { retryAfterSec: midnightSec } = secondsUntilUtcMidnight(now);

  // Fast-path duplicate check (non-binding; re-enforced atomically inside SQLite transaction below)
  const preExisting = await lookupCommunityByHash(db, params.urlHash);
  if (preExisting) {
    if (preExisting.status === "blocked") {
      return { ok: false, code: "blocked_target", message: "This server is blocked from the leaderboard." };
    }
    if (preExisting.status === "active") {
      return { ok: true, created: false, status: "listed", existingSlug: preExisting.slug };
    }
    if (preExisting.status === "pending") {
      return {
        ok: true,
        created: false,
        status: "pending",
        submissionId: preExisting.id,
        reviewEligibleAt: new Date(
          new Date(preExisting.created_at).getTime() + MIN_DWELL_HOURS * 3600 * 1000,
        ).toISOString(),
      };
    }
  }

  const globalSubmitKey = `global:submit:${utcDay}`;
  const ipSubmitKey = `ip:submit:${utcDay}:${params.ipKey}`;
  const submissionId = `sub_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const slug = makeSafeSlug(params.hostname, params.path, params.urlHash);
  const hostCandidates = hostBlockCandidates(params.hostname);
  const blockPlaceholders = hostCandidates.map(() => "?").join(", ");
  const reviewEligibleAt = new Date(
    now.getTime() + MIN_DWELL_HOURS * 3600 * 1000,
  ).toISOString();

  const isRequeue =
    preExisting !== null &&
    (preExisting.status === "rejected" || preExisting.status === "suspended");

  const capPredicatesSql = `
    NOT EXISTS (
      SELECT 1 FROM blocklist
      WHERE (target_type = 'url' AND target_key = ?)
         OR (target_type = 'host' AND target_key IN (${blockPlaceholders}))
    )
    AND (SELECT COUNT(*) FROM community_servers WHERE status IN ('pending', 'active')) < ?
    AND (SELECT COUNT(*) FROM community_servers WHERE registrable_domain = ? AND status IN ('pending', 'active')) < ?
    AND (? IS NULL OR (SELECT COUNT(*) FROM community_servers WHERE shared_provider_suffix = ? AND status IN ('pending', 'active')) < ?)
    AND COALESCE((SELECT count FROM quota_counters WHERE quota_key = ?), 0) < ?
    AND COALESCE((SELECT count FROM quota_counters WHERE quota_key = ?), 0) < ?
  `;

  const capPredicateBinds = [
    params.canonicalUrl,
    ...hostCandidates,
    REGISTRY_ACTIVE_CAP,
    params.registrableDomain,
    DOMAIN_CAP,
    params.sharedProviderSuffix,
    params.sharedProviderSuffix,
    SHARED_PROVIDER_CAP,
    globalSubmitKey,
    params.globalSubmitCap,
    ipSubmitKey,
    params.ipSubmitCap,
  ];

  const writeStmt = isRequeue
    ? db
        .prepare(
          `UPDATE community_servers
           SET status = 'pending',
               evidence_tier = ?,
               created_at = ?,
               updated_at = ?,
               suspended_at = NULL,
               pending_retries = 0,
               consecutive_failures = 0,
               last_generation_id = ?
           WHERE id = ?
             AND status IN ('rejected', 'suspended')
             AND ${capPredicatesSql}`,
        )
        .bind(
          params.evidenceTier,
          nowIso,
          nowIso,
          submissionId,
          preExisting!.id,
          ...capPredicateBinds,
        )
    : db
        .prepare(
          `INSERT INTO community_servers (
             id, slug, canonical_url, url_hash, hostname, registrable_domain,
             shared_provider_suffix, status, evidence_tier, created_at, updated_at, last_generation_id
           )
           SELECT ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?
           WHERE NOT EXISTS (SELECT 1 FROM community_servers WHERE url_hash = ?)
             AND ${capPredicatesSql}`,
        )
        .bind(
          submissionId,
          slug,
          params.canonicalUrl,
          params.urlHash,
          params.hostname,
          params.registrableDomain,
          params.sharedProviderSuffix,
          params.evidenceTier,
          nowIso,
          nowIso,
          submissionId,
          params.urlHash,
          ...capPredicateBinds,
        );

  const batchResults = await db.batch<D1RunResult>([
    writeStmt,
    db
      .prepare(
        `INSERT INTO quota_counters (quota_key, utc_day, count, created_at, updated_at, last_nonce)
         SELECT ?, ?, 1, ?, ?, ?
         WHERE EXISTS (SELECT 1 FROM community_servers WHERE last_generation_id = ? AND status = 'pending')
         ON CONFLICT(quota_key) DO UPDATE SET
           count = quota_counters.count + 1,
           updated_at = excluded.updated_at,
           last_nonce = excluded.last_nonce`,
      )
      .bind(globalSubmitKey, utcDay, nowSec, nowSec, submissionId, submissionId),
    db
      .prepare(
        `INSERT INTO quota_counters (quota_key, utc_day, count, created_at, updated_at, last_nonce)
         SELECT ?, ?, 1, ?, ?, ?
         WHERE EXISTS (SELECT 1 FROM community_servers WHERE last_generation_id = ? AND status = 'pending')
         ON CONFLICT(quota_key) DO UPDATE SET
           count = quota_counters.count + 1,
           updated_at = excluded.updated_at,
           last_nonce = excluded.last_nonce`,
      )
      .bind(ipSubmitKey, utcDay, nowSec, nowSec, submissionId, submissionId),
  ]);

  if ((batchResults[0]?.meta?.changes ?? 0) > 0) {
    return {
      ok: true,
      created: true,
      status: "pending",
      submissionId: isRequeue ? preExisting!.id : submissionId,
      reviewEligibleAt,
    };
  }

  // Transaction wrote 0 rows — inspect exact reason (concurrent duplicate or specific cap)
  const afterRow = await lookupCommunityByHash(db, params.urlHash);
  if (afterRow) {
    if (afterRow.status === "blocked") {
      return { ok: false, code: "blocked_target", message: "This server is blocked from the leaderboard." };
    }
    if (afterRow.status === "active") {
      return { ok: true, created: false, status: "listed", existingSlug: afterRow.slug };
    }
    if (afterRow.status === "pending") {
      return {
        ok: true,
        created: false,
        status: "pending",
        submissionId: afterRow.id,
        reviewEligibleAt: new Date(
          new Date(afterRow.created_at).getTime() + MIN_DWELL_HOURS * 3600 * 1000,
        ).toISOString(),
      };
    }
  }

  if (await isTargetBlocked(db, params.canonicalUrl, params.hostname)) {
    return { ok: false, code: "blocked_target", message: "This server is blocked from the leaderboard." };
  }

  const [counts, domainRow, providerRow, quotaRows] = await Promise.all([
    db
      .prepare(`SELECT COUNT(*) AS cnt FROM community_servers WHERE status IN ('pending', 'active')`)
      .first<{ cnt: number }>(),
    db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM community_servers WHERE registrable_domain = ? AND status IN ('pending', 'active')`,
      )
      .bind(params.registrableDomain)
      .first<{ cnt: number }>(),
    params.sharedProviderSuffix
      ? db
          .prepare(
            `SELECT COUNT(*) AS cnt FROM community_servers WHERE shared_provider_suffix = ? AND status IN ('pending', 'active')`,
          )
          .bind(params.sharedProviderSuffix)
          .first<{ cnt: number }>()
      : Promise.resolve({ cnt: 0 }),
    db
      .prepare(`SELECT quota_key, count FROM quota_counters WHERE quota_key IN (?, ?)`)
      .bind(globalSubmitKey, ipSubmitKey)
      .all<{ quota_key: string; count: number }>(),
  ]);

  if ((counts?.cnt ?? 0) >= REGISTRY_ACTIVE_CAP) {
    return {
      ok: false,
      code: "registry_full",
      retryAfterSec: midnightSec,
      message: "The community leaderboard registry has reached its current capacity.",
    };
  }
  if ((domainRow?.cnt ?? 0) >= DOMAIN_CAP) {
    return {
      ok: false,
      code: "domain_cap_reached",
      retryAfterSec: midnightSec,
      message: `At most ${DOMAIN_CAP} servers per domain can be listed.`,
    };
  }
  if (params.sharedProviderSuffix && (providerRow?.cnt ?? 0) >= SHARED_PROVIDER_CAP) {
    return {
      ok: false,
      code: "provider_cap_reached",
      retryAfterSec: midnightSec,
      message: `At most ${SHARED_PROVIDER_CAP} servers from ${params.sharedProviderSuffix} can be listed.`,
    };
  }

  let globalSubmits = 0;
  let ipSubmits = 0;
  for (const q of quotaRows.results) {
    if (q.quota_key === globalSubmitKey) globalSubmits = q.count;
    else if (q.quota_key === ipSubmitKey) ipSubmits = q.count;
  }

  if (globalSubmits >= params.globalSubmitCap) {
    return {
      ok: false,
      code: "daily_admission_cap_reached",
      retryAfterSec: midnightSec,
      message: `Daily limit of ${params.globalSubmitCap} new community submissions has been reached.`,
    };
  }
  return {
    ok: false,
    code: "rate_limited",
    retryAfterSec: midnightSec,
    message: "You have reached today's submission limit.",
  };
}

/**
 * Returns daily-eligible community rows:
 * - All `active` servers
 * - `pending` servers past the 6-hour minimum dwell
 * - `suspended` servers due for weekly recheck (within 30-day archive window)
 * Plus the complete opt-out/abuse blocklist.
 */
export async function getCommunityFeedForDailyRun(
  db: D1DatabaseLike,
  now = new Date(),
): Promise<{
  servers: CommunityServerEntry[];
  blockedHosts: string[];
  blockedUrls: string[];
  capacity: {
    activeOrPendingGlobal: number;
    byDomain: Record<string, number>;
    byProvider: Record<string, number>;
  };
}> {
  const dwellCutoffIso = new Date(
    now.getTime() - MIN_DWELL_HOURS * 3600 * 1000,
  ).toISOString();
  const weeklyRecheckCutoffIso = new Date(
    now.getTime() - SUSPENDED_RECHECK_DAYS * 86400 * 1000,
  ).toISOString();
  const archiveCutoffIso = new Date(
    now.getTime() - SUSPENDED_ARCHIVE_DAYS * 86400 * 1000,
  ).toISOString();

  // Archive suspended servers that stayed dead > 30 days
  await db
    .prepare(
      `UPDATE community_servers
       SET status = 'rejected', updated_at = ?
       WHERE status = 'suspended'
         AND COALESCE(suspended_at, updated_at) <= ?`,
    )
    .bind(now.toISOString(), archiveCutoffIso)
    .run();

  const [serverRows, blockRows, domainCapRows, providerCapRows] = await Promise.all([
    db
      .prepare(
        `SELECT id, slug, canonical_url, hostname, registrable_domain, shared_provider_suffix,
                status, evidence_tier, created_at, consecutive_failures, pending_retries, last_checked_at
         FROM community_servers
         WHERE status = 'active'
            OR (status = 'pending' AND created_at <= ?)
            OR (
              status = 'suspended'
              AND (last_checked_at IS NULL OR last_checked_at <= ?)
              AND (SELECT COUNT(*) FROM community_servers cs WHERE cs.status IN ('pending', 'active')) < ?
              AND (SELECT COUNT(*) FROM community_servers cs WHERE cs.registrable_domain = community_servers.registrable_domain AND cs.status IN ('pending', 'active')) < ?
              AND (
                community_servers.shared_provider_suffix IS NULL
                OR (SELECT COUNT(*) FROM community_servers cs WHERE cs.shared_provider_suffix = community_servers.shared_provider_suffix AND cs.status IN ('pending', 'active')) < ?
              )
            )
         ORDER BY created_at ASC
         LIMIT ?`,
      )
      .bind(
        dwellCutoffIso,
        weeklyRecheckCutoffIso,
        REGISTRY_ACTIVE_CAP,
        DOMAIN_CAP,
        SHARED_PROVIDER_CAP,
        REGISTRY_ACTIVE_CAP + 100,
      )
      .all<{
        id: string;
        slug: string;
        canonical_url: string;
        hostname: string;
        registrable_domain: string;
        shared_provider_suffix: string | null;
        status: CommunityServerEntry["status"];
        evidence_tier: CommunityServerEntry["evidenceTier"];
        created_at: string;
        consecutive_failures: number;
        pending_retries: number;
        last_checked_at: string | null;
      }>(),
    db
      .prepare(`SELECT target_key, target_type FROM blocklist`)
      .all<{ target_key: string; target_type: "host" | "url" }>(),
    db
      .prepare(
        `SELECT registrable_domain AS k, COUNT(*) AS cnt
         FROM community_servers
         WHERE status IN ('pending', 'active')
         GROUP BY registrable_domain`,
      )
      .all<{ k: string; cnt: number }>(),
    db
      .prepare(
        `SELECT shared_provider_suffix AS k, COUNT(*) AS cnt
         FROM community_servers
         WHERE status IN ('pending', 'active') AND shared_provider_suffix IS NOT NULL
         GROUP BY shared_provider_suffix`,
      )
      .all<{ k: string; cnt: number }>(),
  ]);

  const servers: CommunityServerEntry[] = serverRows.results.map((r) => ({
    id: r.id,
    slug: r.slug,
    canonicalUrl: r.canonical_url,
    hostname: r.hostname,
    registrableDomain: r.registrable_domain,
    sharedProviderSuffix: r.shared_provider_suffix,
    status: r.status,
    evidenceTier: r.evidence_tier,
    createdAt: r.created_at,
    consecutiveFailures: r.consecutive_failures,
    pendingRetries: r.pending_retries,
    lastCheckedAt: r.last_checked_at,
  }));

  const blockedHosts: string[] = [];
  const blockedUrls: string[] = [];
  for (const b of blockRows.results) {
    if (b.target_type === "host") blockedHosts.push(b.target_key);
    else blockedUrls.push(b.target_key);
  }

  // Exact aggregate counts across ALL pending (<6h included!) + active rows (zero private URLs/IDs exposed)
  let activeOrPendingGlobal = 0;
  const byDomain: Record<string, number> = {};
  for (const r of domainCapRows.results) {
    byDomain[r.k] = r.cnt;
    activeOrPendingGlobal += r.cnt;
  }
  const byProvider: Record<string, number> = {};
  for (const r of providerCapRows.results) {
    byProvider[r.k] = r.cnt;
  }

  return {
    servers,
    blockedHosts,
    blockedUrls,
    capacity: { activeOrPendingGlobal, byDomain, byProvider },
  };
}

export interface SyncResultsPayload {
  generationId: string;
  generatedAt: string;
  outcomes: Array<{
    id: string;
    previousStatus: CommunityServerEntry["status"];
    outcome: "verified_eligible" | "transient_failure" | "ineligible";
  }>;
  /** Optional list of slugs confirmed live in published index.json (filters promotions cleanly) */
  publishedSlugs?: string[];
}

/**
 * Append-only durable staging of opaque daily probe outcomes by the unprivileged `probe` job.
 * Cannot mutate `community_servers`, `blocklist`, `quota_counters`, or `sync_generations`.
 * Ignores attempts to overwrite an already-committed generation.
 */
export async function stageSyncBatch(
  db: D1DatabaseLike,
  payload: SyncResultsPayload,
  now = new Date(),
): Promise<{ staged: boolean; alreadyCommitted: boolean }> {
  const existingCommitted = await db
    .prepare(`SELECT generation_id FROM sync_generations WHERE generation_id = ? LIMIT 1`)
    .bind(payload.generationId)
    .first();
  if (existingCommitted) {
    return { staged: false, alreadyCommitted: true };
  }

  const nowSec = Math.floor(now.getTime() / 1000);
  // Strictly write-once per generationId: NEVER overwrite an already-staged batch
  const res = await db
    .prepare(
      `INSERT OR IGNORE INTO staged_sync_batches (generation_id, generated_at, payload_json, created_at)
       VALUES (?, ?, ?, ?)`,
    )
    .bind(
      payload.generationId,
      payload.generatedAt,
      JSON.stringify({
        generationId: payload.generationId,
        generatedAt: payload.generatedAt,
        outcomes: payload.outcomes,
      }),
      nowSec,
    )
    .run();

  return { staged: (res.meta?.changes ?? 0) > 0, alreadyCommitted: false };
}

/**
 * Strictly atomic, concurrency-safe & idempotent post-publish D1 state sync:
 * - Inserts `sync_generations` FIRST (WITHOUT `OR IGNORE`) inside `db.batch()`:
 *   any concurrent or duplicate replay hits UNIQUE constraint and rolls back the entire batch!
 * - Enforces:
 *   1. Epoch & dwell guards: `created_at <= generatedAt` for all rows and `created_at <= generatedAt - 6h` for `pending` rows
 *      (prevents an older generation from activating a newer requeue before its 6-hour dwell).
 *   2. Live `blocklist` exclusion: `NOT EXISTS (SELECT 1 FROM blocklist ...)` checked atomically on activation
 *      (prevents an endpoint or host opted out between probe and publish from ever becoming active).
 *   3. Capacity re-validation on `'suspended'` recovery: re-checks global (1,500), domain (3), and shared-provider (25) caps
 *      atomically before promoting a suspended server back to `'active'`.
 *   4. Never overwrites `'blocked'`.
 */
export async function applySyncResults(
  db: D1DatabaseLike,
  payload: SyncResultsPayload,
  now = new Date(),
): Promise<{ alreadySynced: boolean; updated: number }> {
  const nowIso = now.toISOString();
  const generatedMs = new Date(payload.generatedAt).getTime();
  const safeGeneratedMs = Number.isFinite(generatedMs) ? generatedMs : now.getTime();
  const dwellCutoffIso = new Date(safeGeneratedMs - MIN_DWELL_HOURS * 3600 * 1000).toISOString();

  const seenIds = new Set<string>();
  const dedupedOutcomes = payload.outcomes.filter((o) => {
    if (seenIds.has(o.id)) return false;
    seenIds.add(o.id);
    return true;
  });

  const hasPublishedSlugFilter = Array.isArray(payload.publishedSlugs);
  const publishedSlugSet = hasPublishedSlugFilter ? new Set(payload.publishedSlugs) : null;

  // Map existing community IDs -> slugs in one read so `publishedSlugs` strictly gates promotions on nonempty batches too
  const idToSlug = new Map<string, string>();
  if (hasPublishedSlugFilter && dedupedOutcomes.length > 0) {
    const existingRows = await db
      .prepare(`SELECT id, slug FROM community_servers WHERE status IN ('pending', 'active', 'suspended')`)
      .all<{ id: string; slug: string }>();
    for (const r of existingRows.results) {
      idToSlug.set(r.id, r.slug);
    }
  }

  const notInBlocklistSql = `NOT EXISTS (
    SELECT 1 FROM blocklist b
    WHERE (b.target_type = 'url' AND b.target_key = community_servers.canonical_url)
       OR (b.target_type = 'host' AND (
            RTRIM(LOWER(community_servers.hostname), '.') = RTRIM(LOWER(b.target_key), '.')
            OR RTRIM(LOWER(community_servers.hostname), '.') LIKE ('%.' || RTRIM(LOWER(b.target_key), '.'))
          ))
  )`;

  const stmts: D1PreparedLike[] = [
    // Atomic deduplication barrier: fails & rolls back entire batch on concurrent/duplicate replay
    db
      .prepare(
        `INSERT INTO sync_generations (generation_id, synced_at, outcomes_count)
         VALUES (?, ?, ?)`,
      )
      .bind(payload.generationId, nowIso, dedupedOutcomes.length),
  ];

  for (const item of dedupedOutcomes) {
    if (item.outcome === "verified_eligible") {
      // If live Pages `publishedSlugs` were supplied, NEVER activate a server that wasn't actually published!
      if (hasPublishedSlugFilter && publishedSlugSet) {
        const rowSlug = idToSlug.get(item.id);
        if (!rowSlug || !publishedSlugSet.has(rowSlug)) {
          continue;
        }
      }
      // 1. Refresh already-active rows (still guarded against opt-out blocklist, stale generation, and newer requeue)
      stmts.push(
        db
          .prepare(
            `UPDATE community_servers
             SET suspended_at = NULL,
                 consecutive_failures = 0,
                 pending_retries = 0,
                 last_checked_at = ?,
                 updated_at = ?,
                 last_generation_id = ?
             WHERE id = ?
               AND status = 'active'
               AND ${notInBlocklistSql}
               AND created_at <= ?
               AND (last_generation_id IS NULL OR last_generation_id != ?)
               AND (last_checked_at IS NULL OR last_checked_at < ?)`,
          )
          .bind(
            payload.generatedAt,
            nowIso,
            payload.generationId,
            item.id,
            payload.generatedAt,
            payload.generationId,
            payload.generatedAt,
          ),
      );

      // 2. Promote `pending` -> `active` ONLY if >= 6h dwell elapsed before generatedAt AND not opted out
      stmts.push(
        db
          .prepare(
            `UPDATE community_servers
             SET status = 'active',
                 suspended_at = NULL,
                 consecutive_failures = 0,
                 pending_retries = 0,
                 last_checked_at = ?,
                 updated_at = ?,
                 last_generation_id = ?
             WHERE id = ?
               AND status = 'pending'
               AND ${notInBlocklistSql}
               AND created_at <= ?
               AND (last_generation_id IS NULL OR last_generation_id != ?)
               AND (last_checked_at IS NULL OR last_checked_at < ?)`,
          )
          .bind(
            payload.generatedAt,
            nowIso,
            payload.generationId,
            item.id,
            dwellCutoffIso,
            payload.generationId,
            payload.generatedAt,
          ),
      );

      // 3. Recover `suspended` -> `active` ONLY if ALL admission caps (registry, domain, shared provider) still have room AND not opted out
      stmts.push(
        db
          .prepare(
            `UPDATE community_servers
             SET status = 'active',
                 suspended_at = NULL,
                 consecutive_failures = 0,
                 pending_retries = 0,
                 last_checked_at = ?,
                 updated_at = ?,
                 last_generation_id = ?
             WHERE id = ?
               AND status = 'suspended'
               AND ${notInBlocklistSql}
               AND created_at <= ?
               AND (last_generation_id IS NULL OR last_generation_id != ?)
               AND (last_checked_at IS NULL OR last_checked_at < ?)
               AND (SELECT COUNT(*) FROM community_servers cs WHERE cs.status IN ('pending', 'active')) < ?
               AND (SELECT COUNT(*) FROM community_servers cs WHERE cs.registrable_domain = community_servers.registrable_domain AND cs.status IN ('pending', 'active')) < ?
               AND (
                 community_servers.shared_provider_suffix IS NULL
                 OR (SELECT COUNT(*) FROM community_servers cs WHERE cs.shared_provider_suffix = community_servers.shared_provider_suffix AND cs.status IN ('pending', 'active')) < ?
               )`,
          )
          .bind(
            payload.generatedAt,
            nowIso,
            payload.generationId,
            item.id,
            payload.generatedAt,
            payload.generationId,
            payload.generatedAt,
            REGISTRY_ACTIVE_CAP,
            DOMAIN_CAP,
            SHARED_PROVIDER_CAP,
          ),
      );
    } else if (item.previousStatus === "pending") {
      if (item.outcome === "ineligible") {
        stmts.push(
          db
            .prepare(
              `UPDATE community_servers
               SET status = 'rejected',
                   last_checked_at = ?,
                   updated_at = ?,
                   last_generation_id = ?
               WHERE id = ?
                 AND status = 'pending'
                 AND ${notInBlocklistSql}
                 AND created_at <= ?
                 AND (last_generation_id IS NULL OR last_generation_id != ?)
                 AND (last_checked_at IS NULL OR last_checked_at < ?)`,
            )
            .bind(
              payload.generatedAt,
              nowIso,
              payload.generationId,
              item.id,
              dwellCutoffIso,
              payload.generationId,
              payload.generatedAt,
            ),
        );
      } else {
        stmts.push(
          db
            .prepare(
              `UPDATE community_servers
               SET pending_retries = pending_retries + 1,
                   status = CASE WHEN pending_retries + 1 >= ? THEN 'rejected' ELSE 'pending' END,
                   last_checked_at = ?,
                   updated_at = ?,
                   last_generation_id = ?
               WHERE id = ?
                 AND status = 'pending'
                 AND ${notInBlocklistSql}
                 AND created_at <= ?
                 AND (last_generation_id IS NULL OR last_generation_id != ?)
                 AND (last_checked_at IS NULL OR last_checked_at < ?)`,
            )
            .bind(
              MAX_PENDING_RETRIES,
              payload.generatedAt,
              nowIso,
              payload.generationId,
              item.id,
              dwellCutoffIso,
              payload.generationId,
              payload.generatedAt,
            ),
        );
      }
    } else if (item.previousStatus === "active") {
      stmts.push(
        db
          .prepare(
            `UPDATE community_servers
             SET consecutive_failures = consecutive_failures + 1,
                 status = CASE WHEN consecutive_failures + 1 >= ? THEN 'suspended' ELSE 'active' END,
                 suspended_at = CASE WHEN consecutive_failures + 1 >= ? THEN ? ELSE suspended_at END,
                 last_checked_at = ?,
                 updated_at = ?,
                 last_generation_id = ?
             WHERE id = ?
               AND status = 'active'
               AND ${notInBlocklistSql}
               AND created_at <= ?
               AND (last_generation_id IS NULL OR last_generation_id != ?)
               AND (last_checked_at IS NULL OR last_checked_at < ?)`,
          )
          .bind(
            MAX_ACTIVE_CONSECUTIVE_FAILURES,
            MAX_ACTIVE_CONSECUTIVE_FAILURES,
            nowIso,
            payload.generatedAt,
            nowIso,
            payload.generationId,
            item.id,
            payload.generatedAt,
            payload.generationId,
            payload.generatedAt,
          ),
      );
    } else if (item.previousStatus === "suspended") {
      stmts.push(
        db
          .prepare(
            `UPDATE community_servers
             SET last_checked_at = ?,
                 updated_at = ?,
                 last_generation_id = ?
             WHERE id = ?
               AND status = 'suspended'
               AND ${notInBlocklistSql}
               AND created_at <= ?
               AND (last_generation_id IS NULL OR last_generation_id != ?)
               AND (last_checked_at IS NULL OR last_checked_at < ?)`,
          )
          .bind(
            payload.generatedAt,
            nowIso,
            payload.generationId,
            item.id,
            payload.generatedAt,
            payload.generationId,
            payload.generatedAt,
          ),
      );
    }
  }

  // When reconciling a live Pages deployment that had no staged batch (or whose staged batch expired),
  // promote BOTH `pending` (dwell + blocklist) AND `suspended` (caps + blocklist) rows confirmed live in `publishedSlugs`!
  if (dedupedOutcomes.length === 0 && publishedSlugSet && publishedSlugSet.size > 0) {
    for (const slug of publishedSlugSet) {
      stmts.push(
        db
          .prepare(
            `UPDATE community_servers
             SET status = 'active',
                 suspended_at = NULL,
                 consecutive_failures = 0,
                 pending_retries = 0,
                 last_checked_at = ?,
                 updated_at = ?,
                 last_generation_id = ?
             WHERE slug = ?
               AND status = 'pending'
               AND ${notInBlocklistSql}
               AND created_at <= ?
               AND (last_generation_id IS NULL OR last_generation_id != ?)
               AND (last_checked_at IS NULL OR last_checked_at < ?)`,
          )
          .bind(
            payload.generatedAt,
            nowIso,
            payload.generationId,
            slug,
            dwellCutoffIso,
            payload.generationId,
            payload.generatedAt,
          ),
      );
      stmts.push(
        db
          .prepare(
            `UPDATE community_servers
             SET status = 'active',
                 suspended_at = NULL,
                 consecutive_failures = 0,
                 pending_retries = 0,
                 last_checked_at = ?,
                 updated_at = ?,
                 last_generation_id = ?
             WHERE slug = ?
               AND status = 'suspended'
               AND ${notInBlocklistSql}
               AND created_at <= ?
               AND (last_generation_id IS NULL OR last_generation_id != ?)
               AND (last_checked_at IS NULL OR last_checked_at < ?)
               AND (SELECT COUNT(*) FROM community_servers cs WHERE cs.status IN ('pending', 'active')) < ?
               AND (SELECT COUNT(*) FROM community_servers cs WHERE cs.registrable_domain = community_servers.registrable_domain AND cs.status IN ('pending', 'active')) < ?
               AND (
                 community_servers.shared_provider_suffix IS NULL
                 OR (SELECT COUNT(*) FROM community_servers cs WHERE cs.shared_provider_suffix = community_servers.shared_provider_suffix AND cs.status IN ('pending', 'active')) < ?
               )`,
          )
          .bind(
            payload.generatedAt,
            nowIso,
            payload.generationId,
            slug,
            payload.generatedAt,
            payload.generationId,
            payload.generatedAt,
            REGISTRY_ACTIVE_CAP,
            DOMAIN_CAP,
            SHARED_PROVIDER_CAP,
          ),
      );
    }
  }

  // Clean up staged batch row inside the same atomic commit transaction
  stmts.push(
    db.prepare(`DELETE FROM staged_sync_batches WHERE generation_id = ?`).bind(payload.generationId),
  );

  try {
    await db.batch(stmts);
    return { alreadySynced: false, updated: dedupedOutcomes.length };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/UNIQUE constraint failed/i.test(msg)) {
      return { alreadySynced: true, updated: 0 };
    }
    throw err;
  }
}

/**
 * Commits a previously staged sync batch (or reconciles an unacknowledged live Pages deployment)
 * using the write-only `COMMUNITY_SYNC_TOKEN`.
 */
export async function commitStagedSync(
  db: D1DatabaseLike,
  params: {
    generationId: string;
    generatedAt?: string;
    publishedSlugs?: string[];
  },
  now = new Date(),
): Promise<{ alreadySynced: boolean; usedStagedBatch: boolean; updated: number }> {
  const already = await db
    .prepare(`SELECT generation_id FROM sync_generations WHERE generation_id = ? LIMIT 1`)
    .bind(params.generationId)
    .first();
  if (already) {
    return { alreadySynced: true, usedStagedBatch: false, updated: 0 };
  }

  const staged = await db
    .prepare(`SELECT generated_at, payload_json FROM staged_sync_batches WHERE generation_id = ? LIMIT 1`)
    .bind(params.generationId)
    .first<{ generated_at: string; payload_json: string }>();

  // Never trust an unprivileged staged timestamp over the verified live Pages timestamp, and clamp <= now
  const nowIso = now.toISOString();
  const clampToNow = (ts: string | undefined): string => {
    if (!ts) return nowIso;
    const ms = new Date(ts).getTime();
    if (!Number.isFinite(ms)) return nowIso;
    return ms > now.getTime() ? nowIso : new Date(ms).toISOString();
  };

  if (staged) {
    const parsed = JSON.parse(staged.payload_json) as SyncResultsPayload;
    const effectiveGeneratedAt = clampToNow(
      params.generatedAt ?? parsed.generatedAt ?? staged.generated_at,
    );
    const res = await applySyncResults(
      db,
      {
        generationId: params.generationId,
        generatedAt: effectiveGeneratedAt,
        outcomes: Array.isArray(parsed.outcomes) ? parsed.outcomes : [],
        publishedSlugs: params.publishedSlugs,
      },
      now,
    );
    return { alreadySynced: res.alreadySynced, usedStagedBatch: true, updated: res.updated };
  }

  const res = await applySyncResults(
    db,
    {
      generationId: params.generationId,
      generatedAt: clampToNow(params.generatedAt),
      outcomes: [],
      publishedSlugs: params.publishedSlugs,
    },
    now,
  );
  return { alreadySynced: res.alreadySynced, usedStagedBatch: false, updated: res.updated };
}
