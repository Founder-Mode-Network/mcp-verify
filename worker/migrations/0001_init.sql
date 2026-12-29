-- D1 Free Community Registry & Atomic Quota Schema for verify.foundermode.network
-- Hard $0 design: <= 4 writes per live check (~4k/day at 1,000 cap vs 100k D1 Free writes/day)
-- Zero raw visitor IPs stored; quota keys use daily rotating HMAC and expire strictly after 24h.
-- Zero private check URLs persisted anywhere in D1.

CREATE TABLE IF NOT EXISTS community_servers (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  canonical_url TEXT NOT NULL UNIQUE,
  url_hash TEXT NOT NULL UNIQUE,
  hostname TEXT NOT NULL,
  registrable_domain TEXT NOT NULL,
  shared_provider_suffix TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'suspended', 'rejected', 'blocked')),
  evidence_tier TEXT NOT NULL CHECK (evidence_tier IN ('handshake_verified', 'oauth_mcp_strict')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_checked_at TEXT,
  suspended_at TEXT,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  pending_retries INTEGER NOT NULL DEFAULT 0,
  last_generation_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_community_status_created
  ON community_servers (status, created_at);

CREATE INDEX IF NOT EXISTS idx_community_domain_status
  ON community_servers (registrable_domain, status);

CREATE INDEX IF NOT EXISTS idx_community_provider_status
  ON community_servers (shared_provider_suffix, status);

-- Atomic daily counters & target cooldowns (strict 24h TTL via updated_at epoch seconds):
--   key format:
--     'global:check:<YYYY-MM-DD>'
--     'global:submit:<YYYY-MM-DD>'
--     'ip:check:<YYYY-MM-DD>:<hmac>'
--     'ip:submit:<YYYY-MM-DD>:<hmac>'
--     'target:cooldown:<url_hash>' (last_nonce coordinates atomic 3-key reservation)
CREATE TABLE IF NOT EXISTS quota_counters (
  quota_key TEXT PRIMARY KEY,
  utc_day TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  last_nonce TEXT
);

CREATE INDEX IF NOT EXISTS idx_quota_created_at
  ON quota_counters (created_at);

CREATE INDEX IF NOT EXISTS idx_quota_updated_at
  ON quota_counters (updated_at);

-- Opt-out / abuse blocklist enforced BEFORE live checks, redirects, OAuth discovery, daily scans, and publishing.
-- Never overwritten by sync-results.
CREATE TABLE IF NOT EXISTS blocklist (
  target_key TEXT PRIMARY KEY, -- lowercase hostname (matches host + subdomains) OR exact canonical URL
  target_type TEXT NOT NULL CHECK (target_type IN ('host', 'url')),
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Tracks acknowledged publication generations for strictly atomic, idempotent POST /internal/sync-results & /internal/commit-sync
CREATE TABLE IF NOT EXISTS sync_generations (
  generation_id TEXT PRIMARY KEY,
  synced_at TEXT NOT NULL,
  outcomes_count INTEGER NOT NULL
);

-- Durable append-only staging table written by the unprivileged daily `probe` job
-- (via COMMUNITY_READ_TOKEN) so ZERO pending/rejected IDs or payloads ever enter public GitHub Artifacts
-- or GITHUB_OUTPUT/env, and so unacknowledged Pages deployments can be durably reconciled before the next batch.
CREATE TABLE IF NOT EXISTS staged_sync_batches (
  generation_id TEXT PRIMARY KEY,
  generated_at TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_staged_sync_created
  ON staged_sync_batches (created_at);
