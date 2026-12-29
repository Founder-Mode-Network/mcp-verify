import type { AdmissionEvidence, HandshakeMode, PartialCode, ScoreBreakdown } from "./types.ts";

export const SCANNER_VERSION = "2.1.0" as const;

export type UiState = "open" | "ok" | "detour" | "no" | "key" | "pay" | "down" | "local";
export type CheckUiState = Exclude<UiState, "local">;

export type CheckErrorCode =
  | "invalid_url"
  | "https_required"
  | "credentials_not_allowed"
  | "unsupported_port"
  | "query_not_allowed"
  | "private_host"
  | "blocked_target"
  | "turnstile_failed"
  | "rate_limited"
  | "target_cooldown"
  | "global_quota_exhausted"
  | "service_paused"
  | "service_unavailable";

export type SubmitErrorCode =
  | "invalid_or_expired_token"
  | "https_required"
  | "credentials_not_allowed"
  | "unsupported_port"
  | "query_not_allowed"
  | "private_host"
  | "blocked_target"
  | "ephemeral_tunnel_blocked"
  | "domain_cap_reached"
  | "provider_cap_reached"
  | "daily_admission_cap_reached"
  | "registry_full"
  | "rate_limited"
  | "service_paused"
  | "service_unavailable";

export interface CheckErrorResponse {
  ok: false;
  code: CheckErrorCode;
  message: string;
  retryAfterSec?: number;
}

export interface SubmitErrorResponse {
  ok: false;
  code: SubmitErrorCode;
  message: string;
  retryAfterSec?: number;
}

export interface BillItem {
  pts: number | null;
  title: string;
  why: string;
  fix: string;
  code: string;
  ref: string;
}

export interface SignInStep {
  status: "ok" | "mid" | "no" | "skip";
  title: string;
  target: string;
  detail: string;
}

export interface ScorePart {
  key: string;
  label: string;
  score: number;
  max: number;
  why: string;
}

export interface UiFinding {
  ruleId: string;
  key: string;
  label: string;
  pts: number;
  small: boolean;
  tools: string[];
}

export interface DownReason {
  short: string;
  title: string;
  why: string;
  fix: string;
}

export interface CheckResponse {
  ok: true;
  meta: {
    source: "live" | "daily";
    provisional: boolean;
    canonicalUrl: string;
    checkedAt: string;
    scannerVersion: string;
    probeColo: string | null;
    probeCountry: string | null;
    completeness: "full" | "partial";
    partialCode: PartialCode | null;
    partialReason: string | null;
    existingSlug: string | null;
  };
  result: {
    state: CheckUiState;
    mode: "open" | "auth-gated" | "unreachable";
    score: number | null;
    grade: ScoreBreakdown["grade"];
    httpStatus: number | null;
    protocolVersion: string | null;
    supportedProtocolVersions: string[];
    handshakeMode: HandshakeMode;
    latency: {
      fastestMs: number | null;
      medianMs: number | null;
      samplesMs: number[];
      sampleCount: number;
    };
    tools: {
      accessible: boolean;
      toolCount: number | null;
      estimatedModelTokens: number | null;
      estimatedFullTokens: number | null;
      truncated: boolean;
    };
    note: [string, string] | null;
    parts: ScorePart[];
    bill: BillItem[];
    steps: SignInStep[];
    findings: UiFinding[];
    down: DownReason | null;
  };
  admission: {
    evidence: AdmissionEvidence;
    eligible: boolean;
    alreadyListed: boolean;
    alreadyPending: boolean;
    ineligibleReason: string | null;
    submitToken: string | null;
    submitTokenExpiresAt: string | null;
  };
  quota: {
    remainingToday: number;
    resetsAt: string;
  };
}

export type SubmitResponse =
  | {
      ok: true;
      status: "pending";
      submissionId: string;
      reviewEligibleAt: string;
      nextReviewHint: string;
    }
  | {
      ok: true;
      status: "listed";
      existingSlug: string;
    };

/** Compact leaderboard row (~220 bytes) stored in `/data/index.json` */
export interface IndexRow {
  s: string;
  n: string;
  u: string;
  c: string;
  g: string;
  st: UiState;
  v: string;
  t: number | null;
  k: number | null;
  ms: number | null;
  m: number;
  w: string[];
  lo: string[];
  p: number | null;
  gr: string;
  r: number | null;
  x: string;
  d?: string;
}

export interface IndexTotals {
  all: number;
  asked: number;
  answered: number;
  down: number;
  pay: number;
  local: number;
  newest: number;
  gate: number;
  ok: number;
  detour: number;
  no: number;
  open: number;
  key: number;
  tools: number;
  midTokens: number | null;
  midMs: number | null;
  grades: Record<"A+" | "A" | "B" | "C" | "D" | "F", number>;
  downReasons: Array<[string, number]>;
  biggestFullPayload: {
    name: string;
    slug: string;
    estimatedFullTokens: number;
    estimatedModelTokens: number;
  } | null;
}

/** `/data/index.json` served by Cloudflare Pages Free */
export interface IndexFile {
  schemaVersion: "2.1.0";
  generationId: string;
  checkedAt: string;
  scannerVersion: string;
  place: string;
  probeCountry: string | null;
  totals: IndexTotals;
  rows: IndexRow[];
}

/** `/data/servers/<slug>.json` served by Cloudflare Pages Free (sanitized allowlist) */
export interface ServerDetailFile {
  schemaVersion: "2.1.0";
  generationId: string;
  checkedAt: string;
  scannerVersion: string;
  place: string;
  rank: number | null;
  scoredTotal: number;
  row: IndexRow;
  name: string;
  vendor: string;
  category: string;
  description: string;
  url: string;
  websiteUrl: string;
  repositoryUrl: string;
  source: "featured" | "awesome-remote-mcp" | "official-mcp-registry" | "community";
  admissionEvidence: AdmissionEvidence;
  result: CheckResponse["result"];
  connection: {
    serverInfo: string;
    capabilities: string[];
    contentType: string;
    https: boolean;
    hsts: boolean;
    nosniff: boolean;
    sessionIdReturned: boolean;
    modelSchemaKb: number;
    fullSchemaKb: number;
    scopes: string[];
    quietSignIn: boolean;
  };
  staticPackage: {
    registryType: string;
    packageIdentifier: string;
    requiresApiKey: boolean;
    version: string;
  } | null;
  /** Compact tuple per tool: [safeName, modelTokens, docProps, propCount, safetyTag, fmCodes[]] */
  toolsTable: Array<[string, number, number, number, string, string[]]>;
}

export type CommunityServerStatus = "pending" | "active" | "suspended" | "rejected" | "blocked";

export interface CommunityServerEntry {
  id: string;
  slug: string;
  canonicalUrl: string;
  hostname: string;
  registrableDomain: string;
  sharedProviderSuffix: string | null;
  status: CommunityServerStatus;
  evidenceTier: AdmissionEvidence;
  createdAt: string;
  consecutiveFailures: number;
  pendingRetries: number;
  lastCheckedAt: string | null;
}
