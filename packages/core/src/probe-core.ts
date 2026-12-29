import {
  analyzeEndpointSecurity,
  analyzeTools,
  emptyToolsAudit,
  sanitizePlainText,
} from "./analyzer.ts";
import { normalizeCategoryGroup } from "./categories.ts";
import { SCANNER_VERSION } from "./contract.ts";
import { classifyDomain } from "./psl.ts";
import { computeScore } from "./scoring.ts";
import type {
  AdmissionEvidence,
  CorpusServer,
  HandshakeMode,
  HttpTransport,
  HttpTransportResponse,
  LatencyMetrics,
  McpToolDefinition,
  OAuthAudit,
  PartialCode,
  ProbeStatus,
  SecurityFinding,
  SecurityHeadersAudit,
  VerificationResult,
  WwwAuthenticateParsed,
} from "./types.ts";
import { validatePublicUrl } from "./url-policy.ts";

export const USER_AGENT = `@foundermode/mcp-verify/${SCANNER_VERSION} (+https://foundermode.network/mcp-verified/methodology)`;

export const LATEST_STATELESS_VERSION = "2026-07-28";
export const STATEFUL_VERSION_LADDER = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;

export class BudgetExhaustedError extends Error {
  constructor(
    readonly partialCode: PartialCode,
    message: string,
  ) {
    super(message);
    this.name = "BudgetExhaustedError";
  }
}

/**
 * Shared aggregate request & deadline budget across an entire invocation
 * (Turnstile, Pages lookup, every probe request, and every redirect hop).
 * Subrequests are reserved BEFORE every outbound fetch — never retrospectively.
 */
export class SharedRequestBudget {
  readonly startedAt: number;
  subrequestsUsed = 0;

  constructor(
    readonly maxSubrequests: number,
    readonly deadlineMs: number,
    startedAt = Date.now(),
  ) {
    this.startedAt = startedAt;
  }

  remainingMs(): number {
    return this.deadlineMs - (Date.now() - this.startedAt);
  }

  remainingSubrequests(): number {
    return Math.max(0, this.maxSubrequests - this.subrequestsUsed);
  }

  isExpired(): boolean {
    return this.remainingMs() <= 150;
  }

  /** Atomically reserves 1 outbound fetch BEFORE executing it. Returns false if exhausted. */
  tryReserve(): boolean {
    if (this.isExpired()) return false;
    if (this.subrequestsUsed >= this.maxSubrequests) return false;
    this.subrequestsUsed++;
    return true;
  }

  reserveOrThrow(code: PartialCode = "deadline_exceeded", reason = "Live check request budget reached."): void {
    if (this.isExpired()) {
      throw new BudgetExhaustedError("deadline_exceeded", "The live check reached its 8-second time limit.");
    }
    if (this.subrequestsUsed >= this.maxSubrequests) {
      throw new BudgetExhaustedError(code, reason);
    }
    this.subrequestsUsed++;
  }
}

export interface ProbeBudget {
  deadlineMs: number;
  requestTimeoutMs: number;
  maxSubrequests: number;
  maxRedirectsPerHop: number;
  maxHandshakeBytes: number;
  maxOAuthBytes: number;
  maxTotalToolBytes: number;
  maxToolPages: number;
  maxTools: number;
  maxSchemaDepth: number;
  maxStringLen: number;
  maxOAuthCandidates: number;
  maxOAuthOrigins: number;
  latencySamples: number;
  oauthRetries: number;
  strictPublicPolicy: boolean;
  rejectCrossOriginPostRedirects: boolean;
  allowLocal: boolean;
  /** Optional shared budget created by the Worker before Turnstile/Pages fetches */
  sharedBudget?: SharedRequestBudget;
}

export const DAILY_NODE_BUDGET: ProbeBudget = {
  deadlineMs: 45_000,
  requestTimeoutMs: 8_500,
  maxSubrequests: 40,
  maxRedirectsPerHop: 3,
  maxHandshakeBytes: 262_144,
  maxOAuthBytes: 131_072,
  maxTotalToolBytes: 2_097_152,
  maxToolPages: 5,
  maxTools: 1_000,
  maxSchemaDepth: 24,
  maxStringLen: 32_768,
  maxOAuthCandidates: 8,
  maxOAuthOrigins: 4,
  latencySamples: 3,
  oauthRetries: 2,
  strictPublicPolicy: false,
  rejectCrossOriginPostRedirects: true,
  allowLocal: false,
};

export const WORKER_LIVE_BUDGET: ProbeBudget = {
  deadlineMs: 8_000,
  requestTimeoutMs: 4_200,
  maxSubrequests: 10,
  maxRedirectsPerHop: 3,
  maxHandshakeBytes: 131_072,
  maxOAuthBytes: 65_536,
  maxTotalToolBytes: 262_144,
  maxToolPages: 2,
  maxTools: 150,
  maxSchemaDepth: 12,
  maxStringLen: 8_192,
  maxOAuthCandidates: 4,
  maxOAuthOrigins: 2,
  latencySamples: 2,
  oauthRetries: 0,
  strictPublicPolicy: true,
  rejectCrossOriginPostRedirects: true,
  allowLocal: false,
};

const MAX_SSE_PEEK_BYTES = 8_192;

class BudgetTracker {
  readonly shared: SharedRequestBudget;
  partialCode: PartialCode | null = null;
  partialReason: string | null = null;

  constructor(readonly budget: ProbeBudget) {
    this.shared =
      budget.sharedBudget ?? new SharedRequestBudget(budget.maxSubrequests, budget.deadlineMs);
  }

  remainingMs(): number {
    return this.shared.remainingMs();
  }

  isExpired(): boolean {
    return this.shared.isExpired();
  }

  hasSubrequests(minNeeded = 1): boolean {
    if (this.isExpired()) return false;
    return this.shared.remainingSubrequests() >= minNeeded;
  }

  effectiveTimeout(preferredMs: number): number {
    const rem = this.remainingMs();
    if (rem <= 100) {
      throw new BudgetExhaustedError(
        "deadline_exceeded",
        "The live check reached its total timeout.",
      );
    }
    return Math.max(1, Math.min(preferredMs, this.budget.requestTimeoutMs, rem));
  }

  markPartial(code: PartialCode, reason: string): void {
    if (!this.partialCode) {
      this.partialCode = code;
      this.partialReason = reason;
    }
  }
}

/**
 * RFC 9110 / RFC 7235 compliant multi-challenge WWW-Authenticate parser (single-pass tokenizer):
 * Extracts ONLY top-level `key=value` / `key="quoted-value"` auth-params belonging to a `Bearer`
 * challenge (outside quotes), preventing suffix spoofing, quoted-description injection, AND
 * cross-challenge bleeding from combined headers like `Bearer ..., Basic realm="..."`.
 */
export function parseWwwAuthenticate(header: string | null): WwwAuthenticateParsed | null {
  if (!header || !header.trim()) return null;
  const raw = header.trim().slice(0, 1024);
  const firstSchemeMatch = raw.match(/^([A-Za-z0-9!#$%&'*+\-.^_`|~]+)(?:\s+|$)/);
  let detectedScheme: string | null = firstSchemeMatch ? firstSchemeMatch[1] : null;
  let currentScheme = detectedScheme ? detectedScheme.toLowerCase() : "";
  const params = new Map<string, string>();

  let i = firstSchemeMatch ? firstSchemeMatch[0].length : 0;
  const len = raw.length;
  while (i < len) {
    // Skip separators (whitespace & commas)
    while (i < len && (raw[i] === " " || raw[i] === "\t" || raw[i] === ",")) i++;
    if (i >= len) break;

    // Parse RFC 9110 §5.6.2 HTTP token (either a param name OR a new challenge scheme)
    const tokStart = i;
    while (i < len && /[A-Za-z0-9!#$%&'*+\-.^_`|~]/.test(raw[i])) i++;
    const tok = raw.slice(tokStart, i);

    // Skip optional spaces
    while (i < len && (raw[i] === " " || raw[i] === "\t")) i++;

    if (i >= len || raw[i] !== "=") {
      // Any RFC 9110 HTTP token not followed by '=' starts a new challenge scheme (including schemes with dots like `Example.v1`)
      if (tok) {
        currentScheme = tok.toLowerCase();
        if (currentScheme === "bearer") {
          detectedScheme = "Bearer";
        }
      } else {
        // Skip stray non-token chars safely
        if (i < len && raw[i] !== "," && raw[i] !== " " && raw[i] !== "\t") i++;
      }
      continue;
    }

    // Consume '=' and parse param value (ALWAYS skipping quoted strings cleanly even for non-Bearer challenges)
    i++;
    while (i < len && (raw[i] === " " || raw[i] === "\t")) i++;

    let value = "";
    if (i < len && raw[i] === '"') {
      i++; // skip opening '"'
      let out = "";
      while (i < len && raw[i] !== '"') {
        if (raw[i] === "\\" && i + 1 < len) {
          out += raw[i + 1];
          i += 2;
        } else {
          out += raw[i];
          i++;
        }
      }
      if (i < len && raw[i] === '"') i++; // skip closing '"'
      value = out.slice(0, 512);
    } else {
      const valStart = i;
      while (i < len && raw[i] !== "," && raw[i] !== " " && raw[i] !== "\t") i++;
      value = raw.slice(valStart, i).slice(0, 512);
    }

    const name = tok.toLowerCase();
    // Strictly require active Bearer scheme (no fallback accepting schemeless parameters)
    if (name && !params.has(name) && currentScheme === "bearer") {
      params.set(name, value);
    }
  }

  return {
    raw,
    scheme: detectedScheme,
    resourceMetadataUrl: params.get("resource_metadata") ?? null,
    scope: params.get("scope") ?? null,
    error: params.get("error") ?? null,
    errorDescription: params.get("error_description") ?? null,
  };
}

function parseJsonRpcFromResponse(
  bodyText: string,
  contentType: string | null,
): Record<string, unknown> | null {
  const trimmed = bodyText.trim();
  if (!trimmed) return null;

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return (parsed.find((item) => item && typeof item === "object" && "jsonrpc" in item) ??
          parsed[0] ??
          null) as Record<string, unknown> | null;
      }
      return parsed as Record<string, unknown>;
    } catch {
      // fall through
    }
  }

  if ((contentType && contentType.includes("event-stream")) || trimmed.includes("data:")) {
    const lines = trimmed.split(/\r?\n/);
    for (const line of lines) {
      if (line.startsWith("data:")) {
        const payload = line.slice(5).trim();
        if (payload && payload !== "[DONE]") {
          try {
            const parsed = JSON.parse(payload);
            if (
              parsed &&
              typeof parsed === "object" &&
              ("result" in parsed || "error" in parsed || "jsonrpc" in parsed)
            ) {
              return parsed as Record<string, unknown>;
            }
          } catch {
            // continue
          }
        }
      }
    }
  }

  return null;
}

/**
 * Strict protocol-specific Tier 1 handshake validators:
 * - Stateless `server/discover` requires JSON-RPC 2.0, id===1, valid `supportedVersions`
 *   array of YYYY-MM-DD strings, AND a `capabilities` object.
 * - Stateful `initialize` requires JSON-RPC 2.0, id===1, valid `protocolVersion`,
 *   `capabilities` object, AND `serverInfo.name` non-empty string (all required by MCP spec).
 */
export function isValidStatelessDiscoverResponse(parsed: Record<string, unknown> | null): boolean {
  if (!parsed || parsed.jsonrpc !== "2.0") return false;
  if (parsed.id !== 1 && parsed.id !== "1") return false;
  const res = parsed.result;
  if (!res || typeof res !== "object" || Array.isArray(res)) return false;
  const r = res as Record<string, unknown>;

  const hasVersions =
    Array.isArray(r.supportedVersions) &&
    r.supportedVersions.length > 0 &&
    r.supportedVersions.every((v) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v));
  const hasCaps = Boolean(
    r.capabilities && typeof r.capabilities === "object" && !Array.isArray(r.capabilities),
  );
  if (!hasVersions || !hasCaps) return false;

  const meta = r._meta as Record<string, unknown> | undefined;
  const si = (meta?.["io.modelcontextprotocol/serverInfo"] ?? r.serverInfo) as
    | Record<string, unknown>
    | undefined;
  if (!si || typeof si !== "object" || Array.isArray(si)) return false;
  if (typeof si.name !== "string" || !si.name.trim()) return false;

  return true;
}

export function isValidStatefulInitializeResponse(parsed: Record<string, unknown> | null): boolean {
  if (!parsed || parsed.jsonrpc !== "2.0") return false;
  if (parsed.id !== 1 && parsed.id !== "1") return false;
  const res = parsed.result;
  if (!res || typeof res !== "object" || Array.isArray(res)) return false;
  const r = res as Record<string, unknown>;

  const validVersion =
    typeof r.protocolVersion === "string" && /^\d{4}-\d{2}-\d{2}$/.test(r.protocolVersion);
  const validCaps = Boolean(
    r.capabilities && typeof r.capabilities === "object" && !Array.isArray(r.capabilities),
  );
  const validServerInfo = Boolean(
    r.serverInfo &&
      typeof r.serverInfo === "object" &&
      !Array.isArray(r.serverInfo) &&
      typeof (r.serverInfo as Record<string, unknown>).name === "string" &&
      ((r.serverInfo as Record<string, unknown>).name as string).trim().length > 0,
  );

  return validVersion && validCaps && validServerInfo;
}

/**
 * Strict MCP-specific signal check (frozen Astra 6.3 + Neon High rule):
 * - Exact `mcp` hostname label
 * - Exact `/mcp` path segment
 * - Exact `mcp` or `mcp:*` scope
 * (DCR & CIMD alone do NOT qualify; `mcp.` prefix does NOT qualify.)
 */
function hasMcpSpecificSignal(endpointUrl: URL, oauth: OAuthAudit): boolean {
  const hostLabels = endpointUrl.hostname.toLowerCase().split(".");
  if (hostLabels.includes("mcp")) return true;

  const pathSegments = endpointUrl.pathname
    .toLowerCase()
    .split("/")
    .filter(Boolean);
  if (pathSegments.includes("mcp")) return true;

  const scopes = [
    ...(oauth.scopesSupported ?? []),
    ...(oauth.wwwAuthenticate?.scope ? oauth.wwwAuthenticate.scope.split(/\s+/) : []),
  ];
  for (const s of scopes) {
    const low = s.trim().toLowerCase();
    if (low === "mcp" || low.startsWith("mcp:")) {
      return true;
    }
  }
  return false;
}

export function computeAdmissionEvidence(params: {
  endpointUrl: URL;
  handshakeVerified: boolean;
  status: ProbeStatus;
  oauth: OAuthAudit;
}): AdmissionEvidence {
  const { endpointUrl, handshakeVerified, status, oauth } = params;

  // Ephemeral local tunnels are ALWAYS Tier 4 ineligible (never get a submitToken)
  if (classifyDomain(endpointUrl.hostname).isEphemeralTunnel) {
    return "ineligible";
  }

  if (handshakeVerified) {
    return "handshake_verified";
  }

  const rawMetaRef = oauth.wwwAuthenticate?.resourceMetadataUrl ?? "";
  const isAbsoluteHttpsMetaRef = /^https:\/\//i.test(rawMetaRef);

  if (
    oauth.required &&
    oauth.httpStatus === 401 &&
    oauth.wwwAuthenticate?.scheme?.toLowerCase() === "bearer" &&
    isAbsoluteHttpsMetaRef &&
    oauth.prmFromHeaderReachable === true &&
    oauth.prmValid &&
    oauth.prmResourceExactMatch === true &&
    oauth.asmValid &&
    oauth.asmIssuerMatchesAuthServer === true &&
    oauth.hasPkceS256 &&
    hasMcpSpecificSignal(endpointUrl, oauth)
  ) {
    return "oauth_mcp_strict";
  }

  if (
    status === "legacy_sse" ||
    (oauth.required &&
      (oauth.discoveryStatus === "works" ||
        oauth.discoveryStatus === "works_with_detour" ||
        oauth.discoveryStatus === "broken"))
  ) {
    return "oauth_partial";
  }

  return "ineligible";
}

function calcMedian(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? Math.round((sorted[mid - 1] + sorted[mid]) / 2)
    : Math.round(sorted[mid]);
}

function buildLatency(samples: number[], initMs: number | null, toolsMs: number | null): LatencyMetrics {
  const clean = samples.filter((n) => Number.isFinite(n) && n >= 0).map((n) => Math.round(n));
  const sampleCount = clean.length;
  const metricLabel: LatencyMetrics["metricLabel"] =
    sampleCount >= 3
      ? "fastest_of_3"
      : sampleCount === 2
        ? "fastest_of_2"
        : sampleCount === 1
          ? "single_sample"
          : "none";

  return {
    samplesMs: clean,
    sampleCount,
    metricLabel,
    fastestMs: sampleCount > 0 ? Math.min(...clean) : null,
    medianMs: calcMedian(clean),
    slowestMs: sampleCount > 0 ? Math.max(...clean) : null,
    initializeMs: initMs !== null ? Math.round(initMs) : null,
    toolsListMs: toolsMs !== null ? Math.round(toolsMs) : null,
  };
}

export function defaultOAuthAudit(): OAuthAudit {
  return {
    required: false,
    discoveryStatus: "not_required",
    httpStatus: null,
    wwwAuthenticate: null,
    prmCheckedUrls: [],
    prmUrl: null,
    prmHttpStatus: null,
    prmValid: false,
    prmResource: null,
    prmResourceMatchesEndpoint: false,
    prmResourceExactMatch: false,
    prmFromHeaderReachable: null,
    authorizationServers: [],
    scopesSupported: [],
    asmUrl: null,
    asmHttpStatus: null,
    asmValid: false,
    asmIssuer: null,
    asmIssuerMatchesAuthServer: false,
    hasPkceS256: false,
    hasDynamicClientRegistration: false,
    hasClientIdMetadataSupport: false,
    authorizationEndpoint: null,
    tokenEndpoint: null,
    registrationEndpoint: null,
    rfc9728Compliant: false,
    issues: [],
  };
}

function resourceMatchesEndpointRelaxed(prmResource: string, endpointUrl: URL): boolean {
  try {
    const r = new URL(prmResource);
    if (r.hostname.toLowerCase() !== endpointUrl.hostname.toLowerCase()) return false;
    const epPath = endpointUrl.pathname.replace(/\/+$/, "") || "/";
    const rPath = r.pathname.replace(/\/+$/, "") || "/";
    return rPath === epPath || epPath.startsWith(rPath);
  } catch {
    return false;
  }
}

/**
 * Literal RFC 9728 §3.3 resource identifier equality (no silent trailing-slash or path normalization).
 */
function resourceMatchesEndpointLiteral(prmResource: string, rawEndpointUrl: string): boolean {
  return prmResource === rawEndpointUrl;
}

/** Literal RFC 8414 §3.3 issuer identifier equality */
function issuerMatchesAuthServer(
  asmIssuer: string | null,
  expectedAuthServer: string | undefined,
): boolean {
  if (!asmIssuer || !expectedAuthServer) return false;
  return asmIssuer === expectedAuthServer;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchJsonSafe(
  transport: HttpTransport,
  tracker: BudgetTracker,
  url: string,
  originBudget?: { origins: Set<string>; maxOrigins: number },
): Promise<{
  status: number;
  json: Record<string, unknown> | null;
  error: string | null;
  budgetSkipped?: boolean;
}> {
  const { budget } = tracker;

  if (budget.strictPublicPolicy) {
    const check = validatePublicUrl(url, { allowQuery: false });
    if (!check.ok) {
      return { status: 0, json: null, error: check.message };
    }
  }

  const maxAttempts = 1 + budget.oauthRetries;
  const retryDelays = [0, 600, 1500];
  let lastError: string | null = null;

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (!tracker.hasSubrequests(1)) {
      return { status: 0, json: null, error: "Subrequest budget exhausted", budgetSkipped: true };
    }
    if (attempt > 0) {
      const wait = retryDelays[attempt] ?? 1000;
      if (tracker.remainingMs() <= wait + 500) break;
      await sleep(wait);
    }

    try {
      // If transport does not share `tracker.shared` (e.g. Node CLI / unit test mock), reserve here!
      if (!budget.sharedBudget) {
        tracker.shared.reserveOrThrow("oauth_budget_cap", "OAuth discovery request budget reached.");
      }
      const res = await transport.request(url, {
        method: "GET",
        headers: { Accept: "application/json", "User-Agent": USER_AGENT },
        timeoutMs: tracker.effectiveTimeout(Math.min(budget.requestTimeoutMs, 6_500)),
        maxBytes: budget.maxOAuthBytes,
        maxRedirects: budget.maxRedirectsPerHop,
        allowLocal: budget.allowLocal,
        strictPublicPolicy: budget.strictPublicPolicy,
        originBudget,
      });

      let json: Record<string, unknown> | null = null;
      try {
        const parsed = JSON.parse(res.bodyText);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          json = parsed as Record<string, unknown>;
        }
      } catch {
        json = null;
      }
      return { status: res.status, json, error: null };
    } catch (err) {
      if (err instanceof BudgetExhaustedError) {
        return { status: 0, json: null, error: err.message, budgetSkipped: true };
      }
      lastError = err instanceof Error ? err.message : String(err);
      if (/OAuth origin budget exceeded/i.test(lastError)) {
        return { status: 0, json: null, error: lastError, budgetSkipped: true };
      }
      if (
        /Blocked (private IP|local hostname|hostname resolving|destination|internal|opted-out)|Unsupported protocol|not allowed/i.test(
          lastError,
        )
      ) {
        return { status: 0, json: null, error: lastError };
      }
    }
  }

  return { status: 0, json: null, error: lastError };
}

async function auditOAuthDiscovery(
  transport: HttpTransport,
  tracker: BudgetTracker,
  endpointUrl: URL,
  rawEndpointUrl: string,
  httpStatus: number,
  wwwAuthHeader: string | null,
): Promise<{ audit: OAuthAudit; hadTransientNetworkError: boolean; transientDetail: string | null }> {
  const audit = defaultOAuthAudit();
  audit.required = true;
  audit.httpStatus = httpStatus;
  audit.wwwAuthenticate = parseWwwAuthenticate(wwwAuthHeader);

  const { budget } = tracker;
  const contactedOrigins = new Set<string>([endpointUrl.origin]);
  let candidatesAttempted = 0;

  let hadTransientNetworkError = false;
  let transientDetail: string | null = null;

  if (!audit.wwwAuthenticate) {
    audit.issues.push(`HTTP ${httpStatus} response omitted WWW-Authenticate header`);
  } else if (audit.wwwAuthenticate.scheme?.toLowerCase() !== "bearer") {
    audit.issues.push(
      `WWW-Authenticate scheme is '${audit.wwwAuthenticate.scheme}' instead of 'Bearer'`,
    );
  }

  const candidatePrmUrls: { url: string; fromHeader: boolean }[] = [];
  if (audit.wwwAuthenticate?.resourceMetadataUrl) {
    const rawMeta = audit.wwwAuthenticate.resourceMetadataUrl;
    if (budget.strictPublicPolicy && !/^https:\/\//i.test(rawMeta)) {
      audit.issues.push(
        `WWW-Authenticate resource_metadata must be an absolute https:// URL (got relative or non-HTTPS reference)`,
      );
      audit.prmFromHeaderReachable = false;
    } else {
      try {
        const resolved = new URL(rawMeta, endpointUrl).toString();
        candidatePrmUrls.push({ url: resolved, fromHeader: true });
      } catch {
        audit.issues.push(`Malformed resource_metadata URL in WWW-Authenticate: ${rawMeta}`);
      }
    }
  } else {
    audit.issues.push(
      "WWW-Authenticate omitted RFC 9728 resource_metadata hint (requires well-known fallback)",
    );
  }

  const cleanPath = endpointUrl.pathname.replace(/\/+$/, "");
  if (cleanPath && cleanPath !== "/") {
    candidatePrmUrls.push({
      url: `${endpointUrl.origin}/.well-known/oauth-protected-resource${cleanPath}`,
      fromHeader: false,
    });
  }
  candidatePrmUrls.push({
    url: `${endpointUrl.origin}/.well-known/oauth-protected-resource`,
    fromHeader: false,
  });

  const uniqueCandidates: { url: string; fromHeader: boolean }[] = [];
  const seen = new Set<string>();
  for (const c of candidatePrmUrls) {
    if (!seen.has(c.url)) {
      seen.add(c.url);
      uniqueCandidates.push(c);
    }
  }

  const oauthOriginBudget = { origins: contactedOrigins, maxOrigins: budget.maxOAuthOrigins };

  for (const cand of uniqueCandidates) {
    if (candidatesAttempted >= budget.maxOAuthCandidates) {
      audit.discoveryTruncated = true;
      tracker.markPartial(
        "oauth_budget_cap",
        "Sign-in discovery hit the live check request cap before every fallback URL was tried.",
      );
      break;
    }

    try {
      const candOrigin = new URL(cand.url).origin;
      if (!contactedOrigins.has(candOrigin) && contactedOrigins.size >= budget.maxOAuthOrigins) {
        audit.discoveryTruncated = true;
        tracker.markPartial(
          "oauth_budget_cap",
          "Sign-in discovery pointed to more external hosts than the live check allows.",
        );
        continue;
      }
      contactedOrigins.add(candOrigin);
    } catch {
      continue;
    }

    candidatesAttempted++;
    audit.prmCheckedUrls.push(cand.url);
    const resp = await fetchJsonSafe(transport, tracker, cand.url, oauthOriginBudget);
    if (resp.budgetSkipped) {
      audit.discoveryTruncated = true;
      tracker.markPartial(
        "oauth_budget_cap",
        "Sign-in discovery stopped early because the live check reached its request budget.",
      );
      break;
    }

    const hasAuthServers =
      resp.status === 200 &&
      resp.json !== null &&
      Array.isArray(resp.json.authorization_servers) &&
      resp.json.authorization_servers.length > 0;

    if (cand.fromHeader) {
      if (resp.status === 0) {
        hadTransientNetworkError = true;
        transientDetail = `OAuth PRM fetch (${cand.url}) had no answer: ${resp.error ?? "network error"}`;
      } else {
        audit.prmFromHeaderReachable = hasAuthServers;
        if (!hasAuthServers) {
          audit.issues.push(
            `WWW-Authenticate resource_metadata URL (${cand.url}) returned HTTP ${resp.status} (invalid or missing PRM)`,
          );
        }
      }
    }

    if (hasAuthServers && !audit.prmValid && resp.json) {
      audit.prmValid = true;
      audit.prmUrl = cand.url;
      audit.prmHttpStatus = resp.status;
      audit.prmResource = typeof resp.json.resource === "string" ? resp.json.resource : null;
      audit.prmResourceMatchesEndpoint = audit.prmResource
        ? resourceMatchesEndpointRelaxed(audit.prmResource, endpointUrl)
        : false;
      audit.prmResourceExactMatch = audit.prmResource
        ? resourceMatchesEndpointLiteral(audit.prmResource, rawEndpointUrl)
        : false;
      audit.authorizationServers = (resp.json.authorization_servers as unknown[]).filter(
        (s): s is string => typeof s === "string",
      );
      if (Array.isArray(resp.json.scopes_supported)) {
        audit.scopesSupported = (resp.json.scopes_supported as unknown[]).filter(
          (s): s is string => typeof s === "string",
        );
      }
      if (!audit.prmResource) {
        audit.issues.push("Protected Resource Metadata missing 'resource' field");
      } else if (!audit.prmResourceMatchesEndpoint) {
        audit.issues.push(
          `PRM 'resource' (${audit.prmResource}) points to a different canonical host/path than probed URL (${rawEndpointUrl})`,
        );
      }
      if (cand.fromHeader) break;
    } else if (!audit.prmUrl) {
      audit.prmHttpStatus = resp.status;
    }
  }

  const expectedAuthServer = audit.authorizationServers[0];
  const asmCandidates: string[] = [];
  if (expectedAuthServer) {
    try {
      const asUrl = new URL(expectedAuthServer);
      const asPath = asUrl.pathname.replace(/\/+$/, "");
      if (asPath && asPath !== "/") {
        asmCandidates.push(`${asUrl.origin}/.well-known/oauth-authorization-server${asPath}`);
        asmCandidates.push(`${asUrl.origin}${asPath}/.well-known/oauth-authorization-server`);
        asmCandidates.push(`${asUrl.origin}${asPath}/.well-known/openid-configuration`);
      }
      asmCandidates.push(`${asUrl.origin}/.well-known/oauth-authorization-server`);
      asmCandidates.push(`${asUrl.origin}/.well-known/openid-configuration`);
    } catch {
      audit.issues.push(`Invalid authorization_server URL: ${expectedAuthServer}`);
    }
  } else {
    asmCandidates.push(`${endpointUrl.origin}/.well-known/oauth-authorization-server`);
    asmCandidates.push(`${endpointUrl.origin}/.well-known/openid-configuration`);
  }

  const seenAsm = new Set<string>();
  let asmSawNetworkError = false;
  let asmNetworkErrorMsg: string | null = null;

  for (const asmUrl of asmCandidates) {
    if (seenAsm.has(asmUrl)) continue;
    seenAsm.add(asmUrl);

    if (candidatesAttempted >= budget.maxOAuthCandidates) {
      audit.discoveryTruncated = true;
      tracker.markPartial(
        "oauth_budget_cap",
        "Sign-in discovery hit the live check request cap before the sign-in server metadata was found.",
      );
      break;
    }

    try {
      const asmOrigin = new URL(asmUrl).origin;
      if (!contactedOrigins.has(asmOrigin) && contactedOrigins.size >= budget.maxOAuthOrigins) {
        audit.discoveryTruncated = true;
        tracker.markPartial(
          "oauth_budget_cap",
          "Sign-in server lives on an extra host beyond the live check limit.",
        );
        break;
      }
      contactedOrigins.add(asmOrigin);
    } catch {
      continue;
    }

    candidatesAttempted++;
    const resp = await fetchJsonSafe(transport, tracker, asmUrl, oauthOriginBudget);
    if (resp.budgetSkipped) {
      audit.discoveryTruncated = true;
      tracker.markPartial(
        "oauth_budget_cap",
        "Sign-in discovery stopped early because the live check reached its request budget.",
      );
      break;
    }
    if (resp.status === 0) {
      asmSawNetworkError = true;
      asmNetworkErrorMsg = `OAuth ASM fetch (${asmUrl}) had no answer: ${resp.error ?? "network error"}`;
    }

    if (
      resp.status === 200 &&
      resp.json &&
      typeof resp.json.authorization_endpoint === "string" &&
      typeof resp.json.token_endpoint === "string"
    ) {
      audit.asmValid = true;
      audit.asmUrl = asmUrl;
      audit.asmHttpStatus = resp.status;
      audit.asmIssuer = typeof resp.json.issuer === "string" ? resp.json.issuer : null;
      audit.asmIssuerMatchesAuthServer = issuerMatchesAuthServer(
        audit.asmIssuer,
        expectedAuthServer,
      );
      audit.authorizationEndpoint = resp.json.authorization_endpoint;
      audit.tokenEndpoint = resp.json.token_endpoint;
      audit.registrationEndpoint =
        typeof resp.json.registration_endpoint === "string"
          ? resp.json.registration_endpoint
          : null;
      audit.hasDynamicClientRegistration = Boolean(audit.registrationEndpoint);
      audit.hasClientIdMetadataSupport =
        resp.json.client_id_metadata_document_supported === true;
      const pkce = resp.json.code_challenge_methods_supported;
      audit.hasPkceS256 = Array.isArray(pkce) && pkce.includes("S256");
      if (!audit.hasPkceS256) {
        audit.issues.push("Authorization server metadata missing PKCE S256 support");
      }
      if (expectedAuthServer && audit.asmIssuer && !audit.asmIssuerMatchesAuthServer) {
        audit.issues.push(
          `ASM 'issuer' (${audit.asmIssuer}) does not match authorization_servers[0] (${expectedAuthServer})`,
        );
      }
      break;
    } else if (audit.asmHttpStatus === null) {
      audit.asmHttpStatus = resp.status;
      audit.asmUrl = asmUrl;
    }
  }

  if (!audit.asmValid && asmSawNetworkError && audit.prmValid) {
    hadTransientNetworkError = true;
    transientDetail = transientDetail ?? asmNetworkErrorMsg;
  }

  if (!audit.prmValid && !audit.asmValid) {
    audit.issues.push("No RFC 9728 PRM or RFC 8414 ASM discovery metadata found");
  } else if (!audit.asmValid && !audit.discoveryTruncated) {
    audit.issues.push("Authorization Server Metadata (RFC 8414 / OIDC) unreachable or invalid");
  }

  audit.rfc9728Compliant =
    audit.prmValid &&
    audit.asmValid &&
    audit.prmFromHeaderReachable === true &&
    audit.prmResourceExactMatch === true &&
    audit.asmIssuerMatchesAuthServer === true &&
    audit.hasPkceS256;

  if (audit.rfc9728Compliant) {
    audit.discoveryStatus = "works";
  } else if (audit.prmFromHeaderReachable === false) {
    audit.discoveryStatus = "broken";
  } else if (audit.asmValid && audit.hasPkceS256) {
    audit.discoveryStatus = "works_with_detour";
  } else if (audit.prmValid || audit.asmValid || audit.wwwAuthenticate?.resourceMetadataUrl) {
    audit.discoveryStatus = "broken";
  } else {
    audit.discoveryStatus = "api_key";
  }

  return { audit, hadTransientNetworkError, transientDetail };
}

async function postJsonRpc(
  transport: HttpTransport,
  tracker: BudgetTracker,
  url: string,
  headers: Record<string, string>,
  payload: Record<string, unknown>,
  maxBytes: number,
): Promise<{
  status: number;
  finalUrl: string;
  elapsedMs: number;
  headers: Record<string, string>;
  bodyText: string;
  bytesRead: number;
  truncated: boolean;
  parsed: Record<string, unknown> | null;
}> {
  const { budget } = tracker;
  if (!budget.sharedBudget) {
    tracker.shared.reserveOrThrow("deadline_exceeded", "Probe request budget reached.");
  }
  const res: HttpTransportResponse = await transport.request(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "User-Agent": USER_AGENT,
      ...headers,
    },
    body: JSON.stringify(payload),
    timeoutMs: tracker.effectiveTimeout(budget.requestTimeoutMs),
    maxBytes,
    maxRedirects: budget.maxRedirectsPerHop,
    allowLocal: budget.allowLocal,
    strictPublicPolicy: budget.strictPublicPolicy,
    rejectCrossOriginPostRedirects: budget.rejectCrossOriginPostRedirects,
    stopWhenLine: (line, ct) => {
      if (!ct || !ct.includes("event-stream")) return false;
      if (!line.startsWith("data:")) return false;
      const payload = line.slice(5).trim();
      if (!payload || payload === "[DONE]") return false;
      try {
        const parsed = JSON.parse(payload);
        return Boolean(
          parsed &&
            typeof parsed === "object" &&
            ("result" in parsed || "error" in parsed || "jsonrpc" in parsed),
        );
      } catch {
        return false;
      }
    },
  });

  const parsed = parseJsonRpcFromResponse(res.bodyText, res.headers["content-type"] ?? null);
  return {
    status: res.status,
    finalUrl: res.finalUrl,
    elapsedMs: res.elapsedMs,
    headers: res.headers,
    bodyText: res.bodyText,
    bytesRead: res.bytesRead,
    truncated: res.truncated,
    parsed,
  };
}

async function sendStatelessDiscover(transport: HttpTransport, tracker: BudgetTracker, url: string) {
  return postJsonRpc(
    transport,
    tracker,
    url,
    {
      "MCP-Protocol-Version": LATEST_STATELESS_VERSION,
      "Mcp-Method": "server/discover",
    },
    {
      jsonrpc: "2.0",
      id: 1,
      method: "server/discover",
      params: {
        _meta: {
          "io.modelcontextprotocol/protocolVersion": LATEST_STATELESS_VERSION,
          "io.modelcontextprotocol/clientCapabilities": {},
          "io.modelcontextprotocol/clientInfo": {
            name: "@foundermode/mcp-verify",
            version: SCANNER_VERSION,
          },
        },
      },
    },
    tracker.budget.maxHandshakeBytes,
  );
}

async function sendStatefulInitialize(
  transport: HttpTransport,
  tracker: BudgetTracker,
  url: string,
  protocolVersion: string,
) {
  const headers: Record<string, string> = {};
  if (protocolVersion >= "2025-03-26") {
    headers["MCP-Protocol-Version"] = protocolVersion;
  }
  return postJsonRpc(
    transport,
    tracker,
    url,
    headers,
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion,
        capabilities: {},
        clientInfo: { name: "@foundermode/mcp-verify", version: SCANNER_VERSION },
      },
    },
    tracker.budget.maxHandshakeBytes,
  );
}

async function fetchToolsList(
  transport: HttpTransport,
  tracker: BudgetTracker,
  url: string,
  handshakeMode: HandshakeMode,
  sessionId: string | null,
  protocolVersion: string | null,
): Promise<{
  status: number;
  wwwAuthenticate: string | null;
  tools: McpToolDefinition[] | null;
  elapsedMs: number;
  truncated: boolean;
}> {
  const { budget } = tracker;
  const baseHeaders: Record<string, string> = {};
  if (sessionId) baseHeaders["mcp-session-id"] = sessionId;
  if (protocolVersion && protocolVersion >= "2025-03-26") {
    baseHeaders["MCP-Protocol-Version"] = protocolVersion;
  }
  if (handshakeMode === "stateless-discover") {
    baseHeaders["Mcp-Method"] = "tools/list";
  }

  if (handshakeMode === "stateful-initialize" && tracker.hasSubrequests(3)) {
    try {
      if (!budget.sharedBudget) {
        tracker.shared.reserveOrThrow();
      }
      await transport.request(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          "User-Agent": USER_AGENT,
          ...baseHeaders,
        },
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        timeoutMs: tracker.effectiveTimeout(2_500),
        maxBytes: 16_384,
        maxRedirects: budget.maxRedirectsPerHop,
        allowLocal: budget.allowLocal,
        strictPublicPolicy: budget.strictPublicPolicy,
        rejectCrossOriginPostRedirects: budget.rejectCrossOriginPostRedirects,
      });
    } catch {
      // non-fatal notification
    }
  }

  const allTools: McpToolDefinition[] = [];
  let cursor: string | undefined;
  let firstElapsedMs = 0;
  let aggregateToolBytes = 0;
  let truncated = false;

  for (let page = 0; page < budget.maxToolPages; page++) {
    if (!tracker.hasSubrequests(1)) {
      truncated = true;
      tracker.markPartial(
        "deadline_exceeded",
        "The live check reached its request or time limit before reading every page of tools.",
      );
      break;
    }

    const remainingBytes = budget.maxTotalToolBytes - aggregateToolBytes;
    if (remainingBytes <= 2_048) {
      truncated = true;
      tracker.markPartial(
        "tools_bytes_cap",
        `Tool list exceeded the ${Math.round(
          budget.maxTotalToolBytes / 1024,
        )} KB live check cap; the daily scanner analyzes larger lists in full.`,
      );
      break;
    }

    const params: Record<string, unknown> = cursor ? { cursor } : {};
    if (handshakeMode === "stateless-discover") {
      params._meta = {
        "io.modelcontextprotocol/protocolVersion": protocolVersion ?? LATEST_STATELESS_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
      };
    }

    let resp: Awaited<ReturnType<typeof postJsonRpc>>;
    try {
      resp = await postJsonRpc(
        transport,
        tracker,
        url,
        baseHeaders,
        { jsonrpc: "2.0", id: 2 + page, method: "tools/list", params },
        remainingBytes,
      );
    } catch (err) {
      truncated = true;
      if (err instanceof BudgetExhaustedError) {
        tracker.markPartial(err.partialCode, err.message);
      } else {
        tracker.markPartial(
          "deadline_exceeded",
          "Reading tools/list did not finish within the live check timeout.",
        );
      }
      return {
        status: page === 0 ? 0 : 200,
        wwwAuthenticate: null,
        tools: allTools.length > 0 ? allTools : null,
        elapsedMs: firstElapsedMs,
        truncated: true,
      };
    }

    aggregateToolBytes += resp.bytesRead;
    if (page === 0) firstElapsedMs = resp.elapsedMs;

    if (resp.truncated) {
      truncated = true;
      tracker.markPartial(
        "tools_bytes_cap",
        `Tool list exceeded the ${Math.round(
          budget.maxTotalToolBytes / 1024,
        )} KB live check cap; the daily scanner analyzes larger lists in full.`,
      );
      break;
    }

    if (resp.status < 200 || resp.status >= 300) {
      if (page > 0) {
        truncated = true;
        tracker.markPartial(
          "tools_pages_cap",
          `Page ${page + 1} of tools/list returned HTTP ${resp.status}; only earlier pages were analyzed.`,
        );
        return {
          status: 200,
          wwwAuthenticate: null,
          tools: allTools,
          elapsedMs: firstElapsedMs,
          truncated: true,
        };
      }
      return {
        status: resp.status,
        wwwAuthenticate: resp.headers["www-authenticate"] ?? null,
        tools: null,
        elapsedMs: firstElapsedMs,
        truncated: false,
      };
    }

    const result = resp.parsed?.result as { tools?: unknown; nextCursor?: string } | undefined;
    if (!result || !Array.isArray(result.tools)) {
      if (page > 0) {
        truncated = true;
        tracker.markPartial(
          "tools_pages_cap",
          `Page ${page + 1} of tools/list returned an unreadable payload; only earlier pages were analyzed.`,
        );
        return {
          status: 200,
          wwwAuthenticate: null,
          tools: allTools,
          elapsedMs: firstElapsedMs,
          truncated: true,
        };
      }
      return {
        status: resp.status,
        wwwAuthenticate: resp.headers["www-authenticate"] ?? null,
        tools: null,
        elapsedMs: firstElapsedMs,
        truncated: false,
      };
    }

    for (const item of result.tools) {
      if (allTools.length >= budget.maxTools) {
        truncated = true;
        tracker.markPartial(
          "tools_count_cap",
          `Server exposes more than ${budget.maxTools} tools; the live check analyzed the first ${budget.maxTools}.`,
        );
        break;
      }
      if (item && typeof item === "object" && typeof (item as { name?: unknown }).name === "string") {
        allTools.push(item as McpToolDefinition);
      }
    }

    if (truncated) break;

    cursor = typeof result.nextCursor === "string" && result.nextCursor ? result.nextCursor : undefined;
    if (!cursor) break;

    if (page + 1 >= budget.maxToolPages) {
      truncated = true;
      tracker.markPartial(
        "tools_pages_cap",
        `Tool list spans more than ${budget.maxToolPages} pages; the daily scanner analyzes all pages.`,
      );
    }
  }

  return {
    status: 200,
    wwwAuthenticate: null,
    tools: allTools.length > 0 || !truncated ? allTools : null,
    elapsedMs: firstElapsedMs,
    truncated,
  };
}

async function probeLegacySse(
  transport: HttpTransport,
  tracker: BudgetTracker,
  url: string,
): Promise<{
  detected: boolean;
  httpStatus: number;
  wwwAuthenticate: string | null;
  elapsedMs: number;
}> {
  const { budget } = tracker;
  if (!budget.sharedBudget) {
    tracker.shared.reserveOrThrow();
  }
  const res = await transport.request(url, {
    method: "GET",
    headers: { Accept: "text/event-stream", "User-Agent": USER_AGENT },
    timeoutMs: tracker.effectiveTimeout(4_500),
    maxBytes: MAX_SSE_PEEK_BYTES,
    maxRedirects: budget.maxRedirectsPerHop,
    allowLocal: budget.allowLocal,
    strictPublicPolicy: budget.strictPublicPolicy,
    stopWhenLine: (line) => line.startsWith("event: endpoint") || line.startsWith("data:"),
  });

  const ct = res.headers["content-type"] ?? "";
  const detected =
    res.status === 200 &&
    ct.includes("event-stream") &&
    (res.bodyText.includes("event: endpoint") || res.bodyText.includes("data:"));

  return {
    detected,
    httpStatus: res.status,
    wwwAuthenticate: res.headers["www-authenticate"] ?? null,
    elapsedMs: res.elapsedMs,
  };
}

export async function probeServerCore(
  server: CorpusServer,
  transport: HttpTransport,
  budgetOverrides: Partial<ProbeBudget> = {},
): Promise<VerificationResult> {
  const budget: ProbeBudget = { ...DAILY_NODE_BUDGET, ...budgetOverrides };
  const tracker = new BudgetTracker(budget);
  const verifiedAt = new Date().toISOString();
  const categoryGroup =
    server.categoryGroup ?? normalizeCategoryGroup(server.category, server.name, server.description);

  if (server.transport === "stdio-static") {
    const tools = emptyToolsAudit();
    const oauth = defaultOAuthAudit();
    const headers: SecurityHeadersAudit = {
      https: false,
      hsts: false,
      xContentTypeOptions: false,
      corsAllowOrigin: null,
      serverHeader: null,
    };
    const score = computeScore({
      status: "static_manifest",
      protocolVersion: null,
      serverInfo: null,
      capabilities: [],
      latency: buildLatency([], null, null),
      securityHeaders: headers,
      oauth,
      tools,
      securityFindings: [],
    });

    return {
      id: server.id,
      slug: server.slug,
      name: server.name,
      vendor: server.vendor,
      category: server.category,
      categoryGroup,
      description: server.description,
      url: server.url,
      websiteUrl: server.websiteUrl,
      repositoryUrl: server.repositoryUrl,
      source: server.source,
      featured: server.featured,
      transportDeclared: server.transport,
      transportObserved: "stdio-static",
      authDeclared: server.authDeclared,
      authObserved: server.authDeclared === "api-key" ? "bearer-or-apikey" : "open",
      status: "static_manifest",
      verifiedAt,
      httpStatus: null,
      error: null,
      handshakeMode: "none",
      protocolVersion: null,
      supportedProtocolVersions: [],
      serverInfo: { name: server.staticManifest?.packageIdentifier, version: server.version },
      capabilities: [],
      sessionIdReturned: false,
      contentType: null,
      latency: buildLatency([], null, null),
      securityHeaders: headers,
      oauth,
      tools,
      securityFindings: [],
      score,
      admissionEvidence: "ineligible",
      completeness: "full",
      partialCode: null,
      partialReason: null,
    };
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(server.url);
    if (budget.strictPublicPolicy) {
      const check = validatePublicUrl(server.url, { allowQuery: false });
      if (!check.ok) throw new Error(check.message);
      parsedUrl = check.url;
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const headers: SecurityHeadersAudit = {
      https: server.url.startsWith("https://"),
      hsts: false,
      xContentTypeOptions: false,
      corsAllowOrigin: null,
      serverHeader: null,
    };
    const oauth = defaultOAuthAudit();
    const tools = emptyToolsAudit();
    const score = computeScore({
      status: "network_error",
      protocolVersion: null,
      serverInfo: null,
      capabilities: [],
      latency: buildLatency([], null, null),
      securityHeaders: headers,
      oauth,
      tools,
      securityFindings: [],
    });

    return {
      id: server.id,
      slug: server.slug,
      name: server.name,
      vendor: server.vendor,
      category: server.category,
      categoryGroup,
      description: server.description,
      url: server.url,
      websiteUrl: server.websiteUrl,
      repositoryUrl: server.repositoryUrl,
      source: server.source,
      featured: server.featured,
      transportDeclared: server.transport,
      transportObserved: "unknown",
      authDeclared: server.authDeclared,
      authObserved: "unknown",
      status: "network_error",
      verifiedAt,
      httpStatus: null,
      error: msg,
      handshakeMode: "none",
      protocolVersion: null,
      supportedProtocolVersions: [],
      serverInfo: null,
      capabilities: [],
      sessionIdReturned: false,
      contentType: null,
      latency: buildLatency([], null, null),
      securityHeaders: headers,
      oauth,
      tools,
      securityFindings: [],
      score,
      admissionEvidence: "ineligible",
      completeness: "full",
      partialCode: null,
      partialReason: null,
    };
  }

  const securityHeaders: SecurityHeadersAudit = {
    https: parsedUrl.protocol === "https:",
    hsts: false,
    xContentTypeOptions: false,
    corsAllowOrigin: null,
    serverHeader: null,
  };

  let httpStatus: number | null = null;
  let contentType: string | null = null;
  let sessionIdReturned = false;
  let handshakeMode: HandshakeMode = "none";
  let handshakeVerified = false;
  let protocolVersion: string | null = null;
  let supportedProtocolVersions: string[] = [];
  let serverInfo: VerificationResult["serverInfo"] = null;
  let capabilities: string[] = [];
  let transportObserved: VerificationResult["transportObserved"] = "unknown";
  let authObserved: VerificationResult["authObserved"] = "unknown";
  let status: ProbeStatus = "network_error";
  let errorMsg: string | null = null;
  let oauth = defaultOAuthAudit();
  let tools = emptyToolsAudit();
  const securityFindings: SecurityFinding[] = [];

  const samplesMs: number[] = [];
  let initMs: number | null = null;
  let toolsListMs: number | null = null;

  const captureHeaders = (resp: { headers: Record<string, string>; finalUrl: string }) => {
    contentType = resp.headers["content-type"] ?? null;
    if (resp.finalUrl.startsWith("https://")) securityHeaders.https = true;
    securityHeaders.hsts = Boolean(resp.headers["strict-transport-security"]);
    securityHeaders.xContentTypeOptions =
      resp.headers["x-content-type-options"]?.toLowerCase() === "nosniff";
    securityHeaders.corsAllowOrigin = resp.headers["access-control-allow-origin"] ?? null;
    securityHeaders.serverHeader = resp.headers.server ?? null;
  };

  const handleOAuthChallenge = async (
    challengeStatus: number,
    wwwAuth: string | null,
    sampleFn: () => Promise<{ elapsedMs: number }>,
  ) => {
    transportObserved = server.transport === "sse" ? "sse" : "streamable-http";
    const { audit, hadTransientNetworkError, transientDetail } = await auditOAuthDiscovery(
      transport,
      tracker,
      parsedUrl,
      server.url,
      challengeStatus,
      wwwAuth,
    );
    oauth = audit;

    if (
      hadTransientNetworkError &&
      oauth.discoveryStatus !== "works" &&
      oauth.discoveryStatus !== "works_with_detour"
    ) {
      status = "network_error";
      authObserved = "unknown";
      errorMsg = transientDetail ?? "Transient network error during OAuth metadata discovery";
      return;
    }

    if (oauth.discoveryStatus === "works") {
      status = "verified_oauth";
      authObserved = "oauth2.1";
    } else if (oauth.discoveryStatus === "works_with_detour") {
      status = "verified_oauth";
      authObserved = "oauth2.1-detour";
    } else if (oauth.discoveryStatus === "broken") {
      status = "auth_broken";
      authObserved = "oauth2.1-broken";
    } else {
      status = "verified_auth_apikey";
      authObserved = "bearer-or-apikey";
    }

    for (let s = samplesMs.length; s < budget.latencySamples; s++) {
      if (!tracker.hasSubrequests(1)) break;
      try {
        const sampleResp = await sampleFn();
        samplesMs.push(sampleResp.elapsedMs);
      } catch {
        break;
      }
    }
  };

  try {
    const disc = await sendStatelessDiscover(transport, tracker, server.url);
    httpStatus = disc.status;
    captureHeaders(disc);

    if (disc.status === 401 || disc.status === 403) {
      initMs = disc.elapsedMs;
      samplesMs.push(disc.elapsedMs);
      await handleOAuthChallenge(disc.status, disc.headers["www-authenticate"] ?? null, () =>
        sendStatelessDiscover(transport, tracker, server.url),
      );
    } else if (disc.status === 402) {
      initMs = disc.elapsedMs;
      samplesMs.push(disc.elapsedMs);
      transportObserved = server.transport === "sse" ? "sse" : "streamable-http";
      authObserved = "bearer-or-apikey";
      status = "payment_required";
      errorMsg = "HTTP 402 Payment Required";
    } else if (
      disc.status >= 200 &&
      disc.status < 300 &&
      isValidStatelessDiscoverResponse(disc.parsed)
    ) {
      const resObj = disc.parsed!.result as Record<string, unknown>;
      initMs = disc.elapsedMs;
      samplesMs.push(disc.elapsedMs);
      handshakeMode = "stateless-discover";
      handshakeVerified = true;

      const sv = Array.isArray(resObj.supportedVersions)
        ? resObj.supportedVersions.filter((v): v is string => typeof v === "string")
        : [LATEST_STATELESS_VERSION];
      supportedProtocolVersions = sv.length > 0 ? sv : [LATEST_STATELESS_VERSION];
      protocolVersion = supportedProtocolVersions.includes(LATEST_STATELESS_VERSION)
        ? LATEST_STATELESS_VERSION
        : supportedProtocolVersions[0];

      const meta = resObj._meta as Record<string, unknown> | undefined;
      const si = (meta?.["io.modelcontextprotocol/serverInfo"] ?? resObj.serverInfo) as
        | Record<string, unknown>
        | undefined;
      if (si && typeof si === "object") {
        serverInfo = {
          name: typeof si.name === "string" ? sanitizePlainText(si.name, 80) : undefined,
          version: typeof si.version === "string" ? sanitizePlainText(si.version, 40) : undefined,
          title: typeof si.title === "string" ? sanitizePlainText(si.title, 80) : undefined,
        };
      }
      if (resObj.capabilities && typeof resObj.capabilities === "object") {
        capabilities = Object.keys(resObj.capabilities as Record<string, unknown>);
      }
      transportObserved = "streamable-http";

      const toolsResp = await fetchToolsList(
        transport,
        tracker,
        server.url,
        handshakeMode,
        null,
        protocolVersion,
      );

      if (toolsResp.status === 401 || toolsResp.status === 403) {
        httpStatus = toolsResp.status;
        await handleOAuthChallenge(toolsResp.status, toolsResp.wwwAuthenticate, () =>
          sendStatelessDiscover(transport, tracker, server.url),
        );
      } else if (toolsResp.status === 402) {
        httpStatus = 402;
        authObserved = "bearer-or-apikey";
        status = "payment_required";
        errorMsg = "HTTP 402 Payment Required on tools/list";
      } else if (toolsResp.tools !== null) {
        authObserved = "open";
        status = "verified_open";
        toolsListMs = toolsResp.elapsedMs;
        const analysis = analyzeTools(toolsResp.tools, {
          maxDepth: budget.maxSchemaDepth,
          maxStringLen: budget.maxStringLen,
          truncated: toolsResp.truncated,
        });
        tools = analysis.toolsAudit;
        securityFindings.push(...analysis.toolFindings);

        for (let s = samplesMs.length; s < budget.latencySamples; s++) {
          if (!tracker.hasSubrequests(1)) break;
          try {
            const sampleResp = await sendStatelessDiscover(transport, tracker, server.url);
            samplesMs.push(sampleResp.elapsedMs);
          } catch {
            break;
          }
        }
      } else if (server.authDeclared === "api-key") {
        authObserved = "bearer-or-apikey";
        status = "verified_auth_apikey";
        oauth.required = true;
        oauth.discoveryStatus = "api_key";
      } else {
        authObserved = "open";
        status = "verified_open";
        if (toolsResp.truncated) {
          tools = { ...emptyToolsAudit(), truncated: true };
        }
        for (let s = samplesMs.length; s < budget.latencySamples; s++) {
          if (!tracker.hasSubrequests(1)) break;
          try {
            const sampleResp = await sendStatelessDiscover(transport, tracker, server.url);
            samplesMs.push(sampleResp.elapsedMs);
          } catch {
            break;
          }
        }
      }
    } else {
      let chosenResp: Awaited<ReturnType<typeof sendStatefulInitialize>> | null = null;
      let chosenOfferedVersion: string = STATEFUL_VERSION_LADDER[0];

      for (const ver of STATEFUL_VERSION_LADDER) {
        if (!tracker.hasSubrequests(1)) {
          tracker.markPartial(
            "deadline_exceeded",
            "The live check reached its request or time limit during version negotiation.",
          );
          break;
        }
        const resp = await sendStatefulInitialize(transport, tracker, server.url, ver);
        chosenResp = resp;
        chosenOfferedVersion = ver;
        httpStatus = resp.status;
        captureHeaders(resp);

        if (resp.status === 401 || resp.status === 402 || resp.status === 403) break;
        if (resp.status >= 200 && resp.status < 300 && isValidStatefulInitializeResponse(resp.parsed)) {
          break;
        }

        const canStepDown =
          resp.status === 400 ||
          (resp.status >= 200 && resp.status < 300 && resp.parsed !== null && "error" in resp.parsed);
        if (!canStepDown) break;
      }

      if (!chosenResp) {
        status = "timeout";
        errorMsg = "Probe budget reached before initialize completed";
      } else {
        const first = chosenResp;
        initMs = first.elapsedMs;
        samplesMs.push(first.elapsedMs);
        const sessionId = first.headers["mcp-session-id"] ?? null;
        sessionIdReturned = Boolean(sessionId);

        if (first.status === 401 || first.status === 403) {
          await handleOAuthChallenge(first.status, first.headers["www-authenticate"] ?? null, () =>
            sendStatefulInitialize(transport, tracker, server.url, chosenOfferedVersion),
          );
        } else if (first.status === 402) {
          transportObserved = server.transport === "sse" ? "sse" : "streamable-http";
          authObserved = "bearer-or-apikey";
          status = "payment_required";
          errorMsg = "HTTP 402 Payment Required";
        } else if (
          first.status >= 200 &&
          first.status < 300 &&
          isValidStatefulInitializeResponse(first.parsed)
        ) {
          const result = first.parsed!.result as Record<string, unknown>;
          handshakeMode = "stateful-initialize";
          handshakeVerified = true;
          protocolVersion =
            typeof result.protocolVersion === "string"
              ? result.protocolVersion
              : chosenOfferedVersion;
          supportedProtocolVersions = [protocolVersion];
          if (result.serverInfo && typeof result.serverInfo === "object") {
            const si = result.serverInfo as Record<string, unknown>;
            serverInfo = {
              name: typeof si.name === "string" ? sanitizePlainText(si.name, 80) : undefined,
              version: typeof si.version === "string" ? sanitizePlainText(si.version, 40) : undefined,
              title: typeof si.title === "string" ? sanitizePlainText(si.title, 80) : undefined,
            };
          }
          if (result.capabilities && typeof result.capabilities === "object") {
            capabilities = Object.keys(result.capabilities as Record<string, unknown>);
          }
          transportObserved = "streamable-http";

          const toolsResp = await fetchToolsList(
            transport,
            tracker,
            server.url,
            handshakeMode,
            sessionId,
            protocolVersion,
          );

          if (toolsResp.status === 401 || toolsResp.status === 403) {
            httpStatus = toolsResp.status;
            await handleOAuthChallenge(toolsResp.status, toolsResp.wwwAuthenticate, () =>
              sendStatefulInitialize(transport, tracker, server.url, chosenOfferedVersion),
            );
          } else if (toolsResp.status === 402) {
            httpStatus = 402;
            authObserved = "bearer-or-apikey";
            status = "payment_required";
            errorMsg = "HTTP 402 Payment Required on tools/list";
          } else if (toolsResp.tools !== null) {
            authObserved = "open";
            status = "verified_open";
            toolsListMs = toolsResp.elapsedMs;
            const analysis = analyzeTools(toolsResp.tools, {
              maxDepth: budget.maxSchemaDepth,
              maxStringLen: budget.maxStringLen,
              truncated: toolsResp.truncated,
            });
            tools = analysis.toolsAudit;
            securityFindings.push(...analysis.toolFindings);

            for (let s = samplesMs.length; s < budget.latencySamples; s++) {
              if (!tracker.hasSubrequests(1)) break;
              try {
                const sampleResp = await sendStatefulInitialize(
                  transport,
                  tracker,
                  server.url,
                  chosenOfferedVersion,
                );
                samplesMs.push(sampleResp.elapsedMs);
              } catch {
                break;
              }
            }
          } else if (server.authDeclared === "api-key") {
            authObserved = "bearer-or-apikey";
            status = "verified_auth_apikey";
            oauth.required = true;
            oauth.discoveryStatus = "api_key";
          } else {
            authObserved = "open";
            status = "verified_open";
            if (toolsResp.truncated) {
              tools = { ...emptyToolsAudit(), truncated: true };
            }
            for (let s = samplesMs.length; s < budget.latencySamples; s++) {
              if (!tracker.hasSubrequests(1)) break;
              try {
                const sampleResp = await sendStatefulInitialize(
                  transport,
                  tracker,
                  server.url,
                  chosenOfferedVersion,
                );
                samplesMs.push(sampleResp.elapsedMs);
              } catch {
                break;
              }
            }
          }
        } else if (first.status === 405 || first.status === 404 || first.status === 400) {
          if ((server.transport === "sse" || first.status === 405) && tracker.hasSubrequests(1)) {
            try {
              const sseProbe = await probeLegacySse(transport, tracker, server.url);
              samplesMs.push(sseProbe.elapsedMs);
              if (sseProbe.httpStatus === 401 || sseProbe.httpStatus === 403) {
                httpStatus = sseProbe.httpStatus;
                transportObserved = "sse";
                await handleOAuthChallenge(sseProbe.httpStatus, sseProbe.wwwAuthenticate, () =>
                  probeLegacySse(transport, tracker, server.url),
                );
              } else if (sseProbe.httpStatus === 402) {
                httpStatus = 402;
                transportObserved = "sse";
                authObserved = "bearer-or-apikey";
                status = "payment_required";
                errorMsg = "HTTP 402 Payment Required";
              } else if (sseProbe.detected) {
                httpStatus = sseProbe.httpStatus;
                transportObserved = "sse";
                authObserved = "open";
                status = "legacy_sse";
              } else {
                status = "http_error";
                errorMsg = `HTTP ${first.status} on POST initialize`;
              }
            } catch (sseErr) {
              status = "http_error";
              errorMsg = `HTTP ${first.status} (${
                sseErr instanceof Error ? sseErr.message : String(sseErr)
              })`;
            }
          } else if (
            first.status === 400 &&
            /auth|token|api.?key|unauthorized|session/i.test(first.bodyText)
          ) {
            transportObserved = "streamable-http";
            authObserved = "bearer-or-apikey";
            status = "verified_auth_apikey";
            oauth.required = true;
            oauth.discoveryStatus = "api_key";
            oauth.httpStatus = 400;
            oauth.issues.push(
              "Returned HTTP 400 for missing credentials instead of HTTP 401 with WWW-Authenticate",
            );
          } else {
            status =
              first.status === 400 && first.parsed && "error" in first.parsed
                ? "non_mcp"
                : "http_error";
            errorMsg = `HTTP ${first.status}`;
          }
        } else if (first.status >= 200 && first.status < 300) {
          status = "non_mcp";
          errorMsg = `HTTP ${first.status} returned non-MCP body (${contentType ?? "unknown content-type"})`;
        } else {
          status = "http_error";
          errorMsg = `HTTP ${first.status}`;
        }
      }
    }
  } catch (err) {
    if (err instanceof BudgetExhaustedError) {
      tracker.markPartial(err.partialCode, err.message);
      if (status === "network_error") {
        status = "timeout";
        errorMsg = err.message;
      }
    } else {
      const msg = err instanceof Error ? err.message : String(err);
      const isTimeout =
        (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) ||
        /timed?\s*out|aborted/i.test(msg);
      status = isTimeout ? "timeout" : "network_error";
      errorMsg = msg;
    }
  } finally {
    transport.destroy?.();
  }

  securityFindings.push(
    ...analyzeEndpointSecurity({
      oauth,
      securityHeaders,
      protocolVersion,
      status,
    }),
  );

  const latency = buildLatency(samplesMs, initMs, toolsListMs);
  const rawScore = computeScore({
    status,
    protocolVersion,
    serverInfo,
    capabilities,
    latency,
    securityHeaders,
    oauth,
    tools,
    securityFindings,
  });

  const completeness: "full" | "partial" = tracker.partialCode ? "partial" : "full";
  const score =
    completeness === "partial" ? { ...rawScore, total: 0, grade: "N/A" as const } : rawScore;

  const admissionEvidence = computeAdmissionEvidence({
    endpointUrl: parsedUrl,
    handshakeVerified,
    status,
    oauth,
  });

  return {
    id: server.id,
    slug: server.slug,
    name: server.name,
    vendor: server.vendor,
    category: server.category,
    categoryGroup,
    description: server.description,
    url: server.url,
    websiteUrl: server.websiteUrl,
    repositoryUrl: server.repositoryUrl,
    source: server.source,
    featured: server.featured,
    transportDeclared: server.transport,
    transportObserved,
    authDeclared: server.authDeclared,
    authObserved,
    status,
    verifiedAt,
    httpStatus,
    error: errorMsg,
    handshakeMode,
    protocolVersion,
    supportedProtocolVersions,
    serverInfo,
    capabilities,
    sessionIdReturned,
    contentType,
    latency,
    securityHeaders,
    oauth,
    tools,
    securityFindings,
    score,
    admissionEvidence,
    completeness,
    partialCode: tracker.partialCode,
    partialReason: tracker.partialReason,
  };
}
