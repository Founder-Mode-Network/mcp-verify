import { analyzeEndpointSecurity, analyzeTools, emptyToolsAudit } from "./analyzer.ts";
import { normalizeCategoryGroup } from "./categories.ts";
import {
  createKeepAlivePool,
  type KeepAlivePool,
  resolveAndValidateHost,
  safeHttpRequest,
} from "./safe-http.ts";
import { computeScore } from "./scoring.ts";
import type {
  CorpusServer,
  HandshakeMode,
  LatencyMetrics,
  McpToolDefinition,
  OAuthAudit,
  ProbeStatus,
  SecurityFinding,
  SecurityHeadersAudit,
  VerificationResult,
  WwwAuthenticateParsed,
} from "./types.ts";

export const USER_AGENT =
  "@foundermode/mcp-verify/2.0.0 (+https://foundermode.network/mcp-verified/methodology)";

export const LATEST_STATELESS_VERSION = "2026-07-28";
export const STATEFUL_VERSION_LADDER = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;

export interface ProbeOptions {
  timeoutMs?: number;
  latencySamples?: number;
  allowLocal?: boolean;
}

const DEFAULT_TIMEOUT_MS = 8500;
const MAX_HANDSHAKE_BYTES = 262_144;
const MAX_OAUTH_BYTES = 131_072;
const MAX_TOOLS_BYTES = 2_097_152;
const MAX_SSE_PEEK_BYTES = 8_192;

export function parseWwwAuthenticate(header: string | null): WwwAuthenticateParsed | null {
  if (!header || !header.trim()) return null;
  const raw = header.trim();
  const schemeMatch = raw.match(/^([A-Za-z0-9_-]+)/);
  const scheme = schemeMatch ? schemeMatch[1] : null;

  const extractParam = (name: string): string | null => {
    const quoted = raw.match(new RegExp(`${name}\\s*=\\s*"([^"]*)"`, "i"));
    if (quoted) return quoted[1];
    const bare = raw.match(new RegExp(`${name}\\s*=\\s*([^,\\s]+)`, "i"));
    return bare ? bare[1] : null;
  };

  return {
    raw,
    scheme,
    resourceMetadataUrl: extractParam("resource_metadata"),
    scope: extractParam("scope"),
    error: extractParam("error"),
    errorDescription: extractParam("error_description"),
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

function defaultOAuthAudit(): OAuthAudit {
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
    prmFromHeaderReachable: null,
    authorizationServers: [],
    scopesSupported: [],
    asmUrl: null,
    asmHttpStatus: null,
    asmValid: false,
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

/**
 * Fetches OAuth metadata JSON with up to 2 automatic retries on transient network/timeout errors
 * (status === 0) so transient hiccups never falsely brand an OAuth server as broken.
 */
async function fetchJsonSafe(
  url: string,
  timeoutMs: number,
  allowLocal: boolean,
  keepAlivePool?: KeepAlivePool,
): Promise<{ status: number; json: Record<string, unknown> | null; error: string | null }> {
  const retryDelays = [0, 600, 1500];
  let lastError: string | null = null;

  for (let attempt = 0; attempt < retryDelays.length; attempt++) {
    if (retryDelays[attempt] > 0) {
      await Bun.sleep(retryDelays[attempt]);
    }
    try {
      const res = await safeHttpRequest(url, {
        method: "GET",
        headers: { Accept: "application/json", "User-Agent": USER_AGENT },
        timeoutMs,
        maxBytes: MAX_OAUTH_BYTES,
        allowLocal,
        keepAlivePool,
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
      lastError = err instanceof Error ? err.message : String(err);
      // Do not retry SSRF policy blocks
      if (/Blocked (private IP|local hostname|hostname resolving)|Unsupported protocol/i.test(lastError)) {
        return { status: 0, json: null, error: lastError };
      }
    }
  }

  return { status: 0, json: null, error: lastError };
}

function resourceMatchesEndpoint(prmResource: string, endpointUrl: URL): boolean {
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

async function auditOAuthDiscovery(
  endpointUrl: URL,
  httpStatus: number,
  wwwAuthHeader: string | null,
  timeoutMs: number,
  allowLocal: boolean,
  keepAlivePool?: KeepAlivePool,
): Promise<{ audit: OAuthAudit; hadTransientNetworkError: boolean; transientDetail: string | null }> {
  const audit = defaultOAuthAudit();
  audit.required = true;
  audit.httpStatus = httpStatus;
  audit.wwwAuthenticate = parseWwwAuthenticate(wwwAuthHeader);

  let hadTransientNetworkError = false;
  let transientDetail: string | null = null;

  if (!audit.wwwAuthenticate) {
    audit.issues.push(`HTTP ${httpStatus} response omitted WWW-Authenticate header`);
  } else if (audit.wwwAuthenticate.scheme?.toLowerCase() !== "bearer") {
    audit.issues.push(`WWW-Authenticate scheme is '${audit.wwwAuthenticate.scheme}' instead of 'Bearer'`);
  }

  const candidatePrmUrls: { url: string; fromHeader: boolean }[] = [];
  if (audit.wwwAuthenticate?.resourceMetadataUrl) {
    try {
      const resolved = new URL(audit.wwwAuthenticate.resourceMetadataUrl, endpointUrl).toString();
      candidatePrmUrls.push({ url: resolved, fromHeader: true });
    } catch {
      audit.issues.push(
        `Malformed resource_metadata URL in WWW-Authenticate: ${audit.wwwAuthenticate.resourceMetadataUrl}`,
      );
    }
  } else {
    audit.issues.push("WWW-Authenticate omitted RFC 9728 resource_metadata hint (requires well-known fallback)");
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

  for (const cand of uniqueCandidates) {
    audit.prmCheckedUrls.push(cand.url);
    const resp = await fetchJsonSafe(cand.url, Math.min(timeoutMs, 6500), allowLocal, keepAlivePool);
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
        ? resourceMatchesEndpoint(audit.prmResource, endpointUrl)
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
          `PRM 'resource' (${audit.prmResource}) points to a different canonical host/path than probed URL (${endpointUrl.toString()})`,
        );
      }
      if (cand.fromHeader) break;
    } else if (!audit.prmUrl) {
      audit.prmHttpStatus = resp.status;
    }
  }

  const asmCandidates: string[] = [];
  if (audit.authorizationServers.length > 0) {
    try {
      const asUrl = new URL(audit.authorizationServers[0]);
      const asPath = asUrl.pathname.replace(/\/+$/, "");
      if (asPath && asPath !== "/") {
        asmCandidates.push(`${asUrl.origin}/.well-known/oauth-authorization-server${asPath}`);
        asmCandidates.push(`${asUrl.origin}${asPath}/.well-known/oauth-authorization-server`);
        asmCandidates.push(`${asUrl.origin}${asPath}/.well-known/openid-configuration`);
      }
      asmCandidates.push(`${asUrl.origin}/.well-known/oauth-authorization-server`);
      asmCandidates.push(`${asUrl.origin}/.well-known/openid-configuration`);
    } catch {
      audit.issues.push(`Invalid authorization_server URL: ${audit.authorizationServers[0]}`);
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
    const resp = await fetchJsonSafe(asmUrl, Math.min(timeoutMs, 6500), allowLocal, keepAlivePool);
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
  } else if (!audit.asmValid) {
    audit.issues.push("Authorization Server Metadata (RFC 8414 / OIDC) unreachable or invalid");
  }

  audit.rfc9728Compliant =
    audit.prmValid &&
    audit.asmValid &&
    audit.prmFromHeaderReachable === true &&
    audit.prmResourceMatchesEndpoint &&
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
  url: string,
  headers: Record<string, string>,
  payload: Record<string, unknown>,
  timeoutMs: number,
  allowLocal: boolean,
  keepAlivePool?: KeepAlivePool,
  maxBytes = MAX_HANDSHAKE_BYTES,
): Promise<{
  status: number;
  finalUrl: string;
  elapsedMs: number;
  headers: Record<string, string>;
  bodyText: string;
  parsed: Record<string, unknown> | null;
}> {
  const res = await safeHttpRequest(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "User-Agent": USER_AGENT,
      ...headers,
    },
    body: JSON.stringify(payload),
    timeoutMs,
    maxBytes,
    allowLocal,
    keepAlivePool,
    stopWhen: (acc, ct) => {
      if (!ct || !ct.includes("event-stream")) return false;
      return parseJsonRpcFromResponse(acc, ct) !== null;
    },
  });

  const parsed = parseJsonRpcFromResponse(res.bodyText, res.headers["content-type"] ?? null);
  return {
    status: res.status,
    finalUrl: res.finalUrl,
    elapsedMs: res.elapsedMs,
    headers: res.headers,
    bodyText: res.bodyText,
    parsed,
  };
}

async function sendStatelessDiscover(
  url: string,
  timeoutMs: number,
  allowLocal: boolean,
  keepAlivePool?: KeepAlivePool,
) {
  return postJsonRpc(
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
            version: "2.0.0",
          },
        },
      },
    },
    timeoutMs,
    allowLocal,
    keepAlivePool,
  );
}

async function sendStatefulInitialize(
  url: string,
  protocolVersion: string,
  timeoutMs: number,
  allowLocal: boolean,
  keepAlivePool?: KeepAlivePool,
) {
  const headers: Record<string, string> = {};
  if (protocolVersion >= "2025-03-26") {
    headers["MCP-Protocol-Version"] = protocolVersion;
  }
  return postJsonRpc(
    url,
    headers,
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion,
        capabilities: {},
        clientInfo: { name: "@foundermode/mcp-verify", version: "2.0.0" },
      },
    },
    timeoutMs,
    allowLocal,
    keepAlivePool,
  );
}

async function fetchToolsList(
  url: string,
  handshakeMode: HandshakeMode,
  sessionId: string | null,
  protocolVersion: string | null,
  timeoutMs: number,
  allowLocal: boolean,
  keepAlivePool?: KeepAlivePool,
): Promise<{
  status: number;
  wwwAuthenticate: string | null;
  tools: McpToolDefinition[] | null;
  elapsedMs: number;
}> {
  const baseHeaders: Record<string, string> = {};
  if (sessionId) baseHeaders["mcp-session-id"] = sessionId;
  if (protocolVersion && protocolVersion >= "2025-03-26") {
    baseHeaders["MCP-Protocol-Version"] = protocolVersion;
  }
  if (handshakeMode === "stateless-discover") {
    baseHeaders["Mcp-Method"] = "tools/list";
  }

  if (handshakeMode === "stateful-initialize") {
    try {
      await safeHttpRequest(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          "User-Agent": USER_AGENT,
          ...baseHeaders,
        },
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        timeoutMs: 3000,
        maxBytes: 16_384,
        allowLocal,
        keepAlivePool,
      });
    } catch {
      // non-fatal
    }
  }

  const allTools: McpToolDefinition[] = [];
  let cursor: string | undefined;
  let firstElapsedMs = 0;

  for (let page = 0; page < 5; page++) {
    const params: Record<string, unknown> = cursor ? { cursor } : {};
    if (handshakeMode === "stateless-discover") {
      params._meta = {
        "io.modelcontextprotocol/protocolVersion": protocolVersion ?? LATEST_STATELESS_VERSION,
        "io.modelcontextprotocol/clientCapabilities": {},
      };
    }

    const resp = await postJsonRpc(
      url,
      baseHeaders,
      { jsonrpc: "2.0", id: 2 + page, method: "tools/list", params },
      timeoutMs,
      allowLocal,
      keepAlivePool,
      MAX_TOOLS_BYTES,
    );

    if (page === 0) firstElapsedMs = resp.elapsedMs;
    if (resp.status < 200 || resp.status >= 300) {
      return {
        status: resp.status,
        wwwAuthenticate: resp.headers["www-authenticate"] ?? null,
        tools: page === 0 ? null : allTools,
        elapsedMs: firstElapsedMs,
      };
    }

    const result = resp.parsed?.result as { tools?: unknown; nextCursor?: string } | undefined;
    if (!result || !Array.isArray(result.tools)) {
      return {
        status: resp.status,
        wwwAuthenticate: resp.headers["www-authenticate"] ?? null,
        tools: page === 0 ? null : allTools,
        elapsedMs: firstElapsedMs,
      };
    }

    for (const item of result.tools) {
      if (item && typeof item === "object" && typeof (item as { name?: unknown }).name === "string") {
        allTools.push(item as McpToolDefinition);
      }
    }

    cursor = typeof result.nextCursor === "string" && result.nextCursor ? result.nextCursor : undefined;
    if (!cursor) break;
  }

  return {
    status: 200,
    wwwAuthenticate: null,
    tools: allTools,
    elapsedMs: firstElapsedMs,
  };
}

async function probeLegacySse(
  url: string,
  timeoutMs: number,
  allowLocal: boolean,
): Promise<{ detected: boolean; httpStatus: number; wwwAuthenticate: string | null; elapsedMs: number }> {
  const res = await safeHttpRequest(url, {
    method: "GET",
    headers: { Accept: "text/event-stream", "User-Agent": USER_AGENT },
    timeoutMs: Math.min(timeoutMs, 4500),
    maxBytes: MAX_SSE_PEEK_BYTES,
    allowLocal,
    stopWhen: (acc) => acc.includes("event: endpoint") || acc.includes("data:"),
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

export async function probeServer(
  server: CorpusServer,
  options: ProbeOptions = {},
): Promise<VerificationResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const allowLocal = options.allowLocal ?? false;
  const latencySamplesTarget = options.latencySamples ?? 3;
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
    };
  }

  let parsedUrl: URL;
  try {
    const validated = await resolveAndValidateHost(server.url, allowLocal);
    parsedUrl = validated.url;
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
    const status: ProbeStatus = "network_error";
    const score = computeScore({
      status,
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
      status,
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
    };
  }

  const keepAlivePool = createKeepAlivePool();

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
      parsedUrl,
      challengeStatus,
      wwwAuth,
      timeoutMs,
      allowLocal,
      keepAlivePool,
    );
    oauth = audit;

    // If OAuth metadata fetch had a transient network error (status 0) and didn't complete,
    // do NOT mark as auth_broken — surface as network_error (ungraded N/A) so batch retries re-check it!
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

    for (let s = samplesMs.length; s < latencySamplesTarget; s++) {
      try {
        const sampleResp = await sampleFn();
        samplesMs.push(sampleResp.elapsedMs);
      } catch {
        break;
      }
    }
  };

  try {
    // Step 1: Try modern MCP 2026-07-28 stateless `server/discover`
    const disc = await sendStatelessDiscover(server.url, timeoutMs, allowLocal, keepAlivePool);
    httpStatus = disc.status;
    captureHeaders(disc);

    if (disc.status === 401 || disc.status === 403) {
      initMs = disc.elapsedMs;
      samplesMs.push(disc.elapsedMs);
      await handleOAuthChallenge(disc.status, disc.headers["www-authenticate"] ?? null, () =>
        sendStatelessDiscover(server.url, Math.min(timeoutMs, 5000), allowLocal, keepAlivePool),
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
      disc.parsed &&
      "result" in disc.parsed &&
      disc.parsed.result &&
      typeof disc.parsed.result === "object"
    ) {
      const resObj = disc.parsed.result as Record<string, unknown>;
      initMs = disc.elapsedMs;
      samplesMs.push(disc.elapsedMs);
      handshakeMode = "stateless-discover";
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
          name: typeof si.name === "string" ? si.name : undefined,
          version: typeof si.version === "string" ? si.version : undefined,
          title: typeof si.title === "string" ? si.title : undefined,
        };
      }
      if (resObj.capabilities && typeof resObj.capabilities === "object") {
        capabilities = Object.keys(resObj.capabilities as Record<string, unknown>);
      }
      transportObserved = "streamable-http";

      const toolsResp = await fetchToolsList(
        server.url,
        handshakeMode,
        null,
        protocolVersion,
        timeoutMs,
        allowLocal,
        keepAlivePool,
      );

      // If `server/discover` is public (MCP 2026-07-28) but `tools/list` returns 401/403 (e.g. Apify!),
      // audit it cleanly as an auth-gated server rather than an open server missing tools!
      if (toolsResp.status === 401 || toolsResp.status === 403) {
        httpStatus = toolsResp.status;
        await handleOAuthChallenge(toolsResp.status, toolsResp.wwwAuthenticate, () =>
          sendStatelessDiscover(server.url, Math.min(timeoutMs, 5000), allowLocal, keepAlivePool),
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
        const analysis = analyzeTools(toolsResp.tools);
        tools = analysis.toolsAudit;
        securityFindings.push(...analysis.toolFindings);

        for (let s = samplesMs.length; s < latencySamplesTarget; s++) {
          try {
            const sampleResp = await sendStatelessDiscover(
              server.url,
              Math.min(timeoutMs, 5000),
              allowLocal,
              keepAlivePool,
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
        for (let s = samplesMs.length; s < latencySamplesTarget; s++) {
          try {
            const sampleResp = await sendStatelessDiscover(
              server.url,
              Math.min(timeoutMs, 5000),
              allowLocal,
              keepAlivePool,
            );
            samplesMs.push(sampleResp.elapsedMs);
          } catch {
            break;
          }
        }
      } else {
        authObserved = "open";
        status = "verified_open";
        for (let s = samplesMs.length; s < latencySamplesTarget; s++) {
          try {
            const sampleResp = await sendStatelessDiscover(
              server.url,
              Math.min(timeoutMs, 5000),
              allowLocal,
              keepAlivePool,
            );
            samplesMs.push(sampleResp.elapsedMs);
          } catch {
            break;
          }
        }
      }
    } else {
      // Step 2: Version step-down ladder via stateful `initialize`:
      // 2025-11-25 -> 2025-06-18 -> 2025-03-26 -> 2024-11-05
      let chosenResp: Awaited<ReturnType<typeof sendStatefulInitialize>> | null = null;
      let chosenOfferedVersion: string = STATEFUL_VERSION_LADDER[0];

      for (const ver of STATEFUL_VERSION_LADDER) {
        const resp = await sendStatefulInitialize(
          server.url,
          ver,
          timeoutMs,
          allowLocal,
          keepAlivePool,
        );
        chosenResp = resp;
        chosenOfferedVersion = ver;
        httpStatus = resp.status;
        captureHeaders(resp);

        if (resp.status === 401 || resp.status === 402 || resp.status === 403) break;
        if (
          resp.status >= 200 &&
          resp.status < 300 &&
          resp.parsed &&
          "result" in resp.parsed &&
          resp.parsed.result &&
          typeof resp.parsed.result === "object"
        ) {
          break;
        }

        const canStepDown =
          resp.status === 400 ||
          (resp.status >= 200 && resp.status < 300 && resp.parsed !== null && "error" in resp.parsed);
        if (!canStepDown) break;
      }

      const first = chosenResp!;
      initMs = first.elapsedMs;
      samplesMs.push(first.elapsedMs);
      const sessionId = first.headers["mcp-session-id"] ?? null;
      sessionIdReturned = Boolean(sessionId);

      if (first.status === 401 || first.status === 403) {
        await handleOAuthChallenge(first.status, first.headers["www-authenticate"] ?? null, () =>
          sendStatefulInitialize(
            server.url,
            chosenOfferedVersion,
            Math.min(timeoutMs, 5000),
            allowLocal,
            keepAlivePool,
          ),
        );
      } else if (first.status === 402) {
        transportObserved = server.transport === "sse" ? "sse" : "streamable-http";
        authObserved = "bearer-or-apikey";
        status = "payment_required";
        errorMsg = "HTTP 402 Payment Required";
      } else if (
        first.status >= 200 &&
        first.status < 300 &&
        first.parsed &&
        "result" in first.parsed &&
        first.parsed.result &&
        typeof first.parsed.result === "object"
      ) {
        const result = first.parsed.result as Record<string, unknown>;
        handshakeMode = "stateful-initialize";
        protocolVersion =
          typeof result.protocolVersion === "string" ? result.protocolVersion : chosenOfferedVersion;
        supportedProtocolVersions = [protocolVersion];
        if (result.serverInfo && typeof result.serverInfo === "object") {
          const si = result.serverInfo as Record<string, unknown>;
          serverInfo = {
            name: typeof si.name === "string" ? si.name : undefined,
            version: typeof si.version === "string" ? si.version : undefined,
            title: typeof si.title === "string" ? si.title : undefined,
          };
        }
        if (result.capabilities && typeof result.capabilities === "object") {
          capabilities = Object.keys(result.capabilities as Record<string, unknown>);
        }
        transportObserved = "streamable-http";

        const toolsResp = await fetchToolsList(
          server.url,
          handshakeMode,
          sessionId,
          protocolVersion,
          timeoutMs,
          allowLocal,
          keepAlivePool,
        );

        if (toolsResp.status === 401 || toolsResp.status === 403) {
          httpStatus = toolsResp.status;
          await handleOAuthChallenge(toolsResp.status, toolsResp.wwwAuthenticate, () =>
            sendStatefulInitialize(
              server.url,
              chosenOfferedVersion,
              Math.min(timeoutMs, 5000),
              allowLocal,
              keepAlivePool,
            ),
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
          const analysis = analyzeTools(toolsResp.tools);
          tools = analysis.toolsAudit;
          securityFindings.push(...analysis.toolFindings);

          for (let s = samplesMs.length; s < latencySamplesTarget; s++) {
            try {
              const sampleResp = await sendStatefulInitialize(
                server.url,
                chosenOfferedVersion,
                Math.min(timeoutMs, 5000),
                allowLocal,
                keepAlivePool,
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
          for (let s = samplesMs.length; s < latencySamplesTarget; s++) {
            try {
              const sampleResp = await sendStatefulInitialize(
                server.url,
                chosenOfferedVersion,
                Math.min(timeoutMs, 5000),
                allowLocal,
                keepAlivePool,
              );
              samplesMs.push(sampleResp.elapsedMs);
            } catch {
              break;
            }
          }
        }
      } else if (first.status === 405 || first.status === 404 || first.status === 400) {
        if (server.transport === "sse" || first.status === 405) {
          try {
            const sseProbe = await probeLegacySse(server.url, timeoutMs, allowLocal);
            samplesMs.push(sseProbe.elapsedMs);
            if (sseProbe.httpStatus === 401 || sseProbe.httpStatus === 403) {
              httpStatus = sseProbe.httpStatus;
              transportObserved = "sse";
              await handleOAuthChallenge(sseProbe.httpStatus, sseProbe.wwwAuthenticate, () =>
                probeLegacySse(server.url, Math.min(timeoutMs, 4500), allowLocal),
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
            errorMsg = `HTTP ${first.status} (${sseErr instanceof Error ? sseErr.message : String(sseErr)})`;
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
          status = first.status === 400 && first.parsed && "error" in first.parsed ? "non_mcp" : "http_error";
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
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const isTimeout =
      (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) ||
      /timed?\s*out|aborted/i.test(msg);
    status = isTimeout ? "timeout" : "network_error";
    errorMsg = msg;
  } finally {
    keepAlivePool.destroy();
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
  const score = computeScore({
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
  };
}
