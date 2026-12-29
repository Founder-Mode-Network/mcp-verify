import type { CategoryGroup } from "./categories.ts";

export type TransportType = "streamable-http" | "sse" | "stdio-static";
export type AuthDeclared = "none" | "open" | "oauth2.1" | "oauth2.1-no-dcr" | "api-key" | "unknown";
export type HandshakeMode = "stateless-discover" | "stateful-initialize" | "none";

export type ProbeStatus =
  | "verified_open"
  | "verified_oauth"
  | "verified_auth_apikey"
  | "auth_broken"
  | "payment_required"
  | "legacy_sse"
  | "non_mcp"
  | "timeout"
  | "http_error"
  | "network_error"
  | "static_manifest";

export type AdmissionEvidence =
  | "handshake_verified"
  | "oauth_mcp_strict"
  | "oauth_partial"
  | "ineligible";

export type PartialCode =
  | "tools_bytes_cap"
  | "tools_count_cap"
  | "tools_pages_cap"
  | "oauth_budget_cap"
  | "deadline_exceeded";

export interface CorpusServer {
  id: string;
  slug: string;
  name: string;
  vendor: string;
  category: string;
  categoryGroup?: CategoryGroup;
  description: string;
  url: string;
  websiteUrl?: string;
  repositoryUrl?: string;
  transport: TransportType;
  authDeclared: AuthDeclared;
  source: "featured" | "awesome-remote-mcp" | "official-mcp-registry" | "community";
  featured?: boolean;
  version?: string;
  registryName?: string;
  staticManifest?: {
    registryType?: string;
    packageRegistry?: string;
    packageIdentifier: string;
    runtimeHint?: string;
    requiresApiKey?: boolean;
    hasEnvSecrets?: boolean;
    envVars?: string[];
  };
}

export interface CorpusFile {
  generatedAt: string;
  totalServers: number;
  remoteServers: number;
  staticStdioServers: number;
  sources: { name: string; url: string; count: number }[];
  servers: CorpusServer[];
}

export interface WwwAuthenticateParsed {
  raw: string;
  scheme: string | null;
  resourceMetadataUrl: string | null;
  scope: string | null;
  error: string | null;
  errorDescription: string | null;
}

export interface OAuthAudit {
  required: boolean;
  discoveryStatus: "works" | "works_with_detour" | "broken" | "api_key" | "not_required";
  httpStatus: number | null;
  wwwAuthenticate: WwwAuthenticateParsed | null;
  prmCheckedUrls: string[];
  prmUrl: string | null;
  prmHttpStatus: number | null;
  prmValid: boolean;
  prmResource: string | null;
  prmResourceMatchesEndpoint: boolean;
  /** Exact RFC 9728 §3.3 literal equality (used for Tier 2 strict community admission) */
  prmResourceExactMatch?: boolean;
  prmFromHeaderReachable: boolean | null;
  authorizationServers: string[];
  scopesSupported: string[];
  asmUrl: string | null;
  asmHttpStatus: number | null;
  asmValid: boolean;
  /** Returned `issuer` from RFC 8414 / OIDC authorization server metadata */
  asmIssuer?: string | null;
  /** Exact RFC 8414 §3.3 literal equality against authorization_servers[0] */
  asmIssuerMatchesAuthServer?: boolean;
  hasPkceS256: boolean;
  hasDynamicClientRegistration: boolean;
  hasClientIdMetadataSupport: boolean;
  authorizationEndpoint: string | null;
  tokenEndpoint: string | null;
  registrationEndpoint: string | null;
  rfc9728Compliant: boolean;
  /** True when OAuth discovery was stopped early by Worker budget caps */
  discoveryTruncated?: boolean;
  issues: string[];
}

export interface McpToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: {
    title?: string;
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
}

export interface SecurityFinding {
  ruleId: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  detail: string;
  referenceUrl: string;
  affectedTools?: string[];
}

export interface ToolAuditSummary {
  name: string;
  descriptionLength: number;
  modelSchemaBytes: number;
  estimatedModelTokens: number;
  totalSchemaBytes: number;
  estimatedFullTokens: number;
  outputSchemaBytes: number;
  hasOutputSchema: boolean;
  schemaValid: boolean;
  schemaIssues: string[];
  propertyCount: number;
  documentedPropertyCount: number;
  hasReadOnlyHint: boolean;
  hasDestructiveHint: boolean;
  hasIdempotentHint: boolean;
  hasOpenWorldHint: boolean;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  riskFlags: string[];
}

export interface ToolsAudit {
  accessible: boolean;
  toolCount: number;
  modelSchemaBytes: number;
  estimatedModelTokens: number;
  modelTokensPerTool: number;
  totalSchemaBytes: number;
  estimatedFullTokens: number;
  fullTokensPerTool: number;
  outputSchemaBytes: number;
  toolsWithOutputSchemaCount: number;
  bloatTier: "lean" | "moderate" | "heavy" | "bloated" | "n/a";
  validSchemaCount: number;
  schemaValidityPct: number;
  documentedParamsPct: number;
  annotatedToolsCount: number;
  annotationCoveragePct: number;
  readOnlyCount: number;
  destructiveCount: number;
  truncated?: boolean;
  tools: ToolAuditSummary[];
}

export interface LatencyMetrics {
  samplesMs: number[];
  sampleCount: number;
  metricLabel: "fastest_of_3" | "fastest_of_2" | "single_sample" | "none";
  fastestMs: number | null;
  medianMs: number | null;
  slowestMs: number | null;
  initializeMs: number | null;
  toolsListMs: number | null;
}

export interface SecurityHeadersAudit {
  https: boolean;
  hsts: boolean;
  xContentTypeOptions: boolean;
  corsAllowOrigin: string | null;
  serverHeader: string | null;
}

export interface ScoreBreakdown {
  mode: "open" | "auth-gated" | "unreachable" | "static-manifest";
  total: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F" | "N/A";
  categories: {
    key: string;
    label: string;
    score: number;
    max: number;
    notes: string;
  }[];
}

export interface ProbeLocation {
  colo: string | null;
  country: string | null;
  label: string;
}

export interface VerificationResult {
  id: string;
  slug: string;
  name: string;
  vendor: string;
  category: string;
  categoryGroup: CategoryGroup;
  description: string;
  url: string;
  websiteUrl?: string;
  repositoryUrl?: string;
  source: CorpusServer["source"];
  featured?: boolean;
  transportDeclared: TransportType;
  transportObserved: "streamable-http" | "sse" | "stdio-static" | "unknown";
  authDeclared: AuthDeclared;
  authObserved:
    | "open"
    | "oauth2.1"
    | "oauth2.1-detour"
    | "oauth2.1-broken"
    | "bearer-or-apikey"
    | "unknown";
  status: ProbeStatus;
  verifiedAt: string;
  httpStatus: number | null;
  error: string | null;
  handshakeMode: HandshakeMode;
  protocolVersion: string | null;
  supportedProtocolVersions: string[];
  serverInfo: {
    name?: string;
    version?: string;
    title?: string;
  } | null;
  capabilities: string[];
  sessionIdReturned: boolean;
  contentType: string | null;
  latency: LatencyMetrics;
  securityHeaders: SecurityHeadersAudit;
  oauth: OAuthAudit;
  tools: ToolsAudit;
  securityFindings: SecurityFinding[];
  score: ScoreBreakdown;
  /** Independent admission gate (separated from diagnostic status) */
  admissionEvidence: AdmissionEvidence;
  /** Partial execution details when bounded Worker budgets stopped analysis early */
  completeness: "full" | "partial";
  partialCode: PartialCode | null;
  partialReason: string | null;
}

export interface BenchmarkReport {
  schemaVersion: "2.1.0";
  harnessVersion: "2.1.0";
  packageName: "@foundermode/mcp-verify";
  generationId: string;
  generatedAt: string;
  probeLocation: ProbeLocation;
  summary: {
    totalServers: number;
    remoteProbed: number;
    staticManifestCount: number;
    reachableRemote: number;
    verifiedOpen: number;
    verifiedOAuth: number;
    verifiedApiKey: number;
    authBroken: number;
    legacySse: number;
    unreachableOrError: number;
    oauthRequiredCount: number;
    oauthWorksCount: number;
    oauthDetourCount: number;
    oauthBrokenCount: number;
    rfc9728CompliantCount: number;
    dcrSupportedCount: number;
    cimdSupportedCount: number;
    pkceSupportedCount: number;
    toolsInspectedServers: number;
    totalToolsInspected: number;
    avgScoreReachable: number;
    medianFastestMs: number | null;
    medianModelContextTokens: number | null;
    maxModelContextTokens: number | null;
    medianFullPayloadTokens: number | null;
    maxFullPayloadTokens: number | null;
    securityCriticalFindings: number;
    securityHighFindings: number;
    securityMediumFindings: number;
    securityLowFindings: number;
    protocolVersions: Record<string, number>;
    categoryGroups: Record<string, number>;
    categories: Record<string, number>;
  };
  results: VerificationResult[];
}

export interface HttpTransportRequestOptions {
  method: "GET" | "POST";
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
  maxBytes: number;
  maxRedirects?: number;
  allowLocal?: boolean;
  /** Reject cross-origin POST redirects (required on public Worker & community scans) */
  rejectCrossOriginPostRedirects?: boolean;
  /** Enforce strict public HTTPS:443 policy on every hop */
  strictPublicPolicy?: boolean;
  /** Shared origin cap enforced across initial request AND every redirect hop */
  originBudget?: { origins: Set<string>; maxOrigins: number };
  /** Optional early-stop predicate for SSE responses (legacy accumulated fallback) */
  stopWhen?: (accumulatedText: string, contentType: string | null) => boolean;
  /** Optional O(N) incremental single-line early-stop predicate for SSE responses */
  stopWhenLine?: (line: string, contentType: string | null) => boolean;
}

export interface HttpTransportResponse {
  status: number;
  finalUrl: string;
  headers: Record<string, string>;
  bodyText: string;
  bytesRead: number;
  truncated: boolean;
  elapsedMs: number;
  redirectCount: number;
}

export interface HttpTransport {
  request(url: string, opts: HttpTransportRequestOptions): Promise<HttpTransportResponse>;
  destroy?(): void;
}
