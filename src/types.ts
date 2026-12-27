import type { CategoryGroup } from "./categories.ts";

export type TransportType = "streamable-http" | "sse" | "stdio-static";

export type AuthDeclared =
  | "oauth2.1"
  | "oauth2.1-no-dcr"
  | "api-key"
  | "open"
  | "unknown";

export type ProbeStatus =
  | "verified_open"
  | "verified_oauth"
  | "verified_auth_apikey"
  | "payment_required"
  | "auth_broken"
  | "legacy_sse"
  | "non_mcp"
  | "http_error"
  | "timeout"
  | "network_error"
  | "static_manifest";

export type OAuthDiscoveryStatus =
  | "works"
  | "works_with_detour"
  | "broken"
  | "api_key"
  | "not_required";

export type HandshakeMode =
  | "stateless-discover"
  | "stateful-initialize"
  | "none";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface CorpusServer {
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
  transport: TransportType;
  authDeclared: AuthDeclared;
  source: "awesome-remote-mcp" | "official-mcp-registry" | "featured";
  registryName?: string;
  version?: string;
  featured?: boolean;
  staticManifest?: {
    packageRegistry?: string;
    packageIdentifier?: string;
    runtimeHint?: string;
    hasEnvSecrets?: boolean;
  };
}

export interface CorpusFile {
  generatedAt: string;
  totalServers: number;
  remoteServers: number;
  staticStdioServers: number;
  sources: {
    name: string;
    url: string;
    count: number;
  }[];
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
  discoveryStatus: OAuthDiscoveryStatus;
  httpStatus: number | null;
  wwwAuthenticate: WwwAuthenticateParsed | null;
  prmCheckedUrls: string[];
  prmUrl: string | null;
  prmHttpStatus: number | null;
  prmValid: boolean;
  prmResource: string | null;
  prmResourceMatchesEndpoint: boolean;
  prmFromHeaderReachable: boolean | null;
  authorizationServers: string[];
  scopesSupported: string[];
  asmUrl: string | null;
  asmHttpStatus: number | null;
  asmValid: boolean;
  hasPkceS256: boolean;
  hasDynamicClientRegistration: boolean;
  hasClientIdMetadataSupport: boolean;
  authorizationEndpoint: string | null;
  tokenEndpoint: string | null;
  registrationEndpoint: string | null;
  rfc9728Compliant: boolean;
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

export interface ToolAuditSummary {
  name: string;
  descriptionLength: number;
  /** Bytes of { name, title?, description?, inputSchema? } sent to LLM */
  modelSchemaBytes: number;
  /** Estimated tokens of model-facing definition (used for scoring & bloat tier) */
  estimatedModelTokens: number;
  /** Bytes of the entire tool object returned in tools/list (incl. outputSchema, annotations) */
  totalSchemaBytes: number;
  /** Estimated tokens of the entire raw tool payload */
  estimatedFullTokens: number;
  /** Bytes of outputSchema alone (0 if absent) */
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

export interface SecurityFinding {
  /** FounderMode deterministic check ID: FM-01 through FM-08 */
  ruleId: string;
  title: string;
  severity: Severity;
  detail: string;
  /** Inspiration reference (e.g. OWASP Top 10 for Agentic Applications / MCP spec) */
  referenceUrl: string;
  affectedTools?: string[];
}

export interface ToolsAudit {
  accessible: boolean;
  toolCount: number;
  /** Model-facing payload: { name, title?, description?, inputSchema? } */
  modelSchemaBytes: number;
  estimatedModelTokens: number;
  modelTokensPerTool: number;
  /** Full tools/list wire payload including outputSchema & annotations */
  totalSchemaBytes: number;
  estimatedFullTokens: number;
  fullTokensPerTool: number;
  outputSchemaBytes: number;
  toolsWithOutputSchemaCount: number;
  /** Classified strictly on estimatedModelTokens (what the model loads on connect) */
  bloatTier: "lean" | "moderate" | "heavy" | "bloated" | "n/a";
  validSchemaCount: number;
  schemaValidityPct: number;
  documentedParamsPct: number;
  annotatedToolsCount: number;
  annotationCoveragePct: number;
  readOnlyCount: number;
  destructiveCount: number;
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
  /** Raw category label from source */
  category: string;
  /** Normalized top-level category group (12 clean groups) */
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
}

export interface BenchmarkReport {
  schemaVersion: "2.0.0";
  harnessVersion: "2.0.0";
  packageName: "@foundermode/mcp-verify";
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
