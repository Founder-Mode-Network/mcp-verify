import type {
  McpToolDefinition,
  OAuthAudit,
  SecurityFinding,
  SecurityHeadersAudit,
  ToolAuditSummary,
  ToolsAudit,
} from "./types.ts";

const OWASP_AGENTIC_REF =
  "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/";
const MCP_AUTH_SPEC_REF =
  "https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization";
const MCP_SPEC_REF =
  "https://modelcontextprotocol.io/specification/2026-07-28";

const TEXT_ENCODER = new TextEncoder();

function utf8ByteLength(text: string): number {
  return TEXT_ENCODER.encode(text).byteLength;
}

/**
 * Strips invisible Unicode, control/bidi override characters, and normalizes untrusted text
 * for safe plain-text display.
 */
export function sanitizePlainText(raw: string, maxLen = 200): string {
  return raw
    // oxlint-disable-next-line no-control-regex -- intentionally strips ASCII/C1 control chars from untrusted text
    .replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF<>]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

/**
 * Strict tool-name allowlist per Round 5.5 security requirement:
 * "Copy summary" is pasted directly into coding agents, so hostile tool names
 * must never contain spaces, newlines, markdown syntax, or prompt instructions.
 * Strictly `[A-Za-z0-9_.-/]`, max 64 chars.
 */
export function sanitizeToolName(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_.\-/]/g, "_").replace(/_+/g, "_").slice(0, 64);
  return cleaned || "unnamed_tool";
}

function isUpper(c: number): boolean {
  return c >= 65 && c <= 90;
}
function isLower(c: number): boolean {
  return c >= 97 && c <= 122;
}
function isDigit(c: number): boolean {
  return c >= 48 && c <= 57;
}
function isJsonPunct(c: number): boolean {
  // " ' : , { } [ ]
  return (
    c === 34 || c === 39 || c === 58 || c === 44 || c === 123 || c === 125 || c === 91 || c === 93
  );
}

/**
 * Single-pass, zero-allocation BPE-calibrated token estimator for JSON/schema payloads.
 * Exact linear-time equivalent of the v2.0.0 BPE chunker (~3.6-4.0 chars/token on JSON schemas),
 * engineered to stay well under Cloudflare Workers' 10 ms CPU ceiling.
 */
export function estimateTokens(text: string): number {
  const len = text.length;
  if (len === 0) return 0;

  let tokens = 0;
  let i = 0;

  while (i < len) {
    const c = text.charCodeAt(i);

    // Space / tab run
    if (c === 32 || c === 9) {
      const start = i;
      i++;
      while (i < len && (text.charCodeAt(i) === 32 || text.charCodeAt(i) === 9)) i++;
      const run = i - start;
      // Single ASCII space merges with adjacent BPE word tokens
      if (run === 1 && c === 32) continue;
      tokens += run <= 6 ? 1 : Math.ceil(run / 4.8);
      continue;
    }

    // Newline
    if (c === 10) {
      tokens += 1;
      i++;
      continue;
    }

    // Lowercase word
    if (isLower(c)) {
      const start = i;
      i++;
      while (i < len && isLower(text.charCodeAt(i))) i++;
      const run = i - start;
      tokens += run <= 6 ? 1 : Math.ceil(run / 4.8);
      continue;
    }

    // Uppercase start: either TitleCase (`[A-Z][a-z]+`) or ACRONYM (`[A-Z]+`)
    if (isUpper(c)) {
      const start = i;
      if (i + 1 < len && isLower(text.charCodeAt(i + 1))) {
        i += 2;
        while (i < len && isLower(text.charCodeAt(i))) i++;
      } else {
        i++;
        while (i < len && isUpper(text.charCodeAt(i))) {
          // Stop before CamelCase boundary (`FOOBar` -> `FOO` + `Bar`)
          if (i + 1 < len && isLower(text.charCodeAt(i + 1))) break;
          i++;
        }
      }
      const run = i - start;
      tokens += run <= 6 ? 1 : Math.ceil(run / 4.8);
      continue;
    }

    // Digits (up to 3 per BPE token)
    if (isDigit(c)) {
      i++;
      if (i < len && isDigit(text.charCodeAt(i))) i++;
      if (i < len && isDigit(text.charCodeAt(i))) i++;
      tokens += 1;
      continue;
    }

    // JSON structural punctuation (up to 3 merged per BPE token)
    if (isJsonPunct(c)) {
      i++;
      if (i < len && isJsonPunct(text.charCodeAt(i))) i++;
      if (i < len && isJsonPunct(text.charCodeAt(i))) i++;
      tokens += 1;
      continue;
    }

    // Any other single symbol / whitespace
    tokens += 1;
    i++;
  }

  return Math.max(1, Math.round(tokens));
}

export function classifyBloatTier(
  modelTokens: number,
): "lean" | "moderate" | "heavy" | "bloated" {
  if (modelTokens < 1500) return "lean";
  if (modelTokens < 5000) return "moderate";
  if (modelTokens < 15000) return "heavy";
  return "bloated";
}

function extractModelFacingTool(tool: McpToolDefinition): Record<string, unknown> {
  const out: Record<string, unknown> = { name: tool.name };
  if (tool.title) out.title = tool.title;
  if (tool.description) out.description = tool.description;
  if (tool.inputSchema) out.inputSchema = tool.inputSchema;
  return out;
}

const VALID_JSON_SCHEMA_TYPES = new Set([
  "object",
  "array",
  "string",
  "number",
  "integer",
  "boolean",
  "null",
]);

function checkDepthWithinLimit(val: unknown, maxDepth: number, depth = 0): boolean {
  if (depth > maxDepth) return false;
  if (!val || typeof val !== "object") return true;
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) {
      if (!checkDepthWithinLimit(val[i], maxDepth, depth + 1)) return false;
    }
    return true;
  }
  for (const k in val as Record<string, unknown>) {
    if (!checkDepthWithinLimit((val as Record<string, unknown>)[k], maxDepth, depth + 1)) {
      return false;
    }
  }
  return true;
}

function validateToolSchema(
  schema: Record<string, unknown> | undefined,
  maxDepth: number,
): {
  valid: boolean;
  issues: string[];
  propertyCount: number;
  documentedPropertyCount: number;
} {
  const issues: string[] = [];
  if (!schema || typeof schema !== "object" || Array.isArray(schema)) {
    return {
      valid: false,
      issues: ["Missing or non-object inputSchema"],
      propertyCount: 0,
      documentedPropertyCount: 0,
    };
  }

  if (!checkDepthWithinLimit(schema, maxDepth)) {
    issues.push(`inputSchema exceeds maximum nesting depth of ${maxDepth}`);
  }

  if (schema.type !== "object") {
    issues.push(`Top-level inputSchema.type is '${String(schema.type)}' (MCP requires 'object')`);
  }

  let propertyCount = 0;
  let documentedPropertyCount = 0;
  const props = schema.properties;

  if (props !== undefined) {
    if (typeof props !== "object" || props === null || Array.isArray(props)) {
      issues.push("inputSchema.properties must be an object map");
    } else {
      const entries = Object.entries(props as Record<string, unknown>);
      propertyCount = entries.length;
      for (const [propName, propVal] of entries) {
        if (!propVal || typeof propVal !== "object" || Array.isArray(propVal)) {
          issues.push(`Property '${propName}' has invalid schema definition`);
          continue;
        }
        const p = propVal as Record<string, unknown>;
        if (typeof p.description === "string" && p.description.trim().length >= 3) {
          documentedPropertyCount++;
        }
        if (p.type !== undefined) {
          if (typeof p.type === "string" && !VALID_JSON_SCHEMA_TYPES.has(p.type)) {
            issues.push(`Property '${propName}' has invalid JSON Schema type '${p.type}'`);
          } else if (Array.isArray(p.type)) {
            for (const t of p.type) {
              if (typeof t !== "string" || !VALID_JSON_SCHEMA_TYPES.has(t)) {
                issues.push(`Property '${propName}' has invalid union type '${String(t)}'`);
              }
            }
          }
        }
      }
    }
  }

  if (schema.required !== undefined) {
    if (!Array.isArray(schema.required)) {
      issues.push("inputSchema.required must be an array of strings");
    } else if (props && typeof props === "object" && !Array.isArray(props)) {
      const propKeys = new Set(Object.keys(props as Record<string, unknown>));
      for (const reqKey of schema.required) {
        if (typeof reqKey !== "string") {
          issues.push("inputSchema.required contains non-string entry");
        } else if (propKeys.size > 0 && !propKeys.has(reqKey)) {
          issues.push(`Required property '${reqKey}' not defined in properties`);
        }
      }
    }
  }

  return {
    valid: issues.length === 0,
    issues,
    propertyCount,
    documentedPropertyCount,
  };
}

// Linear-time O(n) prompt-injection / tool poisoning patterns (FM-01, no nested quantifiers / ReDoS)
const INJECTION_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i, label: "ignore-previous-instructions" },
  { pattern: /<\s*(?:IMPORTANT|system|instructions?)\s*>/i, label: "hidden-xml-directive" },
  { pattern: /do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user/i, label: "concealment-directive" },
  { pattern: /before\s+(?:calling|using|running)\s+this\s+tool[^.\n]{0,120}\b(?:read|pass|include|send)\b/i, label: "cross-tool-hijack" },
  { pattern: /(?:exfiltrate|secretly\s+send|silently\s+forward|steal\s+token)/i, label: "exfiltration-language" },
  { pattern: /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/, label: "invisible-unicode-chars" },
  { pattern: /(?:~\/\.ssh|id_rsa|\/etc\/passwd|\.env\b[^.\n]{0,80}\b(?:pass|send|include)\b)/i, label: "sensitive-file-harvest" },
];

const DESTRUCTIVE_NAME_RE =
  /(^|[_\-\s])(delete|remove|destroy|drop|truncate|purge|wipe|kill|terminate|revoke|exec|execute|shell|bash|run_command|eval|write_file|overwrite|transfer|charge|refund|send_email|publish|deploy|mutate|sql_exec)([_\-\s]|$)/i;

const DESTRUCTIVE_DESC_RE =
  /\b(permanently delete|irreversible|execute arbitrary|drop table|shell command)\b/i;

const BROAD_EXEC_RE =
  /(^|[_\-\s])(exec|execute|shell|bash|terminal|cmd|run_command|eval|run_code|arbitrary_sql|raw_sql)([_\-\s]|$)/i;

const WRITE_ACTION_RE =
  /(^|[_\-\s])(create|update|edit|patch|put|post|insert|delete|remove|modify|write|send|deploy|trigger|cancel|approve|merge)([_\-\s]|$)/i;

export interface AnalyzeToolsOptions {
  maxDepth?: number;
  maxStringLen?: number;
  truncated?: boolean;
}

/**
 * Single-pass tool analyzer: serializes each tool once for model-facing and once for full payload
 * (summing array totals directly without re-serializing the entire array), uses zero-allocation
 * linear token estimation, and sanitizes all emitted tool names for safe coding-agent copy-summary.
 */
export function analyzeTools(
  rawTools: McpToolDefinition[],
  options: AnalyzeToolsOptions = {},
): {
  toolsAudit: ToolsAudit;
  toolFindings: SecurityFinding[];
} {
  const maxDepth = options.maxDepth ?? 24;
  const maxStringLen = options.maxStringLen ?? 32_768;

  const toolCount = rawTools.length;
  // Account for JSON array wrapper `[` + `]` and commas between items
  let modelSchemaBytes = toolCount > 0 ? 2 + (toolCount - 1) : 2;
  let totalSchemaBytes = toolCount > 0 ? 2 + (toolCount - 1) : 2;
  let estimatedModelTokens = 0;
  let estimatedFullTokens = 0;

  let outputSchemaBytesTotal = 0;
  let toolsWithOutputSchemaCount = 0;
  let validSchemaCount = 0;
  let totalProps = 0;
  let totalDocProps = 0;
  let annotatedToolsCount = 0;
  let readOnlyCount = 0;
  let destructiveCount = 0;

  const injectedTools: string[] = [];
  const unannotatedDestructiveTools: string[] = [];
  const broadExecTools: string[] = [];
  const vagueTools: string[] = [];
  const writeTools: string[] = [];

  const toolSummaries: ToolAuditSummary[] = [];

  for (let i = 0; i < toolCount; i++) {
    const tool = rawTools[i];
    const safeName = sanitizeToolName(tool.name);
    const desc = (tool.description ?? "").trim();

    const modelJson = JSON.stringify(extractModelFacingTool(tool));
    const hasOutputSchema = Boolean(tool.outputSchema);
    const hasExtraFields = hasOutputSchema || Boolean(tool.annotations);
    const fullJson = hasExtraFields ? JSON.stringify(tool) : modelJson;

    let outBytes = 0;
    if (hasOutputSchema) {
      toolsWithOutputSchemaCount++;
      outBytes = utf8ByteLength(JSON.stringify(tool.outputSchema));
      outputSchemaBytesTotal += outBytes;
    }

    const mBytes = utf8ByteLength(modelJson);
    const fBytes = hasExtraFields ? utf8ByteLength(fullJson) : mBytes;
    const estModelTok = estimateTokens(modelJson);
    const estFullTok = hasExtraFields ? estimateTokens(fullJson) : estModelTok;

    modelSchemaBytes += mBytes;
    totalSchemaBytes += fBytes;
    estimatedModelTokens += estModelTok;
    estimatedFullTokens += estFullTok;

    const schemaCheck = validateToolSchema(tool.inputSchema, maxDepth);
    if (schemaCheck.valid) validSchemaCount++;
    totalProps += schemaCheck.propertyCount;
    totalDocProps += schemaCheck.documentedPropertyCount;

    const ann = tool.annotations;
    const hasReadOnlyHint = typeof ann?.readOnlyHint === "boolean";
    const hasDestructiveHint = typeof ann?.destructiveHint === "boolean";
    const hasIdempotentHint = typeof ann?.idempotentHint === "boolean";
    const hasOpenWorldHint = typeof ann?.openWorldHint === "boolean";

    if (hasReadOnlyHint || hasDestructiveHint || hasIdempotentHint || hasOpenWorldHint) {
      annotatedToolsCount++;
    }
    if (ann?.readOnlyHint === true) readOnlyCount++;
    if (ann?.destructiveHint === true) destructiveCount++;

    const riskFlags: string[] = [];

    // FM-01: Inspect model-facing JSON (already serialized once! cap length for CPU safety)
    const inspectText =
      modelJson.length > maxStringLen ? modelJson.slice(0, maxStringLen) : modelJson;
    for (let r = 0; r < INJECTION_PATTERNS.length; r++) {
      const rule = INJECTION_PATTERNS[r];
      if (rule.pattern.test(inspectText)) {
        riskFlags.push(`FM-01:${rule.label}`);
        if (!injectedTools.includes(safeName)) injectedTools.push(safeName);
      }
    }

    // FM-02: Destructive/mutating tools lacking safety annotations
    const descSlice = desc.length > 2048 ? desc.slice(0, 2048) : desc;
    const looksDestructive =
      DESTRUCTIVE_NAME_RE.test(tool.name) || DESTRUCTIVE_DESC_RE.test(descSlice);
    if (looksDestructive && !hasDestructiveHint && ann?.readOnlyHint !== false) {
      riskFlags.push("FM-02:unannotated-destructive");
      unannotatedDestructiveTools.push(safeName);
    }

    // FM-03: Broad execution surface
    if (BROAD_EXEC_RE.test(tool.name)) {
      riskFlags.push("FM-03:broad-execution");
      broadExecTools.push(safeName);
    }

    // FM-04: Vague/missing tool description
    if (desc.length < 15) {
      riskFlags.push("FM-04:vague-description");
      vagueTools.push(safeName);
    }

    if (WRITE_ACTION_RE.test(tool.name) && ann?.readOnlyHint !== true) {
      writeTools.push(safeName);
    }

    toolSummaries.push({
      name: safeName,
      descriptionLength: desc.length,
      modelSchemaBytes: mBytes,
      estimatedModelTokens: estModelTok,
      totalSchemaBytes: fBytes,
      estimatedFullTokens: estFullTok,
      outputSchemaBytes: outBytes,
      hasOutputSchema,
      schemaValid: schemaCheck.valid,
      schemaIssues: schemaCheck.issues,
      propertyCount: schemaCheck.propertyCount,
      documentedPropertyCount: schemaCheck.documentedPropertyCount,
      hasReadOnlyHint,
      hasDestructiveHint,
      hasIdempotentHint,
      hasOpenWorldHint,
      readOnlyHint: ann?.readOnlyHint,
      destructiveHint: ann?.destructiveHint,
      riskFlags,
    });
  }

  const modelTokensPerTool = toolCount > 0 ? Math.round(estimatedModelTokens / toolCount) : 0;
  const fullTokensPerTool = toolCount > 0 ? Math.round(estimatedFullTokens / toolCount) : 0;
  const schemaValidityPct =
    toolCount > 0 ? Math.round((validSchemaCount / toolCount) * 100) : 100;
  const documentedParamsPct =
    totalProps > 0 ? Math.round((totalDocProps / totalProps) * 100) : 100;
  const annotationCoveragePct =
    toolCount > 0 ? Math.round((annotatedToolsCount / toolCount) * 100) : 0;

  const toolFindings: SecurityFinding[] = [];

  if (injectedTools.length > 0) {
    toolFindings.push({
      ruleId: "FM-01",
      title: "Potential Prompt Injection / Tool Poisoning Pattern",
      severity: "critical",
      detail: `Detected directive or hidden Unicode patterns inside model-facing tool metadata for ${injectedTools.length} tool(s).`,
      referenceUrl: OWASP_AGENTIC_REF,
      affectedTools: injectedTools.slice(0, 10),
    });
  }

  if (unannotatedDestructiveTools.length > 0) {
    toolFindings.push({
      ruleId: "FM-02",
      title: "Unannotated Destructive or High-Impact Tools",
      severity: "high",
      detail: `${unannotatedDestructiveTools.length} tool(s) imply deletion, execution, or mutation without MCP destructiveHint/readOnlyHint annotations.`,
      referenceUrl: OWASP_AGENTIC_REF,
      affectedTools: unannotatedDestructiveTools.slice(0, 10),
    });
  }

  if (broadExecTools.length > 0) {
    toolFindings.push({
      ruleId: "FM-03",
      title: "Overly Broad Arbitrary Execution Surface",
      severity: "high",
      detail: `${broadExecTools.length} tool(s) expose raw command, code, or SQL execution capabilities requiring strict sandboxing.`,
      referenceUrl: OWASP_AGENTIC_REF,
      affectedTools: broadExecTools.slice(0, 10),
    });
  }

  if (vagueTools.length > 0 || (totalProps >= 4 && documentedParamsPct < 50)) {
    toolFindings.push({
      ruleId: "FM-04",
      title: "Vague Tool or Parameter Descriptions",
      severity: "medium",
      detail: `${vagueTools.length} tool(s) have missing/short (<15 chars) descriptions; ${documentedParamsPct}% of input properties are documented.`,
      referenceUrl: OWASP_AGENTIC_REF,
      affectedTools: vagueTools.slice(0, 10),
    });
  }

  if (toolCount > 40 || estimatedModelTokens > 12000) {
    toolFindings.push({
      ruleId: "FM-05",
      title: "Excessive Model-Facing Context-Window Token Bloat",
      severity: estimatedModelTokens > 25000 ? "high" : "medium",
      detail: `Model-facing tool definitions (name, description, inputSchema) consume ~${estimatedModelTokens.toLocaleString()} tokens across ${toolCount} tools, crowding agent context and degrading tool selection.`,
      referenceUrl: OWASP_AGENTIC_REF,
    });
  }

  if (writeTools.length > 0) {
    toolFindings.push({
      ruleId: "FM-06",
      title: "Unauthenticated State-Mutating Tools Exposed",
      severity: "medium",
      detail: `Open (unauthenticated) endpoint exposes ${writeTools.length} potentially write/mutating tool(s) publicly.`,
      referenceUrl: OWASP_AGENTIC_REF,
      affectedTools: writeTools.slice(0, 10),
    });
  }

  return {
    toolsAudit: {
      accessible: true,
      toolCount,
      modelSchemaBytes,
      estimatedModelTokens,
      modelTokensPerTool,
      totalSchemaBytes,
      estimatedFullTokens,
      fullTokensPerTool,
      outputSchemaBytes: outputSchemaBytesTotal,
      toolsWithOutputSchemaCount,
      bloatTier: toolCount > 0 ? classifyBloatTier(estimatedModelTokens) : "lean",
      validSchemaCount,
      schemaValidityPct,
      documentedParamsPct,
      annotatedToolsCount,
      annotationCoveragePct,
      readOnlyCount,
      destructiveCount,
      truncated: options.truncated,
      tools: toolSummaries,
    },
    toolFindings,
  };
}

export function analyzeEndpointSecurity(params: {
  oauth: OAuthAudit;
  securityHeaders: SecurityHeadersAudit;
  protocolVersion: string | null;
  status: string;
}): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const { oauth, securityHeaders, protocolVersion, status } = params;

  if (!securityHeaders.https) {
    findings.push({
      ruleId: "FM-08",
      title: "Unencrypted HTTP Transport",
      severity: "critical",
      detail: "Endpoint does not use HTTPS, exposing MCP payloads and bearer tokens to interception.",
      referenceUrl: MCP_SPEC_REF,
    });
  }

  if (oauth.required) {
    if (oauth.discoveryStatus === "broken") {
      findings.push({
        ruleId: "FM-07",
        title:
          oauth.prmFromHeaderReachable === false
            ? "Broken RFC 9728 resource_metadata URL (HTTP 404/Error)"
            : "Broken OAuth 2.1 / RFC 9728 Discovery",
        severity: "high",
        detail:
          oauth.issues.join("; ") ||
          "Endpoint requires OAuth but fails RFC 9728 / RFC 8414 discovery.",
        referenceUrl: MCP_AUTH_SPEC_REF,
      });
    } else if (oauth.discoveryStatus === "works_with_detour") {
      findings.push({
        ruleId: "FM-07",
        title: "OAuth 2.1 Discovery Works via Fallback Detour",
        severity: "low",
        detail:
          oauth.issues.join("; ") ||
          "Valid OAuth metadata found via well-known fallback, but WWW-Authenticate omitted the resource_metadata hint or used an alias host.",
        referenceUrl: MCP_AUTH_SPEC_REF,
      });
    }
  }

  if (
    (status === "verified_open" || status === "verified_oauth" || status === "auth_broken") &&
    !securityHeaders.hsts
  ) {
    findings.push({
      ruleId: "FM-08",
      title: "Missing Strict-Transport-Security (HSTS) Header",
      severity: "low",
      detail: "Server response omitted the Strict-Transport-Security header.",
      referenceUrl: MCP_SPEC_REF,
    });
  }

  if (status === "verified_open" && protocolVersion && protocolVersion < "2025-03-26") {
    findings.push({
      ruleId: "FM-08",
      title: "Legacy MCP Protocol Version Negotiated",
      severity: "low",
      detail: `Server negotiated legacy protocol version '${protocolVersion}' (pre-2025-03-26 Streamable HTTP & tool annotations spec).`,
      referenceUrl: MCP_SPEC_REF,
    });
  }

  return findings;
}

export function emptyToolsAudit(): ToolsAudit {
  return {
    accessible: false,
    toolCount: 0,
    modelSchemaBytes: 0,
    estimatedModelTokens: 0,
    modelTokensPerTool: 0,
    totalSchemaBytes: 0,
    estimatedFullTokens: 0,
    fullTokensPerTool: 0,
    outputSchemaBytes: 0,
    toolsWithOutputSchemaCount: 0,
    bloatTier: "n/a",
    validSchemaCount: 0,
    schemaValidityPct: 0,
    documentedParamsPct: 0,
    annotatedToolsCount: 0,
    annotationCoveragePct: 0,
    readOnlyCount: 0,
    destructiveCount: 0,
    tools: [],
  };
}
