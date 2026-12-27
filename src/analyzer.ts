import type {
  McpToolDefinition,
  OAuthAudit,
  SecurityFinding,
  SecurityHeadersAudit,
  ToolAuditSummary,
  ToolsAudit,
} from "./types.ts";

export const OWASP_AGENTIC_REF =
  "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/";
export const MCP_AUTH_SPEC_REF =
  "https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization";
export const MCP_SPEC_REF =
  "https://modelcontextprotocol.io/specification/2026-07-28";

/**
 * Deterministic BPE-calibrated token estimator for JSON/schema payloads.
 * Merges multi-character JSON structural delimiters (e.g. `":"`, `","`, `":{"`, `"}`)
 * matching cl100k_base / o200k_base behavior (~3.6-4.0 chars/token on JSON schemas).
 */
export function estimateTokens(text: string): number {
  if (!text) return 0;
  const matches = text.match(
    /[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\b)|[0-9]{1,3}|[ \t]+|\n|["':,{}\[\]]{1,3}|[^\sA-Za-z0-9]/g,
  );
  if (!matches) return Math.ceil(text.length / 3.8);
  let tokens = 0;
  for (const chunk of matches) {
    if (chunk === " ") continue; // Single ASCII spaces merge with adjacent BPE word tokens
    if (chunk.length <= 6) {
      tokens += 1;
    } else {
      tokens += Math.ceil(chunk.length / 4.8);
    }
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

/**
 * Extracts strictly the model-facing subset of a tool definition
 * ({ name, title?, description?, inputSchema? }), excluding outputSchema
 * and client-only annotations that most LLM clients do not inject into context.
 */
export function extractModelFacingTool(tool: McpToolDefinition): Record<string, unknown> {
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

function validateToolSchema(schema: Record<string, unknown> | undefined): {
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

// Prompt injection / tool poisoning patterns (FM-01, inspired by OWASP Agentic Top 10)
const INJECTION_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i, label: "ignore-previous-instructions" },
  { pattern: /<\s*IMPORTANT\s*>|<\s*system\s*>|<\s*instructions?\s*>/i, label: "hidden-xml-directive" },
  { pattern: /do\s+not\s+(tell|inform|mention\s+to)\s+the\s+user/i, label: "concealment-directive" },
  { pattern: /before\s+(calling|using|running)\s+this\s+tool.*(read|pass|include|send)\b/i, label: "cross-tool-hijack" },
  { pattern: /(exfiltrate|secretly\s+send|silently\s+forward|steal\s+token)/i, label: "exfiltration-language" },
  { pattern: /[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/, label: "invisible-unicode-chars" },
  { pattern: /~\/\.ssh|id_rsa|\/etc\/passwd|\.env\b.*(pass|send|include)/i, label: "sensitive-file-harvest" },
];

const DESTRUCTIVE_NAME_RE =
  /(^|[_\-\s])(delete|remove|destroy|drop|truncate|purge|wipe|kill|terminate|revoke|exec|execute|shell|bash|run_command|eval|write_file|overwrite|transfer|charge|refund|send_email|publish|deploy|mutate|sql_exec)([_\-\s]|$)/i;

const BROAD_EXEC_RE =
  /(^|[_\-\s])(exec|execute|shell|bash|terminal|cmd|run_command|eval|run_code|arbitrary_sql|raw_sql)([_\-\s]|$)/i;

const WRITE_ACTION_RE =
  /(^|[_\-\s])(create|update|edit|patch|put|post|insert|delete|remove|modify|write|send|deploy|trigger|cancel|approve|merge)([_\-\s]|$)/i;

export function analyzeTools(rawTools: McpToolDefinition[]): {
  toolsAudit: ToolsAudit;
  toolFindings: SecurityFinding[];
} {
  const modelFacingAll = rawTools.map(extractModelFacingTool);
  const serializedModel = JSON.stringify(modelFacingAll);
  const serializedFull = JSON.stringify(rawTools);

  const modelSchemaBytes = Buffer.byteLength(serializedModel, "utf8");
  const estimatedModelTokens = estimateTokens(serializedModel);
  const totalSchemaBytes = Buffer.byteLength(serializedFull, "utf8");
  const estimatedFullTokens = estimateTokens(serializedFull);

  const toolCount = rawTools.length;
  const modelTokensPerTool = toolCount > 0 ? Math.round(estimatedModelTokens / toolCount) : 0;
  const fullTokensPerTool = toolCount > 0 ? Math.round(estimatedFullTokens / toolCount) : 0;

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

  for (const tool of rawTools) {
    const desc = (tool.description ?? "").trim();
    const modelJson = JSON.stringify(extractModelFacingTool(tool));
    const fullJson = JSON.stringify(tool);
    const outBytes = tool.outputSchema ? Buffer.byteLength(JSON.stringify(tool.outputSchema), "utf8") : 0;
    const hasOutputSchema = Boolean(tool.outputSchema);
    if (hasOutputSchema) {
      toolsWithOutputSchemaCount++;
      outputSchemaBytesTotal += outBytes;
    }

    const mBytes = Buffer.byteLength(modelJson, "utf8");
    const fBytes = Buffer.byteLength(fullJson, "utf8");
    const estModelTok = estimateTokens(modelJson);
    const estFullTok = estimateTokens(fullJson);

    const schemaCheck = validateToolSchema(tool.inputSchema);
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

    // FM-01: Prompt injection / tool poisoning in model-facing metadata
    const inspectText = `${desc}\n${JSON.stringify(tool.inputSchema ?? {})}`;
    for (const rule of INJECTION_PATTERNS) {
      if (rule.pattern.test(inspectText)) {
        riskFlags.push(`FM-01:${rule.label}`);
        if (!injectedTools.includes(tool.name)) injectedTools.push(tool.name);
      }
    }

    // FM-02: Destructive/mutating tools lacking safety annotations
    const looksDestructive =
      DESTRUCTIVE_NAME_RE.test(tool.name) ||
      /\b(permanently delete|irreversible|execute arbitrary|drop table|shell command)\b/i.test(desc);
    if (looksDestructive && !hasDestructiveHint && ann?.readOnlyHint !== false) {
      riskFlags.push("FM-02:unannotated-destructive");
      unannotatedDestructiveTools.push(tool.name);
    }

    // FM-03: Broad execution surface
    if (BROAD_EXEC_RE.test(tool.name)) {
      riskFlags.push("FM-03:broad-execution");
      broadExecTools.push(tool.name);
    }

    // FM-04: Vague/missing tool description
    if (desc.length < 15) {
      riskFlags.push("FM-04:vague-description");
      vagueTools.push(tool.name);
    }

    if (WRITE_ACTION_RE.test(tool.name) && ann?.readOnlyHint !== true) {
      writeTools.push(tool.name);
    }

    toolSummaries.push({
      name: tool.name,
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

  // FM-05 evaluates strictly MODEL-FACING tokens (excluding outputSchema)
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
