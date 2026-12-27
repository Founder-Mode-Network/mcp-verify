import type {
  LatencyMetrics,
  OAuthAudit,
  ProbeStatus,
  ScoreBreakdown,
  SecurityFinding,
  SecurityHeadersAudit,
  ToolsAudit,
} from "./types.ts";

export function gradeFromScore(score: number): ScoreBreakdown["grade"] {
  if (score >= 93) return "A+";
  if (score >= 85) return "A";
  if (score >= 73) return "B";
  if (score >= 60) return "C";
  if (score >= 45) return "D";
  return "F";
}

function scoreLatency(latency: LatencyMetrics): { score: number; notes: string } {
  const fastest = latency.fastestMs;
  const median = latency.medianMs;
  if (fastest === null) return { score: 0, notes: "No successful latency measurement" };

  let fastPts = 2;
  if (fastest <= 200) fastPts = 10;
  else if (fastest <= 450) fastPts = 8;
  else if (fastest <= 900) fastPts = 6;
  else if (fastest <= 1800) fastPts = 4;

  let medPts = 1;
  const effMed = median ?? fastest;
  if (effMed <= 450) medPts = 5;
  else if (effMed <= 1000) medPts = 3;
  else if (effMed <= 2200) medPts = 2;

  const label =
    latency.sampleCount >= 3
      ? `fastest ${fastest}ms / median ${effMed}ms (${latency.sampleCount} samples)`
      : `fastest ${fastest}ms (${latency.sampleCount} sample${latency.sampleCount === 1 ? "" : "s"})`;

  return {
    score: fastPts + medPts,
    notes: label,
  };
}

function scoreSecurityHygiene(findings: SecurityFinding[]): { score: number; notes: string } {
  let score = 15;
  let crit = 0;
  let high = 0;
  let med = 0;
  let low = 0;

  for (const f of findings) {
    if (f.severity === "critical") {
      score -= 10;
      crit++;
    } else if (f.severity === "high") {
      score -= 6;
      high++;
    } else if (f.severity === "medium") {
      score -= 3;
      med++;
    } else if (f.severity === "low") {
      score -= 1;
      low++;
    }
  }
  score = Math.max(0, score);
  const parts: string[] = [];
  if (crit) parts.push(`${crit} critical`);
  if (high) parts.push(`${high} high`);
  if (med) parts.push(`${med} medium`);
  if (low) parts.push(`${low} low`);

  return {
    score,
    notes: parts.length > 0 ? `FM checks: ${parts.join(", ")}` : "Zero FM-01..08 security findings",
  };
}

export function computeScore(params: {
  status: ProbeStatus;
  protocolVersion: string | null;
  serverInfo: { name?: string; version?: string } | null;
  capabilities: string[];
  latency: LatencyMetrics;
  securityHeaders: SecurityHeadersAudit;
  oauth: OAuthAudit;
  tools: ToolsAudit;
  securityFindings: SecurityFinding[];
}): ScoreBreakdown {
  const {
    status,
    protocolVersion,
    serverInfo,
    capabilities,
    latency,
    securityHeaders,
    oauth,
    tools,
    securityFindings,
  } = params;

  if (status === "static_manifest") {
    return {
      mode: "static-manifest",
      total: 0,
      grade: "N/A",
      categories: [
        {
          key: "static",
          label: "Static Registry Manifest",
          score: 0,
          max: 0,
          notes:
            "Stdio package inspected statically from official registry metadata (untrusted code never executed on host).",
        },
      ],
    };
  }

  // Open verified remote MCP server
  if (status === "verified_open") {
    // 1. Protocol & Handshake (25)
    let protoScore = 0;
    const protoNotes: string[] = [];
    if (securityHeaders.https) protoScore += 4;
    protoScore += 8; // valid JSON-RPC discover or initialize
    if (protocolVersion && protocolVersion >= "2025-03-26") {
      protoScore += 6;
      protoNotes.push(`v${protocolVersion}`);
    } else if (protocolVersion) {
      protoScore += 3;
      protoNotes.push(`legacy v${protocolVersion}`);
    }
    if (serverInfo?.name) protoScore += 2;
    if (capabilities.length > 0) protoScore += 2;
    if (tools.accessible) {
      protoScore += 3;
      protoNotes.push(`${tools.toolCount} tools listed`);
    }

    // 2. Schema Quality & Safety Annotations (25)
    let schemaScore = 0;
    let schemaNote = "tools/list unavailable";
    if (tools.accessible) {
      if (tools.toolCount === 0) {
        schemaScore = 15;
        schemaNote = "0 tools exposed";
      } else {
        const validityPts = Math.round((tools.schemaValidityPct / 100) * 12);
        const docPts = Math.round((tools.documentedParamsPct / 100) * 6);
        const annPts = Math.round((tools.annotationCoveragePct / 100) * 7);
        schemaScore = validityPts + docPts + annPts;
        schemaNote = `${tools.schemaValidityPct}% valid JSON Schema, ${tools.documentedParamsPct}% documented params, ${tools.annotationCoveragePct}% safety annotations`;
      }
    }

    // 3. Context Efficiency (20) — scored STRICTLY on model-facing tokens (excluding outputSchema)
    let bloatScore = 10;
    let bloatNote = "tools/list unavailable";
    if (tools.accessible) {
      const t = tools.estimatedModelTokens;
      if (t <= 1500) bloatScore = 20;
      else if (t <= 3000) bloatScore = 17;
      else if (t <= 6000) bloatScore = 14;
      else if (t <= 12000) bloatScore = 9;
      else if (t <= 25000) bloatScore = 5;
      else bloatScore = 2;
      bloatNote = `~${t.toLocaleString()} model tokens (${tools.bloatTier})${
        tools.outputSchemaBytes > 0
          ? ` · ~${tools.estimatedFullTokens.toLocaleString()} full incl. outputSchema`
          : ""
      }`;
    }

    // 4. Latency (15)
    const lat = scoreLatency(latency);

    // 5. Security Hygiene (15)
    const sec = scoreSecurityHygiene(securityFindings);

    const total = Math.min(100, Math.max(0, protoScore + schemaScore + bloatScore + lat.score + sec.score));
    return {
      mode: "open",
      total,
      grade: gradeFromScore(total),
      categories: [
        { key: "protocol", label: "Protocol & Handshake", score: protoScore, max: 25, notes: protoNotes.join(" · ") || "Valid handshake" },
        { key: "schema", label: "Schema & Annotations", score: schemaScore, max: 25, notes: schemaNote },
        { key: "bloat", label: "Context Efficiency", score: bloatScore, max: 20, notes: bloatNote },
        { key: "latency", label: "Latency & Speed", score: lat.score, max: 15, notes: lat.notes },
        { key: "security", label: "Security Hygiene (FM-01..08)", score: sec.score, max: 15, notes: sec.notes },
      ],
    };
  }

  // OAuth / API-key gated remote MCP servers
  if (
    status === "verified_oauth" ||
    status === "verified_auth_apikey" ||
    status === "auth_broken" ||
    status === "legacy_sse"
  ) {
    // 1. OAuth 2.1 & RFC 9728 Compliance (45)
    let authScore = 0;
    const authNotes: string[] = [];

    if (oauth.httpStatus === 401 || oauth.httpStatus === 403) {
      if (oauth.wwwAuthenticate?.scheme?.toLowerCase() === "bearer") {
        authScore += 8;
        authNotes.push("Bearer challenge");
      } else {
        authScore += 3;
        authNotes.push(`HTTP ${oauth.httpStatus} (no Bearer header)`);
      }
    }

    if (oauth.wwwAuthenticate?.resourceMetadataUrl && oauth.prmFromHeaderReachable === true) {
      authScore += 10;
      authNotes.push("RFC 9728 header hint OK");
    } else if (oauth.wwwAuthenticate?.resourceMetadataUrl && oauth.prmFromHeaderReachable === false) {
      authScore += 1;
      authNotes.push("Broken resource_metadata link");
    } else if (oauth.discoveryStatus === "works_with_detour") {
      authScore += 5;
      authNotes.push("Fallback well-known discovery");
    }

    if (oauth.prmValid) {
      authScore += oauth.prmResourceMatchesEndpoint ? 10 : 8;
      authNotes.push(oauth.prmResourceMatchesEndpoint ? "PRM valid" : "PRM alias host");
    }

    if (oauth.asmValid) {
      authScore += 10;
      authNotes.push("ASM valid");
    }

    if (oauth.hasPkceS256) {
      authScore += 7;
      authNotes.push("PKCE S256");
    }

    if (oauth.hasDynamicClientRegistration) authNotes.push("DCR");
    if (oauth.hasClientIdMetadataSupport) authNotes.push("CIMD");

    if (status === "verified_auth_apikey" && authScore < 24) {
      authScore = Math.max(authScore, 24);
      authNotes.push("API-key / static Bearer auth");
    } else if (status === "legacy_sse" && authScore < 18) {
      authScore = Math.max(authScore, 18);
      authNotes.push("Legacy SSE endpoint detected");
    }

    // 2. Transport & Endpoint Hygiene (25)
    let transportScore = 0;
    const transportNotes: string[] = [];
    if (securityHeaders.https) {
      transportScore += 10;
      transportNotes.push("HTTPS");
    }
    if (securityHeaders.hsts) {
      transportScore += 5;
      transportNotes.push("HSTS");
    }
    if (securityHeaders.xContentTypeOptions) {
      transportScore += 5;
      transportNotes.push("nosniff");
    }
    if (oauth.discoveryStatus === "works") {
      transportScore += 5;
    } else if (oauth.discoveryStatus === "works_with_detour" || oauth.discoveryStatus === "api_key") {
      transportScore += 4;
    } else if (oauth.prmValid) {
      transportScore += 2;
    }

    // 3. Latency (15)
    const lat = scoreLatency(latency);

    // 4. Security Hygiene (15)
    const sec = scoreSecurityHygiene(securityFindings);

    const total = Math.min(100, Math.max(0, authScore + transportScore + lat.score + sec.score));
    return {
      mode: "auth-gated",
      total,
      grade: gradeFromScore(total),
      categories: [
        { key: "oauth", label: "OAuth 2.1 & RFC 9728", score: authScore, max: 45, notes: authNotes.join(" · ") || "No discovery" },
        { key: "transport", label: "Transport Hygiene", score: transportScore, max: 25, notes: transportNotes.join(" · ") || "Basic HTTP" },
        { key: "latency", label: "Latency & Speed", score: lat.score, max: 15, notes: lat.notes },
        { key: "security", label: "Security Hygiene (FM-01..08)", score: sec.score, max: 15, notes: sec.notes },
      ],
    };
  }

  if (status === "payment_required") {
    return {
      mode: "unreachable",
      total: 0,
      grade: "N/A",
      categories: [
        {
          key: "payment",
          label: "Payment Required (HTTP 402)",
          score: 0,
          max: 0,
          notes: "Live MCP endpoint requires payment or credits (HTTP 402) — ungraded.",
        },
      ],
    };
  }

  if (status === "timeout" || status === "network_error") {
    return {
      mode: "unreachable",
      total: 0,
      grade: "N/A",
      categories: [
        {
          key: "reachability",
          label: "No Answer",
          score: 0,
          max: 0,
          notes: `No response received after retries (${status}) — ungraded.`,
        },
      ],
    };
  }

  // Non-MCP / HTTP error responses (e.g. stale 404/405/HTML registry link) — ungraded ("N/A")
  // We only assign a letter grade when we could speak MCP or MCP OAuth with the server.
  return {
    mode: "unreachable",
    total: 0,
    grade: "N/A",
    categories: [
      {
        key: "reachability",
        label: "Not MCP / Endpoint Error",
        score: 0,
        max: 0,
        notes: `Server responded with status '${status}' — could not establish MCP handshake (ungraded).`,
      },
    ],
  };
}
