import { describe, expect, test } from "bun:test";
import { emptyToolsAudit } from "../packages/core/src/analyzer.ts";
import { computeScore, gradeFromScore } from "../packages/core/src/scoring.ts";
import type { LatencyMetrics, OAuthAudit, SecurityHeadersAudit } from "../packages/core/src/types.ts";

const fastLatency: LatencyMetrics = {
  samplesMs: [72, 85, 110],
  sampleCount: 3,
  metricLabel: "fastest_of_3",
  fastestMs: 72,
  medianMs: 85,
  slowestMs: 110,
  initializeMs: 85,
  toolsListMs: 110,
};

const strongHeaders: SecurityHeadersAudit = {
  https: true,
  hsts: true,
  xContentTypeOptions: true,
  corsAllowOrigin: "*",
  serverHeader: "cloudflare",
};

const noOAuth: OAuthAudit = {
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

describe("scoring rubric v2", () => {
  test("perfect open 2026-07-28 server scores 100 (A+) even with large outputSchema", () => {
    const score = computeScore({
      status: "verified_open",
      protocolVersion: "2026-07-28",
      serverInfo: { name: "perfect-mcp", version: "2.0.0" },
      capabilities: ["tools"],
      latency: fastLatency,
      securityHeaders: strongHeaders,
      oauth: noOAuth,
      tools: {
        ...emptyToolsAudit(),
        accessible: true,
        toolCount: 4,
        modelSchemaBytes: 2400,
        estimatedModelTokens: 620,
        modelTokensPerTool: 155,
        totalSchemaBytes: 180000,
        estimatedFullTokens: 45000,
        fullTokensPerTool: 11250,
        outputSchemaBytes: 177600,
        toolsWithOutputSchemaCount: 2,
        bloatTier: "lean",
        validSchemaCount: 4,
        schemaValidityPct: 100,
        documentedParamsPct: 100,
        annotatedToolsCount: 4,
        annotationCoveragePct: 100,
        readOnlyCount: 4,
        destructiveCount: 0,
      },
      securityFindings: [],
    });
    expect(score.total).toBe(100);
    expect(score.grade).toBe("A+");
    expect(score.mode).toBe("open");
  });

  test("perfect OAuth 2.1 RFC 9728 + PKCE S256 server scores 100 (A+) without penalizing optional DCR", () => {
    const perfectOAuth: OAuthAudit = {
      ...noOAuth,
      required: true,
      discoveryStatus: "works",
      httpStatus: 401,
      wwwAuthenticate: {
        raw: 'Bearer resource_metadata="https://mcp.example.dev/.well-known/oauth-protected-resource"',
        scheme: "Bearer",
        resourceMetadataUrl: "https://mcp.example.dev/.well-known/oauth-protected-resource",
        scope: "mcp:read",
        error: null,
        errorDescription: null,
      },
      prmValid: true,
      prmResource: "https://mcp.example.dev/mcp",
      prmResourceMatchesEndpoint: true,
      prmFromHeaderReachable: true,
      authorizationServers: ["https://auth.example.dev"],
      asmValid: true,
      hasPkceS256: true,
      hasDynamicClientRegistration: false,
      hasClientIdMetadataSupport: true,
      rfc9728Compliant: true,
    };

    const score = computeScore({
      status: "verified_oauth",
      protocolVersion: null,
      serverInfo: null,
      capabilities: [],
      latency: fastLatency,
      securityHeaders: strongHeaders,
      oauth: perfectOAuth,
      tools: emptyToolsAudit(),
      securityFindings: [],
    });
    expect(score.total).toBe(100);
    expect(score.grade).toBe("A+");
    expect(score.mode).toBe("auth-gated");
  });

  test("gradeFromScore boundaries match rubric", () => {
    expect(gradeFromScore(95)).toBe("A+");
    expect(gradeFromScore(85)).toBe("A");
    expect(gradeFromScore(75)).toBe("B");
    expect(gradeFromScore(62)).toBe("C");
    expect(gradeFromScore(48)).toBe("D");
    expect(gradeFromScore(20)).toBe("F");
  });
});
