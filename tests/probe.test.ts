import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { parseWwwAuthenticate, USER_AGENT } from "../packages/core/src/probe-core.ts";
import type { CorpusServer } from "../packages/core/src/types.ts";
import { isPrivateIp } from "../packages/core/src/url-policy.ts";
import { probeServer } from "../src/probe.ts";
import { safeHttpRequest } from "../src/safe-http.ts";

let mockServer: ReturnType<typeof Bun.serve>;
let baseUrl = "";

beforeAll(() => {
  mockServer = Bun.serve({
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);

      // 1. Modern MCP 2026-07-28 stateless server (`server/discover`)
      if (url.pathname === "/v2026/mcp" && req.method === "POST") {
        const body = (await req.json()) as { id?: number; method?: string };
        if (body.method === "server/discover") {
          return new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: {
                supportedVersions: ["2026-07-28"],
                capabilities: { tools: {} },
                _meta: {
                  "io.modelcontextprotocol/serverInfo": { name: "mock-stateless", version: "2.0.0" },
                },
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (body.method === "tools/list") {
          return new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: {
                tools: [
                  {
                    name: "search_kb",
                    description: "Search the knowledge base articles with keyword matching.",
                    inputSchema: {
                      type: "object",
                      properties: { query: { type: "string", description: "Query text" } },
                      required: ["query"],
                    },
                    outputSchema: {
                      type: "object",
                      properties: { hits: { type: "array", description: "Matched hits" } },
                    },
                    annotations: { readOnlyHint: true, destructiveHint: false },
                  },
                ],
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
      }

      // 2. Strict 2025-06-18 server that returns HTTP 400 on 2025-11-25 (tests version step-down!)
      if (url.pathname === "/stepdown/mcp" && req.method === "POST") {
        const headerVer = req.headers.get("mcp-protocol-version");
        const body = (await req.json()) as { id?: number; method?: string; params?: { protocolVersion?: string } };
        if (body.method === "server/discover" || headerVer === "2026-07-28" || headerVer === "2025-11-25") {
          return new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: null,
              error: { code: -32000, message: "Unsupported MCP-Protocol-Version; supported: 2025-06-18, 2025-03-26" },
            }),
            { status: 400, headers: { "Content-Type": "application/json" } },
          );
        }
        if (body.method === "initialize") {
          return new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: {
                protocolVersion: "2025-06-18",
                capabilities: { tools: {} },
                serverInfo: { name: "mock-stepdown", version: "1.0.0" },
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (body.method === "tools/list") {
          return new Response(
            JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { tools: [] } }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(null, { status: 202 });
      }

      // 3. HTTP 402 Payment Required server
      if (url.pathname === "/paywall/mcp") {
        return new Response(JSON.stringify({ error: { code: "402", message: "Payment required" } }), {
          status: 402,
          headers: { "Content-Type": "application/json" },
        });
      }

      // 4. OAuth 2.1 strict `works`
      if (url.pathname === "/oauth-ok/mcp") {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: {
            "Content-Type": "application/json",
            "WWW-Authenticate": `Bearer resource_metadata="${baseUrl}/.well-known/oauth-protected-resource/oauth-ok/mcp", scope="mcp:read"`,
          },
        });
      }
      if (url.pathname === "/.well-known/oauth-protected-resource/oauth-ok/mcp") {
        return new Response(
          JSON.stringify({
            resource: `${baseUrl}/oauth-ok/mcp`,
            authorization_servers: [baseUrl],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      // 5. OAuth 2.1 `works_with_detour`
      if (url.pathname === "/oauth-detour/mcp") {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json", "WWW-Authenticate": "Bearer" },
        });
      }
      if (url.pathname === "/.well-known/oauth-protected-resource/oauth-detour/mcp") {
        return new Response(
          JSON.stringify({
            resource: `${baseUrl}/oauth-detour/mcp`,
            authorization_servers: [baseUrl],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      if (url.pathname === "/.well-known/oauth-authorization-server") {
        return new Response(
          JSON.stringify({
            issuer: baseUrl,
            authorization_endpoint: `${baseUrl}/authorize`,
            token_endpoint: `${baseUrl}/token`,
            registration_endpoint: `${baseUrl}/register`,
            code_challenge_methods_supported: ["S256"],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }

      // 6. Broken OAuth 2.1 (header points to 404!)
      if (url.pathname === "/oauth-broken/mcp") {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: {
            "Content-Type": "application/json",
            "WWW-Authenticate": `Bearer resource_metadata="${baseUrl}/.well-known/does-not-exist"`,
          },
        });
      }

      // 7. Redirect to cloud metadata / private IP (SSRF redirect test)
      if (url.pathname === "/ssrf-redirect") {
        return new Response(null, {
          status: 302,
          headers: { Location: "http://169.254.169.254/latest/meta-data/" },
        });
      }

      // 8. Oversized response body (streaming byte cap test)
      if (url.pathname === "/huge") {
        return new Response("A".repeat(200_000), {
          status: 200,
          headers: { "Content-Type": "text/plain" },
        });
      }

      // 9. Public server/discover + 401 on tools/list (Apify pattern!)
      if (url.pathname === "/apify-like/mcp" && req.method === "POST") {
        const body = (await req.json()) as { id?: number; method?: string };
        if (body.method === "server/discover") {
          return new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: {
                supportedVersions: ["2026-07-28"],
                capabilities: { tools: {} },
                serverInfo: { name: "apify-mock", version: "1.0.0" },
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (body.method === "tools/list") {
          return new Response(JSON.stringify({ error: "invalid_token" }), {
            status: 401,
            headers: { "Content-Type": "application/json", "WWW-Authenticate": 'Bearer realm="OAuth"' },
          });
        }
      }

      // 10. Non-MCP HTML marketing page
      if (url.pathname === "/html-page") {
        return new Response("<html><body>Hello</body></html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        });
      }

      return new Response("Not Found", { status: 404 });
    },
  });
  baseUrl = `http://127.0.0.1:${mockServer.port}`;
});

afterAll(() => {
  mockServer.stop(true);
});

function makeServer(path: string, name: string): CorpusServer {
  return {
    id: name,
    slug: name,
    name,
    vendor: "Test",
    category: "Testing",
    categoryGroup: "Developer Tools",
    description: "Mock MCP endpoint for integration tests",
    url: `${baseUrl}${path}`,
    transport: "streamable-http",
    authDeclared: "unknown",
    source: "featured",
  };
}

describe("probeServer & safeHttpRequest v2 integration tests", () => {
  test("User-Agent points to foundermode.network/mcp-verified/methodology", () => {
    expect(USER_AGENT).toContain("https://foundermode.network/mcp-verified/methodology");
    expect(USER_AGENT).not.toContain("mcpverified.dev");
  });

  test("isPrivateIp blocks loopback, RFC1918, metadata, CGNAT, and IPv4-mapped IPv6", () => {
    expect(isPrivateIp("127.0.0.1")).toBe(true);
    expect(isPrivateIp("169.254.169.254")).toBe(true);
    expect(isPrivateIp("10.0.0.1")).toBe(true);
    expect(isPrivateIp("100.64.1.2")).toBe(true);
    expect(isPrivateIp("::1")).toBe(true);
    expect(isPrivateIp("::ffff:127.0.0.1")).toBe(true);
    expect(isPrivateIp("::ffff:169.254.169.254")).toBe(true);
    expect(isPrivateIp("1.1.1.1")).toBe(false);
    expect(isPrivateIp("2606:4700:4700::1111")).toBe(false);
  });

  test("parseWwwAuthenticate parses Bearer + resource_metadata + scope", () => {
    const parsed = parseWwwAuthenticate(
      'Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp", scope="read write"',
    );
    expect(parsed?.scheme).toBe("Bearer");
    expect(parsed?.resourceMetadataUrl).toBe(
      "https://api.example.com/.well-known/oauth-protected-resource/mcp",
    );
    expect(parsed?.scope).toBe("read write");
  });

  test("probes 2026-07-28 stateless server/discover + dual model/full tokens + 3 samples", async () => {
    const res = await probeServer(makeServer("/v2026/mcp", "mock-v2026"), {
      allowLocal: true,
      latencySamples: 3,
    });
    expect(res.status).toBe("verified_open");
    expect(res.handshakeMode).toBe("stateless-discover");
    expect(res.protocolVersion).toBe("2026-07-28");
    expect(res.latency.sampleCount).toBe(3);
    expect(res.latency.metricLabel).toBe("fastest_of_3");
    expect(res.tools.accessible).toBe(true);
    expect(res.tools.toolsWithOutputSchemaCount).toBe(1);
    expect(res.tools.estimatedModelTokens).toBeLessThan(res.tools.estimatedFullTokens);
  });

  test("steps down from 2026-07-28 & 2025-11-25 HTTP 400 to 2025-06-18 cleanly", async () => {
    const res = await probeServer(makeServer("/stepdown/mcp", "mock-stepdown"), {
      allowLocal: true,
      latencySamples: 3,
    });
    expect(res.status).toBe("verified_open");
    expect(res.handshakeMode).toBe("stateful-initialize");
    expect(res.protocolVersion).toBe("2025-06-18");
    expect(res.score.grade).not.toBe("F");
  });

  test("gives HTTP 402 its own payment_required state with no grade (N/A)", async () => {
    const res = await probeServer(makeServer("/paywall/mcp", "mock-paywall"), {
      allowLocal: true,
      latencySamples: 2,
    });
    expect(res.status).toBe("payment_required");
    expect(res.httpStatus).toBe(402);
    expect(res.score.grade).toBe("N/A");
  });

  test("classifies 3-state OAuth discovery: works, works_with_detour, broken", async () => {
    const ok = await probeServer(makeServer("/oauth-ok/mcp", "mock-oauth-ok"), {
      allowLocal: true,
      latencySamples: 3,
    });
    expect(ok.status).toBe("verified_oauth");
    expect(ok.oauth.discoveryStatus).toBe("works");

    const detour = await probeServer(makeServer("/oauth-detour/mcp", "mock-oauth-detour"), {
      allowLocal: true,
      latencySamples: 3,
    });
    expect(detour.status).toBe("verified_oauth");
    expect(detour.oauth.discoveryStatus).toBe("works_with_detour");
    expect(detour.securityFindings.some((f) => f.ruleId === "FM-07" && f.severity === "low")).toBe(true);

    const broken = await probeServer(makeServer("/oauth-broken/mcp", "mock-oauth-broken"), {
      allowLocal: true,
      latencySamples: 2,
    });
    expect(broken.status).toBe("auth_broken");
    expect(broken.oauth.discoveryStatus).toBe("broken");
    expect(broken.securityFindings.some((f) => f.ruleId === "FM-07" && f.severity === "high")).toBe(true);
  });

  test("blocks private/loopback URLs and gives no-answer network_error grade N/A", async () => {
    const res = await probeServer(makeServer("/v2026/mcp", "ssrf-test"), {
      allowLocal: false,
    });
    expect(res.status).toBe("network_error");
    expect(res.score.grade).toBe("N/A");
    expect(res.error).toContain("Blocked private IP");
  });

  test("enforces streaming maxBytes cap on oversized responses", async () => {
    const resp = await safeHttpRequest(`${baseUrl}/huge`, {
      method: "GET",
      timeoutMs: 3000,
      maxBytes: 4096,
      allowLocal: true,
    });
    expect(resp.status).toBe(200);
    expect(resp.truncated).toBe(true);
    expect(resp.bytesRead).toBeLessThanOrEqual(4096);
    expect(resp.bodyText.length).toBeLessThanOrEqual(4096);
  });

  test("classifies public server/discover + 401 tools/list (Apify pattern) as auth-gated, not D", async () => {
    const res = await probeServer(makeServer("/apify-like/mcp", "mock-apify"), {
      allowLocal: true,
      latencySamples: 3,
    });
    expect(res.status).toBe("verified_oauth");
    expect(res.oauth.discoveryStatus).toBe("works_with_detour");
    expect(res.score.mode).toBe("auth-gated");
    expect(res.score.total).toBeGreaterThanOrEqual(50); // local http:// deducts 20 pts vs real HTTPS
  });

  test("gives non-MCP HTML and HTTP 404 grade N/A (not F)", async () => {
    const htmlRes = await probeServer(makeServer("/html-page", "mock-html"), {
      allowLocal: true,
    });
    expect(htmlRes.status).toBe("non_mcp");
    expect(htmlRes.score.grade).toBe("N/A");

    const notFoundRes = await probeServer(makeServer("/missing-endpoint", "mock-404"), {
      allowLocal: true,
    });
    expect(notFoundRes.status).toBe("http_error");
    expect(notFoundRes.score.grade).toBe("N/A");
  });
});
