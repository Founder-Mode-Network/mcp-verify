import { lookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import type {
  HttpTransport,
  HttpTransportRequestOptions,
  HttpTransportResponse,
} from "../packages/core/src/types.ts";
import { isPrivateIp, validatePublicUrl } from "../packages/core/src/url-policy.ts";

export { isPrivateIp };

export interface KeepAlivePool {
  httpAgent: http.Agent;
  httpsAgent: https.Agent;
  destroy(): void;
}

export function createKeepAlivePool(): KeepAlivePool {
  const httpAgent = new http.Agent({ keepAlive: true, maxSockets: 4 });
  const httpsAgent = new https.Agent({ keepAlive: true, maxSockets: 4 });
  return {
    httpAgent,
    httpsAgent,
    destroy() {
      httpAgent.destroy();
      httpsAgent.destroy();
    },
  };
}

export interface SafeHttpRequestOptions extends HttpTransportRequestOptions {
  /** Optional per-probe keep-alive pool to reuse TLS/TCP connections across latency samples */
  keepAlivePool?: KeepAlivePool;
  /** Optional opt-out / abuse blocklist predicate checked on EVERY hop and redirect */
  isBlockedDestination?: (url: string, hostname: string) => boolean;
}

export type SafeHttpResponse = HttpTransportResponse;

export async function resolveAndValidateHost(
  urlStr: string,
  allowLocal: boolean,
  strictPublicPolicy = false,
  timeoutMs = 5_000,
): Promise<{ url: URL; address: string; family: 4 | 6 }> {
  let u: URL;
  if (strictPublicPolicy && !allowLocal) {
    const check = validatePublicUrl(urlStr, { allowQuery: false });
    if (!check.ok) {
      throw new Error(check.message);
    }
    u = check.url;
  } else {
    u = new URL(urlStr);
    if (u.protocol !== "https:" && u.protocol !== "http:") {
      throw new Error(`Unsupported protocol: ${u.protocol}`);
    }
  }

  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    !allowLocal &&
    (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal"))
  ) {
    throw new Error(`Blocked local hostname: ${host}`);
  }

  const ipVer = isIP(host);
  if (ipVer === 4 || ipVer === 6) {
    if (!allowLocal && isPrivateIp(host)) {
      throw new Error(`Blocked private IP: ${host}`);
    }
    return { url: u, address: host, family: ipVer };
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  const records = await Promise.race([
    lookup(host, { all: true }),
    new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`DNS lookup timed out for ${host}`)), timeoutMs);
    }),
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
  if (!records || records.length === 0) {
    throw new Error(`DNS lookup returned no addresses for ${host}`);
  }

  if (!allowLocal) {
    for (const r of records) {
      if (isPrivateIp(r.address)) {
        throw new Error(`Blocked hostname resolving to private IP: ${host} -> ${r.address}`);
      }
    }
  }

  const chosen = records.find((r) => r.family === 4) ?? records[0];
  return {
    url: u,
    address: chosen.address,
    family: chosen.family === 6 ? 6 : 4,
  };
}

function singlePinnedRequest(
  url: URL,
  pinnedAddress: string,
  pinnedFamily: 4 | 6,
  opts: {
    method: "GET" | "POST";
    headers: Record<string, string>;
    body?: string;
    timeoutMs: number;
    maxBytes: number;
    keepAlivePool?: KeepAlivePool;
    stopWhen?: (accumulatedText: string, contentType: string | null) => boolean;
    stopWhenLine?: (line: string, contentType: string | null) => boolean;
  },
): Promise<{
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  bytesRead: number;
  truncated: boolean;
}> {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === "https:";
    const mod = isHttps ? https : http;
    const hostnameClean = url.hostname.replace(/^\[|\]$/g, "");
    const agent = opts.keepAlivePool
      ? isHttps
        ? opts.keepAlivePool.httpsAgent
        : opts.keepAlivePool.httpAgent
      : false;

    const reqHeaders: Record<string, string> = {
      Host: url.host,
      "Accept-Encoding": "identity",
      Connection: opts.keepAlivePool ? "keep-alive" : "close",
      ...opts.headers,
    };
    if (opts.body !== undefined) {
      reqHeaders["Content-Length"] = String(Buffer.byteLength(opts.body, "utf8"));
    }

    const pinnedLookup = (
      _hostname: string,
      options: unknown,
      callback: (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => void,
    ) => {
      const wantAll =
        typeof options === "object" &&
        options !== null &&
        (options as { all?: boolean }).all === true;
      if (wantAll) {
        callback(null, [{ address: pinnedAddress, family: pinnedFamily }]);
      } else {
        callback(null, pinnedAddress, pinnedFamily);
      }
    };

    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    const req = mod.request(
      {
        protocol: url.protocol,
        hostname: hostnameClean,
        port: url.port ? Number(url.port) : isHttps ? 443 : 80,
        path: `${url.pathname}${url.search}`,
        method: opts.method,
        headers: reqHeaders,
        agent,
        lookup: pinnedLookup as unknown as typeof http.request extends (
          o: infer O,
          ...a: never[]
        ) => unknown
          ? O extends { lookup?: infer L }
            ? L
            : never
          : never,
        ...(isHttps && isIP(hostnameClean) === 0 ? { servername: hostnameClean } : {}),
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
        }

        if (status >= 300 && status < 400 && headers.location) {
          res.destroy();
          finish(() =>
            resolve({ status, headers, bodyText: "", bytesRead: 0, truncated: false }),
          );
          return;
        }

        const contentType = headers["content-type"] ?? null;
        const chunks: Buffer[] = [];
        let bytesRead = 0;
        let truncated = false;
        let accumulated = "";
        let sseCarryParts: string[] = [];

        res.on("data", (chunk: Buffer) => {
          if (settled) return;
          const remaining = opts.maxBytes - bytesRead;
          if (remaining <= 0) {
            truncated = true;
            res.destroy();
            finish(() =>
              resolve({
                status,
                headers,
                bodyText: Buffer.concat(chunks).toString("utf8"),
                bytesRead,
                truncated,
              }),
            );
            return;
          }

          const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
          chunks.push(slice);
          bytesRead += slice.length;

          if (chunk.length > remaining) {
            truncated = true;
            res.destroy();
            finish(() =>
              resolve({
                status,
                headers,
                bodyText: Buffer.concat(chunks).toString("utf8"),
                bytesRead,
                truncated,
              }),
            );
            return;
          }

          if (opts.stopWhenLine) {
            const chunkText = slice.toString("utf8");
            if (chunkText.indexOf("\n") === -1) {
              sseCarryParts.push(chunkText);
            } else {
              const chunkLines = chunkText.split(/\r?\n/);
              const firstLine =
                sseCarryParts.length > 0
                  ? sseCarryParts.join("") + chunkLines[0]
                  : chunkLines[0];
              sseCarryParts = [];
              const tail = chunkLines[chunkLines.length - 1];
              if (tail) sseCarryParts.push(tail);

              if (opts.stopWhenLine(firstLine.replace(/\r$/, ""), contentType)) {
                res.destroy();
                finish(() =>
                  resolve({
                    status,
                    headers,
                    bodyText: Buffer.concat(chunks).toString("utf8"),
                    bytesRead,
                    truncated: false,
                  }),
                );
                return;
              }
              for (let li = 1; li < chunkLines.length - 1; li++) {
                if (opts.stopWhenLine(chunkLines[li], contentType)) {
                  res.destroy();
                  finish(() =>
                    resolve({
                      status,
                      headers,
                      bodyText: Buffer.concat(chunks).toString("utf8"),
                      bytesRead,
                      truncated: false,
                    }),
                  );
                  return;
                }
              }
            }
          } else if (opts.stopWhen) {
            accumulated += slice.toString("utf8");
            if (opts.stopWhen(accumulated, contentType)) {
              res.destroy();
              finish(() =>
                resolve({
                  status,
                  headers,
                  bodyText: accumulated,
                  bytesRead,
                  truncated: false,
                }),
              );
            }
          }
        });

        res.on("end", () => {
          finish(() =>
            resolve({
              status,
              headers,
              bodyText: opts.stopWhen && !opts.stopWhenLine ? accumulated : Buffer.concat(chunks).toString("utf8"),
              bytesRead,
              truncated,
            }),
          );
        });

        res.on("error", (err) => {
          finish(() => reject(err));
        });
      },
    );

    const timer = setTimeout(() => {
      req.destroy(new Error(`Request timed out after ${opts.timeoutMs}ms`));
    }, opts.timeoutMs);

    req.on("error", (err) => {
      finish(() => reject(err));
    });

    if (opts.body !== undefined) {
      req.write(opts.body);
    }
    req.end();
  });
}

function stripCrossOriginHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const low = k.toLowerCase();
    if (low === "authorization" || low === "cookie" || low === "mcp-session-id") continue;
    out[k] = v;
  }
  return out;
}

/**
 * SSRF-hardened HTTP(S) client:
 * - Resolves DNS once per hop and pins the exact validated IP on the socket (prevents DNS rebinding)
 * - Optional keepAlivePool reuses an established pinned TCP/TLS socket across sequential samples
 * - Manually follows up to maxRedirects, validating EVERY redirect hop against private IPs & policy
 * - Rejects cross-origin POST redirects when requested and strips sensitive headers across origins
 * - Disables compressed responses (Accept-Encoding: identity) and enforces streaming maxBytes
 */
export async function safeHttpRequest(
  initialUrl: string,
  options: SafeHttpRequestOptions,
): Promise<SafeHttpResponse> {
  const allowLocal = options.allowLocal ?? false;
  const maxRedirects = options.maxRedirects ?? 3;
  const strictPublicPolicy = options.strictPublicPolicy ?? false;
  const rejectCrossOriginPostRedirects = options.rejectCrossOriginPostRedirects ?? false;
  const deadline = Date.now() + options.timeoutMs;
  const t0 = performance.now();

  let currentUrl = initialUrl;
  let method = options.method;
  let body = options.body;
  let headers = { ...(options.headers ?? {}) };

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(`Request timed out after ${options.timeoutMs}ms`);
    }

    const { url, address, family } = await resolveAndValidateHost(
      currentUrl,
      allowLocal,
      strictPublicPolicy,
      remainingMs,
    );

    if (options.isBlockedDestination && options.isBlockedDestination(url.href, url.hostname.toLowerCase())) {
      throw new Error(`Blocked opted-out destination: ${url.hostname.toLowerCase()}`);
    }

    if (options.originBudget) {
      const hopOrigin = url.origin;
      if (!options.originBudget.origins.has(hopOrigin)) {
        if (options.originBudget.origins.size >= options.originBudget.maxOrigins) {
          throw new Error(`OAuth origin budget exceeded (${options.originBudget.maxOrigins})`);
        }
        options.originBudget.origins.add(hopOrigin);
      }
    }

    const reqRemaining = deadline - Date.now();
    if (reqRemaining <= 0) {
      throw new Error(`Request timed out after ${options.timeoutMs}ms`);
    }

    const resp = await singlePinnedRequest(url, address, family, {
      method,
      headers,
      body,
      timeoutMs: reqRemaining,
      maxBytes: options.maxBytes,
      keepAlivePool: options.keepAlivePool,
      stopWhen: options.stopWhen,
      stopWhenLine: options.stopWhenLine,
    });

    const loc = resp.headers.location;
    if (resp.status >= 300 && resp.status < 400 && loc) {
      if (hop === maxRedirects) {
        throw new Error(`Exceeded maximum redirects (${maxRedirects})`);
      }
      const nextParsed = new URL(loc, url);
      const crossOrigin = nextParsed.origin !== url.origin;
      if (crossOrigin && method === "POST" && rejectCrossOriginPostRedirects) {
        throw new Error(`Blocked cross-origin POST redirect from ${url.origin} to ${nextParsed.origin}`);
      }
      if (crossOrigin) {
        headers = stripCrossOriginHeaders(headers);
      }
      if (
        resp.status === 303 ||
        ((resp.status === 301 || resp.status === 302) && method === "POST")
      ) {
        method = "GET";
        body = undefined;
        delete headers["Content-Type"];
        delete headers["content-type"];
      }
      currentUrl = nextParsed.toString();
      continue;
    }

    return {
      status: resp.status,
      finalUrl: currentUrl,
      headers: resp.headers,
      bodyText: resp.bodyText,
      bytesRead: resp.bytesRead,
      truncated: resp.truncated,
      elapsedMs: Math.round(performance.now() - t0),
      redirectCount: hop,
    };
  }

  throw new Error(`Exceeded maximum redirects (${maxRedirects})`);
}

export function createNodeHttpTransport(opts?: {
  isBlockedDestination?: (url: string, hostname: string) => boolean;
}): HttpTransport {
  const pool = createKeepAlivePool();
  return {
    request(url, reqOpts) {
      return safeHttpRequest(url, {
        ...reqOpts,
        keepAlivePool: pool,
        isBlockedDestination: opts?.isBlockedDestination,
      });
    },
    destroy() {
      pool.destroy();
    },
  };
}
