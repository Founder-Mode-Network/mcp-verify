import { lookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";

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

export interface SafeHttpRequestOptions {
  method: "GET" | "POST";
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
  maxBytes: number;
  maxRedirects?: number;
  allowLocal?: boolean;
  /** Optional per-probe keep-alive pool to reuse TLS/TCP connections across latency samples */
  keepAlivePool?: KeepAlivePool;
  /** Optional early-stop predicate for streaming/SSE responses */
  stopWhen?: (accumulatedText: string, contentType: string | null) => boolean;
}

export interface SafeHttpResponse {
  status: number;
  finalUrl: string;
  headers: Record<string, string>;
  bodyText: string;
  bytesRead: number;
  truncated: boolean;
  elapsedMs: number;
  redirectCount: number;
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC 6598
  if (a === 192 && b === 0 && parts[2] === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a >= 224) return true; // multicast & reserved
  return false;
}

export function isPrivateIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase();
  if (!ip) return true;

  if (ip.startsWith("::ffff:")) {
    const rest = ip.slice("::ffff:".length);
    if (rest.includes(".")) return isPrivateIpv4(rest);
    const hexParts = rest.split(":");
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateIpv4(v4);
      }
    }
    return true;
  }

  const ver = isIP(ip);
  if (ver === 4) return isPrivateIpv4(ip);
  if (ver === 6) {
    if (
      ip === "::" ||
      ip === "::1" ||
      ip === "0:0:0:0:0:0:0:1" ||
      ip === "0:0:0:0:0:0:0:0" ||
      ip.startsWith("fc") ||
      ip.startsWith("fd") ||
      ip.startsWith("fe8") ||
      ip.startsWith("fe9") ||
      ip.startsWith("fea") ||
      ip.startsWith("feb") ||
      ip.startsWith("ff")
    ) {
      return true;
    }
    return false;
  }

  return true;
}

export async function resolveAndValidateHost(
  urlStr: string,
  allowLocal: boolean,
): Promise<{ url: URL; address: string; family: 4 | 6 }> {
  const u = new URL(urlStr);
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error(`Unsupported protocol: ${u.protocol}`);
  }

  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!allowLocal && (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal"))) {
    throw new Error(`Blocked local hostname: ${host}`);
  }

  const ipVer = isIP(host);
  if (ipVer === 4 || ipVer === 6) {
    if (!allowLocal && isPrivateIp(host)) {
      throw new Error(`Blocked private IP: ${host}`);
    }
    return { url: u, address: host, family: ipVer };
  }

  const records = await lookup(host, { all: true });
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
        lookup: pinnedLookup as unknown as typeof http.request extends (o: infer O, ...a: never[]) => unknown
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
          res.resume();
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

          if (opts.stopWhen) {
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
              bodyText: opts.stopWhen ? accumulated : Buffer.concat(chunks).toString("utf8"),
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

/**
 * SSRF-hardened HTTP(S) client:
 * - Resolves DNS once per hop and pins the exact validated IP on the socket (prevents DNS rebinding)
 * - Optional keepAlivePool reuses an established pinned TCP/TLS socket across sequential samples
 * - Manually follows up to maxRedirects (default 5), validating EVERY redirect hop against private IPs
 * - Disables compressed responses (Accept-Encoding: identity) to prevent gzip bombs
 * - Strictly enforces maxBytes while streaming (destroys stream on overflow)
 */
export async function safeHttpRequest(
  initialUrl: string,
  options: SafeHttpRequestOptions,
): Promise<SafeHttpResponse> {
  const allowLocal = options.allowLocal ?? false;
  const maxRedirects = options.maxRedirects ?? 5;
  const deadline = Date.now() + options.timeoutMs;
  const t0 = performance.now();

  let currentUrl = initialUrl;
  let method = options.method;
  let body = options.body;
  let headers = { ...(options.headers ?? {}) };

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const remainingMs = Math.max(250, deadline - Date.now());
    if (Date.now() >= deadline) {
      throw new Error(`Request timed out after ${options.timeoutMs}ms`);
    }

    const { url, address, family } = await resolveAndValidateHost(currentUrl, allowLocal);

    const resp = await singlePinnedRequest(url, address, family, {
      method,
      headers,
      body,
      timeoutMs: remainingMs,
      maxBytes: options.maxBytes,
      keepAlivePool: options.keepAlivePool,
      stopWhen: options.stopWhen,
    });

    const loc = resp.headers.location;
    if (resp.status >= 300 && resp.status < 400 && loc) {
      if (hop === maxRedirects) {
        throw new Error(`Exceeded maximum redirects (${maxRedirects})`);
      }
      const nextUrl = new URL(loc, url).toString();
      if (resp.status === 303 || ((resp.status === 301 || resp.status === 302) && method === "POST")) {
        method = "GET";
        body = undefined;
        delete headers["Content-Type"];
        delete headers["content-type"];
      }
      currentUrl = nextUrl;
      continue;
    }

    return {
      status: resp.status,
      finalUrl: currentUrl,
      headers: resp.headers,
      bodyText: resp.bodyText,
      bytesRead: resp.bytesRead,
      truncated: resp.truncated,
      elapsedMs: performance.now() - t0,
      redirectCount: hop,
    };
  }

  throw new Error(`Exceeded maximum redirects (${maxRedirects})`);
}
