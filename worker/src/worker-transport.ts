import { SharedRequestBudget } from "../../packages/core/src/probe-core.ts";
import type {
  HttpTransport,
  HttpTransportRequestOptions,
  HttpTransportResponse,
} from "../../packages/core/src/types.ts";
import { isFounderModeOwnHost, validatePublicUrl } from "../../packages/core/src/url-policy.ts";

const ALLOWED_OUTBOUND_HEADERS = new Set([
  "accept",
  "content-type",
  "user-agent",
  "mcp-protocol-version",
  "mcp-method",
  "mcp-session-id",
]);

function filterOutboundHeaders(
  headers: Record<string, string> | undefined,
  stripSession: boolean,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  for (const [k, v] of Object.entries(headers)) {
    const low = k.toLowerCase();
    if (!ALLOWED_OUTBOUND_HEADERS.has(low)) continue;
    if (stripSession && low === "mcp-session-id") continue;
    out[k] = v;
  }
  return out;
}

async function readResponseBounded(
  res: Response,
  maxBytes: number,
  contentType: string | null,
  stopWhen?: (accumulatedText: string, contentType: string | null) => boolean,
  stopWhenLine?: (line: string, contentType: string | null) => boolean,
): Promise<{ bodyText: string; bytesRead: number; truncated: boolean }> {
  if (!res.body) {
    return { bodyText: "", bytesRead: 0, truncated: false };
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const parts: string[] = [];
  let bytesRead = 0;
  let truncated = false;
  let sseCarryParts: string[] = [];
  const isEventStream = Boolean(contentType && contentType.includes("event-stream"));

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      const remaining = maxBytes - bytesRead;
      if (remaining <= 0) {
        truncated = true;
        await reader.cancel();
        break;
      }

      if (value.byteLength > remaining) {
        const slice = value.subarray(0, remaining);
        bytesRead += slice.byteLength;
        parts.push(decoder.decode(slice, { stream: false }));
        truncated = true;
        await reader.cancel();
        break;
      }

      bytesRead += value.byteLength;
      const chunkText = decoder.decode(value, { stream: true });
      parts.push(chunkText);

      // Strict O(N) incremental SSE line scanner: zero concatenation/rescanning on fragmented chunks without '\n'
      if (stopWhenLine && isEventStream) {
        const nlIdx = chunkText.indexOf("\n");
        if (nlIdx === -1) {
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

          if (stopWhenLine(firstLine.replace(/\r$/, ""), contentType)) {
            await reader.cancel();
            return { bodyText: parts.join(""), bytesRead, truncated: false };
          }
          for (let li = 1; li < chunkLines.length - 1; li++) {
            if (stopWhenLine(chunkLines[li], contentType)) {
              await reader.cancel();
              return { bodyText: parts.join(""), bytesRead, truncated: false };
            }
          }
        }
      } else if (stopWhen && isEventStream && chunkText.includes("\n")) {
        const acc = parts.join("");
        if (stopWhen(acc, contentType)) {
          await reader.cancel();
          return { bodyText: acc, bytesRead, truncated: false };
        }
      }
    }
    if (!truncated) {
      parts.push(decoder.decode());
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // already released
    }
  }

  return { bodyText: parts.join(""), bytesRead, truncated };
}

export interface WorkerTransportOptions {
  fetchImpl?: typeof fetch;
  sharedBudget: SharedRequestBudget;
  isBlockedDestination?: (canonicalUrl: string, hostname: string) => Promise<boolean>;
}

/**
 * Hardened Cloudflare Workers HttpTransport:
 * - Reserves EVERY outbound fetch (initial + every redirect hop) BEFORE calling `fetch()`
 *   against one shared `SharedRequestBudget` (enforces total subrequest & 8s wall-clock ceiling).
 * - Enforces `validatePublicUrl`, `isFounderModeOwnHost`, and D1 opt-out `blocklist` on EVERY hop.
 * - Rejects cross-origin POST redirects, strips `mcp-session-id` across origins, allowlists headers.
 * - Bounds decoded body bytes incrementally via `reader.read()` + immediate `reader.cancel()`.
 */
export function createWorkerHttpTransport(opts: WorkerTransportOptions): HttpTransport {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const { sharedBudget, isBlockedDestination } = opts;

  return {
    async request(
      initialUrl: string,
      options: HttpTransportRequestOptions,
    ): Promise<HttpTransportResponse> {
      const maxRedirects = options.maxRedirects ?? 3;
      const requestDeadline = Math.min(
        Date.now() + options.timeoutMs,
        sharedBudget.startedAt + sharedBudget.deadlineMs,
      );
      const t0 = performance.now();

      let currentUrl = initialUrl;
      let method = options.method;
      let body = options.body;
      let headers = filterOutboundHeaders(options.headers, false);

      for (let hop = 0; hop <= maxRedirects; hop++) {
        const remainingMs = requestDeadline - Date.now();
        if (remainingMs <= 120) {
          throw new Error(`Request timed out after ${options.timeoutMs}ms`);
        }

        const check = validatePublicUrl(currentUrl, { allowQuery: false });
        if (!check.ok) {
          throw new Error(`Blocked destination URL (${check.code}): ${check.message}`);
        }
        if (isFounderModeOwnHost(check.hostname)) {
          throw new Error(`Blocked internal FounderMode hostname: ${check.hostname}`);
        }
        if (isBlockedDestination && (await isBlockedDestination(check.canonicalUrl, check.hostname))) {
          throw new Error(`Blocked opted-out destination: ${check.hostname}`);
        }

        // Enforce OAuth origin budget across EVERY hop (including redirects) BEFORE fetching!
        if (options.originBudget) {
          const hopOrigin = check.url.origin;
          if (!options.originBudget.origins.has(hopOrigin)) {
            if (options.originBudget.origins.size >= options.originBudget.maxOrigins) {
              throw new Error(`OAuth origin budget exceeded (${options.originBudget.maxOrigins})`);
            }
            options.originBudget.origins.add(hopOrigin);
          }
        }

        // Reserve subrequest BEFORE executing fetch (covers every redirect hop too!)
        sharedBudget.reserveOrThrow(
          "deadline_exceeded",
          "The live check reached its outbound request budget.",
        );

        const fetchTimeoutMs = requestDeadline - Date.now();
        if (fetchTimeoutMs <= 50) {
          throw new Error(`Request timed out after ${options.timeoutMs}ms`);
        }

        const res = await fetchImpl(check.canonicalUrl, {
          method,
          headers,
          body: method === "POST" ? body : undefined,
          redirect: "manual",
          signal: AbortSignal.timeout(fetchTimeoutMs),
        });

        const resHeaders: Record<string, string> = {};
        res.headers.forEach((value, key) => {
          resHeaders[key.toLowerCase()] = value;
        });

        const loc = resHeaders.location;
        if (res.status >= 300 && res.status < 400 && loc) {
          try {
            await res.body?.cancel();
          } catch {
            // ignore
          }
          if (hop === maxRedirects) {
            throw new Error(`Exceeded maximum redirects (${maxRedirects})`);
          }
          const nextParsed = new URL(loc, check.url);
          const crossOrigin = nextParsed.origin !== check.url.origin;
          if (crossOrigin && method === "POST" && options.rejectCrossOriginPostRedirects !== false) {
            throw new Error(
              `Blocked cross-origin POST redirect from ${check.url.origin} to ${nextParsed.origin}`,
            );
          }
          if (crossOrigin) {
            headers = filterOutboundHeaders(headers, true);
          }
          if (
            res.status === 303 ||
            ((res.status === 301 || res.status === 302) && method === "POST")
          ) {
            method = "GET";
            body = undefined;
            delete headers["Content-Type"];
            delete headers["content-type"];
          }
          currentUrl = nextParsed.href;
          continue;
        }

        const contentType = resHeaders["content-type"] ?? null;
        const { bodyText, bytesRead, truncated } = await readResponseBounded(
          res,
          options.maxBytes,
          contentType,
          options.stopWhen,
          options.stopWhenLine,
        );

        return {
          status: res.status,
          finalUrl: check.canonicalUrl,
          headers: resHeaders,
          bodyText,
          bytesRead,
          truncated,
          elapsedMs: Math.round(performance.now() - t0),
          redirectCount: hop,
        };
      }

      throw new Error(`Exceeded maximum redirects (${maxRedirects})`);
    },
  };
}
