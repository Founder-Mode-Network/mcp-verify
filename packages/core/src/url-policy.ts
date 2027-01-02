import type { CheckErrorCode } from "./contract.ts";

const MAX_URL_LENGTH = 512;

export type PublicUrlValidation =
  | {
      ok: true;
      url: URL;
      canonicalUrl: string;
      hostname: string;
    }
  | {
      ok: false;
      code: Extract<
        CheckErrorCode,
        | "invalid_url"
        | "https_required"
        | "credentials_not_allowed"
        | "unsupported_port"
        | "query_not_allowed"
        | "private_host"
      >;
      message: string;
    };

function isPrivateIpv4Parts(parts: number[]): boolean {
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC 6598
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast & reserved
  return false;
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_CHARS_RE = /^[0-9a-f:.]+$/i;
const INTEGER_OR_OCTAL_OR_HEX_IP_RE = /^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$/i;

function isIpLiteral(rawHost: string): boolean {
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return false;
  if (host.includes(":")) return true; // IPv6 literal
  if (IPV4_RE.test(host)) return true;
  if (INTEGER_OR_OCTAL_OR_HEX_IP_RE.test(host)) return true;
  return false;
}

/**
 * Pure runtime-agnostic check for private/reserved IPv4 & IPv6 addresses
 * (works identically in Cloudflare Workers, Bun, and Node.js without `node:net`).
 */
export function isPrivateIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!ip) return true;

  if (ip.startsWith("::ffff:")) {
    const rest = ip.slice("::ffff:".length);
    if (rest.includes(".")) {
      const m = rest.match(IPV4_RE);
      return m ? isPrivateIpv4Parts(m.slice(1).map(Number)) : true;
    }
    const hexParts = rest.split(":");
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        return isPrivateIpv4Parts([(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]);
      }
    }
    return true;
  }

  const v4 = ip.match(IPV4_RE);
  if (v4) {
    return isPrivateIpv4Parts(v4.slice(1).map(Number));
  }

  if (ip.includes(":") && IPV6_CHARS_RE.test(ip)) {
    const normalized = ip.split("%")[0];
    if (
      normalized === "::" ||
      normalized === "::1" ||
      normalized === "0:0:0:0:0:0:0:1" ||
      normalized === "0:0:0:0:0:0:0:0" ||
      normalized.startsWith("fc") ||
      normalized.startsWith("fd") ||
      normalized.startsWith("fe8") ||
      normalized.startsWith("fe9") ||
      normalized.startsWith("fea") ||
      normalized.startsWith("feb") ||
      normalized.startsWith("ff") ||
      normalized.startsWith("64:ff9b:") || // NAT64 RFC 6052
      normalized.startsWith("100::") // discard prefix
    ) {
      return true;
    }
    return false;
  }

  return true;
}

const LOCAL_HOST_RE = /(^|\.)(localhost|local|internal|arpa|home\.arpa|localdomain|intranet|corp|lan)$/i;

function isLocalOrPrivateHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!h) return true;
  if (LOCAL_HOST_RE.test(h)) return true;
  if (isIpLiteral(h)) return true;
  return false;
}

const FOUNDERMODE_OWN_HOSTS = new Set([
  "foundermode.network",
  "www.foundermode.network",
  "stg.foundermode.network",
  "api.foundermode.network",
  "stg-api.foundermode.network",
  "verify.foundermode.network",
  "mcp-verified.pages.dev",
  "fmode.me",
  "www.fmode.me",
]);

export function isFounderModeOwnHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (FOUNDERMODE_OWN_HOSTS.has(h)) return true;
  if (h.endsWith(".foundermode.network")) return true;
  if (h.endsWith(".mcp-verified.pages.dev")) return true;
  if (h.endsWith(".fmode.me")) return true;
  return false;
}

/**
 * Unified strict public URL policy applied across initial requests, redirects,
 * OAuth discovery metadata URLs, and community submissions.
 *
 * Rules (frozen contract):
 * - Trims whitespace & surrounding `<...>`, adds `https://` only if `allowBareHost` is true.
 * - Strips `#fragment`; preserves path case and trailing slash semantics.
 * - HTTPS and default port 443 ONLY.
 * - No query strings, no embedded credentials, no IP literals, no private/local hosts, max 512 chars.
 */
export function validatePublicUrl(
  rawInput: string,
  options: { allowBareHost?: boolean; allowQuery?: boolean } = {},
): PublicUrlValidation {
  let s = rawInput.trim().replace(/^<|>$/g, "").trim();
  if (!s) {
    return { ok: false, code: "invalid_url", message: "URL is required." };
  }
  // oxlint-disable-next-line no-control-regex -- intentionally rejects ASCII control chars in URLs
  if (/[\s\u0000-\u001F\u007F]/.test(s)) {
    return { ok: false, code: "invalid_url", message: "URL contains whitespace or control characters." };
  }

  if (options.allowBareHost && !/^[a-z][a-z\d+.-]*:\/\//i.test(s)) {
    s = `https://${s}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(s);
  } catch {
    return { ok: false, code: "invalid_url", message: "That is not a valid web address." };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { ok: false, code: "invalid_url", message: "Only HTTPS web addresses are supported." };
  }

  // Strip fragment cleanly
  parsed.hash = "";

  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || !host.includes(".")) {
    if (isLocalOrPrivateHost(host)) {
      return { ok: false, code: "private_host", message: "Private or local addresses are not allowed." };
    }
    return { ok: false, code: "invalid_url", message: "URL must include a public domain name." };
  }

  if (isLocalOrPrivateHost(host)) {
    return {
      ok: false,
      code: "private_host",
      message: "Private addresses and IP literals are not allowed.",
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      code: "credentials_not_allowed",
      message: "Remove usernames and passwords from the URL.",
    };
  }

  if (!options.allowQuery && (parsed.search || s.split("#")[0].includes("?"))) {
    return {
      ok: false,
      code: "query_not_allowed",
      message: "Remove query parameters so keys and tokens are never sent or stored.",
    };
  }

  if (parsed.protocol === "http:") {
    return {
      ok: false,
      code: "https_required",
      message: "Use HTTPS on port 443. Plain HTTP is blocked under rule FM-08.",
    };
  }

  // URL constructor clears default port 443 for https:, so any non-empty port is non-443.
  if (parsed.port) {
    return {
      ok: false,
      code: "unsupported_port",
      message: "Only standard HTTPS port 443 is supported.",
    };
  }

  // Normalize lowercase hostname (URL already lowercases hostname) while preserving exact path case & trailing slash
  const canonicalUrl = parsed.href;
  if (canonicalUrl.length > MAX_URL_LENGTH) {
    return {
      ok: false,
      code: "invalid_url",
      message: `URL exceeds the ${MAX_URL_LENGTH}-character limit.`,
    };
  }

  return {
    ok: true,
    url: parsed,
    canonicalUrl,
    hostname: host,
  };
}

/**
 * Computes a stable, filesystem-safe, collision-resistant slug from a canonical URL.
 * Reserves application routes (`methodology`, `index`, `results`, `api`, `submit`, `check`).
 */
const RESERVED_SLUGS = new Set([
  "methodology",
  "index",
  "results",
  "api",
  "submit",
  "check",
  "health",
  "healthz",
  "llms",
  "servers",
  "badge",
  "admin",
]);

export function makeSafeSlug(hostname: string, path: string, suffixHex?: string): string {
  const hostSlug = hostname
    .toLowerCase()
    .replace(/^mcp\./, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  const cleanPath = path
    .replace(/^\/+|\/+$/g, "")
    .replace(/^mcp$/i, "")
    .replace(/[^a-z0-9]+/gi, "-")
    .replace(/^-+|-+$/g, "")
    .toLowerCase();
  let base = cleanPath ? `${hostSlug}-${cleanPath}` : hostSlug;
  base = base.slice(0, 48).replace(/-+$/g, "") || "mcp-server";
  if (RESERVED_SLUGS.has(base)) {
    base = `srv-${base}`;
  }
  return suffixHex ? `${base}-${suffixHex.slice(0, 6)}` : base;
}

export function normalizeHost(h: string): string {
  return h.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
}

export function isUrlBlocked(
  url: string,
  blockedUrls: ReadonlySet<string>,
  blockedHosts: ReadonlySet<string>,
): boolean {
  if (blockedUrls.has(url)) return true;
  try {
    const parsed = new URL(url);
    const host = normalizeHost(parsed.hostname);
    if (blockedUrls.has(`${parsed.protocol}//${host}${parsed.pathname}`)) return true;
    if (blockedHosts.has(host)) return true;
    for (const bh of blockedHosts) {
      const cleanBh = normalizeHost(bh);
      if (cleanBh && (host === cleanBh || host.endsWith(`.${cleanBh}`))) return true;
    }
  } catch {
    return false;
  }
  return false;
}
