import { parse } from "tldts";

/**
 * Maintained Public Suffix List (PSL) domain classifier powered by `tldts`
 * (full ICANN + Private sections, incl. workers.dev, vercel.app, pages.dev, fly.dev, etc.),
 * layered with an explicit ephemeral local-tunnel deny-list (0 allowed in community registry).
 */

const EPHEMERAL_TUNNEL_SUFFIXES = new Set([
  "ngrok-free.app",
  "ngrok-free.dev",
  "ngrok.io",
  "ngrok.app",
  "ngrok.dev",
  "trycloudflare.com",
  "loca.lt",
  "localtunnel.me",
  "serveo.net",
  "localhost.run",
  "lhr.life",
  "pinggy.link",
  "pinggy.io",
  "bore.pub",
  "zrok.io",
  "devtunnels.ms",
  "tailscale.net",
  "ts.net",
  "nip.io",
  "sslip.io",
  "xip.io",
]);

export interface DomainClassification {
  hostname: string;
  registrableDomain: string;
  sharedProviderSuffix: string | null;
  isEphemeralTunnel: boolean;
}

function matchTunnelSuffix(hostname: string): string | null {
  const labels = hostname.split(".").filter(Boolean);
  for (let len = Math.min(3, labels.length); len >= 2; len--) {
    const cand = labels.slice(-len).join(".");
    if (EPHEMERAL_TUNNEL_SUFFIXES.has(cand)) return cand;
  }
  return null;
}

export function classifyDomain(rawHostname: string): DomainClassification {
  const hostname = rawHostname.trim().toLowerCase().replace(/\.$/, "");

  const tunnelSuffix = matchTunnelSuffix(hostname);
  if (tunnelSuffix) {
    return {
      hostname,
      registrableDomain: hostname,
      sharedProviderSuffix: tunnelSuffix,
      isEphemeralTunnel: true,
    };
  }

  const parsed = parse(hostname, { allowPrivateDomains: true });
  const registrableDomain = parsed.domain || hostname;
  const sharedProviderSuffix =
    parsed.isPrivate && parsed.publicSuffix ? parsed.publicSuffix : null;

  return {
    hostname,
    registrableDomain,
    sharedProviderSuffix,
    isEphemeralTunnel: false,
  };
}
