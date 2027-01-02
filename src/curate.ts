import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { normalizeCategoryGroup } from "../packages/core/src/categories.ts";
import type { AuthDeclared, CorpusFile, CorpusServer, TransportType } from "../packages/core/src/types.ts";

const USER_AGENT =
  "@foundermode/mcp-verify/2.0.0 (+https://foundermode.network/mcp-verified/methodology)";

function slugify(input: string): string {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

/**
 * Known stale directory URL overrides where the upstream markdown directory
 * lists an outdated host/scheme that differs from the vendor's canonical MCP endpoint.
 */
const CANONICAL_URL_OVERRIDES: Record<string, string> = {
  "http://mcp.stytch.dev/mcp": "https://mcp.stytch.dev/mcp",
  "https://app.hubspot.com/mcp/v1/http": "https://mcp.hubspot.com",
  "https://mcp.octagonagents.com/mcp": "https://mcp.octagonai.co/mcp",
};

function canonicalizeUrl(raw: string, upgradeCuratedHttp = false): string | null {
  try {
    let trimmed = raw.trim().replace(/^`|`$/g, "");
    if (!trimmed.startsWith("https://") && !trimmed.startsWith("http://")) return null;
    if (/[{}<>]/.test(trimmed)) return null;

    if (trimmed in CANONICAL_URL_OVERRIDES) {
      trimmed = CANONICAL_URL_OVERRIDES[trimmed];
    } else if (upgradeCuratedHttp && trimmed.startsWith("http://")) {
      trimmed = "https://" + trimmed.slice("http://".length);
    }

    const u = new URL(trimmed);
    if (
      u.hostname === "localhost" ||
      u.hostname === "127.0.0.1" ||
      u.hostname.endsWith(".local") ||
      u.hostname.includes("example.com") ||
      u.hostname.includes("your-")
    ) {
      return null;
    }
    const normalizedPath = u.pathname.length > 1 ? u.pathname.replace(/\/+$/, "") : u.pathname;
    const candidate = `${u.protocol}//${u.host.toLowerCase()}${normalizedPath}${u.search}`;
    return CANONICAL_URL_OVERRIDES[candidate] ?? candidate;
  } catch {
    return null;
  }
}

function normalizeAuth(raw: string): AuthDeclared {
  const lower = raw.toLowerCase();
  if (lower.includes("oauth") && (raw.includes("🔐") || lower.includes("no dcr"))) {
    return "oauth2.1-no-dcr";
  }
  if (lower.includes("oauth")) return "oauth2.1";
  if (lower.includes("api") || lower.includes("bearer") || lower.includes("token") || lower.includes("key")) {
    return "api-key";
  }
  if (lower.includes("open") || lower.includes("none") || lower.includes("no auth") || lower.includes("public")) {
    return "open";
  }
  return "unknown";
}

function inferTransportFromUrl(url: string): TransportType {
  if (/\/sse(\?|$)/i.test(url)) return "sse";
  return "streamable-http";
}

type RawServer = Omit<CorpusServer, "id" | "slug" | "categoryGroup">;

const FEATURED_SERVERS: RawServer[] = [
  {
    name: "FounderMode",
    vendor: "FounderMode Network",
    category: "AI & Agents",
    description: "Official FounderMode Network MCP server connecting AI assistants to founder ideas, projects, goals, and workspace context.",
    url: "https://api.foundermode.network/mcp",
    websiteUrl: "https://foundermode.network",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Cloudflare Documentation",
    vendor: "Cloudflare",
    category: "Docs, Search & RAG",
    description: "Official Cloudflare developer documentation search and retrieval MCP server over Streamable HTTP.",
    url: "https://docs.mcp.cloudflare.com/mcp",
    websiteUrl: "https://developers.cloudflare.com",
    transport: "streamable-http",
    authDeclared: "open",
    source: "featured",
    featured: true,
  },
  {
    name: "DeepWiki",
    vendor: "Devin / Cognition",
    category: "Docs, Search & RAG",
    description: "Open remote MCP server for querying DeepWiki documentation and architectural explanations of public GitHub repositories.",
    url: "https://mcp.deepwiki.com/mcp",
    websiteUrl: "https://deepwiki.com",
    transport: "streamable-http",
    authDeclared: "open",
    source: "featured",
    featured: true,
  },
  {
    name: "Context7",
    vendor: "Upstash",
    category: "Docs, Search & RAG",
    description: "Up-to-date version-specific library documentation and code examples for LLMs and coding agents.",
    url: "https://mcp.context7.com/mcp",
    websiteUrl: "https://context7.com",
    transport: "streamable-http",
    authDeclared: "open",
    source: "featured",
    featured: true,
  },
  {
    name: "Astro Docs",
    vendor: "Astro",
    category: "Docs, Search & RAG",
    description: "Official Astro framework documentation MCP server for querying guides, APIs, and integrations.",
    url: "https://mcp.docs.astro.build/mcp",
    websiteUrl: "https://docs.astro.build",
    transport: "streamable-http",
    authDeclared: "open",
    source: "featured",
    featured: true,
  },
  {
    name: "Semgrep",
    vendor: "Semgrep",
    category: "Security",
    description: "Static analysis and security scanning MCP server powered by Semgrep rules.",
    url: "https://mcp.semgrep.ai/mcp",
    websiteUrl: "https://semgrep.dev",
    transport: "streamable-http",
    authDeclared: "open",
    source: "featured",
    featured: true,
  },
  {
    name: "GitMCP Docs",
    vendor: "GitMCP",
    category: "Docs, Search & RAG",
    description: "Instant documentation MCP server for GitHub repositories and open-source libraries.",
    url: "https://gitmcp.io/docs",
    websiteUrl: "https://gitmcp.io",
    transport: "streamable-http",
    authDeclared: "open",
    source: "featured",
    featured: true,
  },
  {
    name: "Exa Search",
    vendor: "Exa",
    category: "Docs, Search & RAG",
    description: "Neural web search, company research, and code context retrieval MCP server.",
    url: "https://mcp.exa.ai/mcp",
    websiteUrl: "https://exa.ai",
    transport: "streamable-http",
    authDeclared: "open",
    source: "featured",
    featured: true,
  },
  {
    name: "Hugging Face",
    vendor: "Hugging Face",
    category: "AI & Agents",
    description: "Official Hugging Face Hub MCP server for models, datasets, spaces, and papers.",
    url: "https://huggingface.co/mcp",
    websiteUrl: "https://huggingface.co",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "MCP Fetch (Reference)",
    vendor: "MCP Community",
    category: "Docs, Search & RAG",
    description: "Hosted reference MCP Fetch server for retrieving and converting web content to markdown.",
    url: "https://remote.mcpservers.org/fetch/mcp",
    websiteUrl: "https://mcpservers.org",
    transport: "streamable-http",
    authDeclared: "open",
    source: "featured",
    featured: true,
  },
  {
    name: "Sequential Thinking (Reference)",
    vendor: "MCP Community",
    category: "AI & Agents",
    description: "Hosted reference MCP Sequential Thinking server for structured multi-step reasoning.",
    url: "https://remote.mcpservers.org/sequentialthinking/mcp",
    websiteUrl: "https://mcpservers.org",
    transport: "streamable-http",
    authDeclared: "open",
    source: "featured",
    featured: true,
  },
  {
    name: "GitHub Official MCP",
    vendor: "GitHub",
    category: "Cloud & DevOps",
    description: "Official GitHub remote MCP server for repositories, issues, pull requests, and Actions.",
    url: "https://api.githubcopilot.com/mcp/",
    websiteUrl: "https://github.com",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Stripe",
    vendor: "Stripe",
    category: "Finance & Commerce",
    description: "Official Stripe remote MCP server for payments, customers, subscriptions, and documentation.",
    url: "https://mcp.stripe.com",
    websiteUrl: "https://stripe.com",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Linear",
    vendor: "Linear",
    category: "Productivity & Collab",
    description: "Official Linear remote MCP server for issues, projects, cycles, and team workflows.",
    url: "https://mcp.linear.app/mcp",
    websiteUrl: "https://linear.app",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Notion",
    vendor: "Notion",
    category: "Productivity & Collab",
    description: "Official Notion remote MCP server for searching, reading, and updating workspace pages and databases.",
    url: "https://mcp.notion.com/mcp",
    websiteUrl: "https://notion.so",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Vercel",
    vendor: "Vercel",
    category: "Cloud & DevOps",
    description: "Official Vercel remote MCP server for deployments, logs, domains, and project configuration.",
    url: "https://mcp.vercel.com",
    websiteUrl: "https://vercel.com",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Supabase",
    vendor: "Supabase",
    category: "Database & Data",
    description: "Official Supabase remote MCP server for Postgres schemas, migrations, edge functions, and docs.",
    url: "https://mcp.supabase.com/mcp",
    websiteUrl: "https://supabase.com",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Sentry",
    vendor: "Sentry",
    category: "Observability & Analytics",
    description: "Official Sentry remote MCP server for inspecting errors, stack traces, releases, and root-cause analysis.",
    url: "https://mcp.sentry.dev/mcp",
    websiteUrl: "https://sentry.io",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Neon",
    vendor: "Neon",
    category: "Database & Data",
    description: "Official Neon Serverless Postgres remote MCP server for branches, SQL queries, and project management.",
    url: "https://mcp.neon.tech/mcp",
    websiteUrl: "https://neon.tech",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Figma",
    vendor: "Figma",
    category: "Design & Media",
    description: "Official Figma remote MCP server exposing design tokens, layouts, and Dev Mode context.",
    url: "https://mcp.figma.com/mcp",
    websiteUrl: "https://figma.com",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "PostHog",
    vendor: "PostHog",
    category: "Observability & Analytics",
    description: "Official PostHog remote MCP server for product analytics, feature flags, insights, and HogQL.",
    url: "https://mcp.posthog.com/mcp",
    websiteUrl: "https://posthog.com",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "PayPal",
    vendor: "PayPal",
    category: "Finance & Commerce",
    description: "Official PayPal remote MCP server for invoices, orders, disputes, and payment links.",
    url: "https://mcp.paypal.com/mcp",
    websiteUrl: "https://paypal.com",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
  {
    name: "Atlassian",
    vendor: "Atlassian",
    category: "Productivity & Collab",
    description: "Official Atlassian remote MCP server for Jira issues, Confluence spaces, and Compass components.",
    url: "https://mcp.atlassian.com/v1/mcp",
    websiteUrl: "https://atlassian.com",
    transport: "streamable-http",
    authDeclared: "oauth2.1",
    source: "featured",
    featured: true,
  },
];

async function fetchAwesomeRemoteMcp(): Promise<RawServer[]> {
  const url = "https://raw.githubusercontent.com/jaw9c/awesome-remote-mcp-servers/main/README.md";
  const res = await fetch(url, {
    headers: { "User-Agent": USER_AGENT },
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch awesome-remote-mcp-servers: HTTP ${res.status}`);
  }
  const md = await res.text();
  const lines = md.split(/\r?\n/);
  const items: RawServer[] = [];

  for (const line of lines) {
    if (!line.startsWith("|")) continue;
    const cells = line
      .split("|")
      .slice(1, -1)
      .map((c) => c.trim());
    if (cells.length < 5) continue;
    const [rawName, rawCategory, rawUrl, rawAuth, rawMaintainer] = cells;
    if (!rawUrl || !rawUrl.includes("http")) continue;
    if (rawName === "Name" || rawName.startsWith("---")) continue;

    const urlMatch = rawUrl.match(/https?:\/\/[^\s`)|]+/);
    if (!urlMatch) continue;
    // Upgrade stale http:// typos in community markdown tables to https://
    const endpoint = canonicalizeUrl(urlMatch[0], true);
    if (!endpoint) continue;

    let vendor = rawMaintainer;
    let websiteUrl: string | undefined;
    const linkMatch = rawMaintainer.match(/\[([^\]]+)\]\((https?:\/\/[^)]+)\)/);
    if (linkMatch) {
      vendor = linkMatch[1].trim();
      websiteUrl = linkMatch[2].trim();
    } else {
      vendor = rawMaintainer.replace(/[*_`]/g, "").trim() || rawName;
    }

    const cleanName = rawName.replace(/\[([^\]]+)\]\([^)]+\)/g, "$1").replace(/[*_`]/g, "").trim();

    items.push({
      name: cleanName,
      vendor,
      category: rawCategory || "Developer Tools",
      description: `${cleanName} remote MCP server (${rawCategory}) maintained by ${vendor}.`,
      url: endpoint,
      websiteUrl,
      transport: inferTransportFromUrl(endpoint),
      authDeclared: normalizeAuth(rawAuth),
      source: "awesome-remote-mcp",
    });
  }

  return items;
}

interface RegistryServerEntry {
  server: {
    name?: string;
    title?: string;
    description?: string;
    version?: string;
    websiteUrl?: string;
    repository?: { url?: string };
    remotes?: { type?: string; url?: string }[];
    packages?: {
      registryType?: string;
      identifier?: string;
      runtimeHint?: string;
      transport?: { type?: string };
      environmentVariables?: { name?: string; isSecret?: boolean }[];
    }[];
  };
  _meta?: {
    "io.modelcontextprotocol.registry/official"?: {
      status?: string;
      isLatest?: boolean;
    };
  };
}

async function fetchOfficialRegistry(
  maxPages = 10,
  targetRemote = 95,
  targetStaticStdio = 25,
): Promise<{
  remotes: RawServer[];
  staticStdio: RawServer[];
}> {
  const remotes: RawServer[] = [];
  const staticStdio: RawServer[] = [];
  let cursor: string | undefined;

  for (let page = 0; page < maxPages; page++) {
    if (remotes.length >= targetRemote && staticStdio.length >= targetStaticStdio) break;

    const params = new URLSearchParams({ limit: "100" });
    if (cursor) params.set("cursor", cursor);
    const url = `https://registry.modelcontextprotocol.io/v0.1/servers?${params.toString()}`;

    const res = await fetch(url, {
      headers: { "User-Agent": USER_AGENT, Accept: "application/json" },
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) {
      console.warn(`Registry page ${page + 1} returned HTTP ${res.status}, stopping pagination.`);
      break;
    }

    const data = (await res.json()) as {
      servers?: RegistryServerEntry[];
      metadata?: { nextCursor?: string };
    };
    const entries = data.servers ?? [];

    for (const entry of entries) {
      const meta = entry._meta?.["io.modelcontextprotocol.registry/official"];
      if (meta && (meta.status !== "active" || meta.isLatest === false)) continue;
      const srv = entry.server;
      if (!srv?.name) continue;

      const vendor = srv.name.includes("/") ? srv.name.split("/")[0] : srv.name;
      const displayName = (srv.title || srv.name.split("/").pop() || srv.name).trim();
      const desc = (srv.description || `${displayName} MCP server from official MCP Registry.`).trim();

      if (srv.remotes && srv.remotes.length > 0 && remotes.length < targetRemote) {
        const chosen =
          srv.remotes.find((r) => r.type === "streamable-http" && r.url) ??
          srv.remotes.find((r) => r.url);
        if (chosen?.url) {
          const endpoint = canonicalizeUrl(chosen.url, false);
          if (endpoint) {
            const transport: TransportType =
              chosen.type === "sse" || /\/sse(\?|$)/i.test(endpoint)
                ? "sse"
                : "streamable-http";
            remotes.push({
              name: displayName,
              vendor,
              category: normalizeCategoryGroup("", displayName, desc),
              description: desc,
              url: endpoint,
              websiteUrl: srv.websiteUrl,
              repositoryUrl: srv.repository?.url,
              transport,
              authDeclared: "unknown",
              source: "official-mcp-registry",
              registryName: srv.name,
              version: srv.version,
            });
          }
        }
      } else if (
        srv.packages &&
        srv.packages.length > 0 &&
        staticStdio.length < targetStaticStdio
      ) {
        const pkg = srv.packages.find((p) => p.transport?.type === "stdio" && p.identifier);
        if (pkg?.identifier) {
          staticStdio.push({
            name: displayName,
            vendor,
            category: normalizeCategoryGroup("", displayName, desc),
            description: desc,
            url: `stdio://${pkg.registryType ?? "pkg"}/${pkg.identifier}`,
            websiteUrl: srv.websiteUrl,
            repositoryUrl: srv.repository?.url,
            transport: "stdio-static",
            authDeclared: pkg.environmentVariables?.some((e) => e.isSecret) ? "api-key" : "open",
            source: "official-mcp-registry",
            registryName: srv.name,
            version: srv.version,
            staticManifest: {
              packageRegistry: pkg.registryType,
              packageIdentifier: pkg.identifier,
              runtimeHint: pkg.runtimeHint,
              hasEnvSecrets: Boolean(pkg.environmentVariables?.some((e) => e.isSecret)),
            },
          });
        }
      }
    }

    cursor = data.metadata?.nextCursor;
    if (!cursor) break;
    await Bun.sleep(250);
  }

  return { remotes, staticStdio };
}

async function main() {
  console.log("Curating real public MCP server corpus...");

  const [awesome, registry] = await Promise.all([
    fetchAwesomeRemoteMcp(),
    fetchOfficialRegistry(10, 95, 25),
  ]);

  const seenUrls = new Set<string>();
  const seenSlugs = new Set<string>();
  const servers: CorpusServer[] = [];

  const addServer = (item: RawServer) => {
    const key =
      item.transport === "stdio-static"
        ? item.url.toLowerCase()
        : (canonicalizeUrl(item.url, false) ?? item.url.toLowerCase());
    if (seenUrls.has(key)) return;
    seenUrls.add(key);

    let baseSlug = slugify(item.name);
    if (!baseSlug) baseSlug = slugify(item.vendor || "mcp-server");
    let slug = baseSlug;
    let suffix = 2;
    while (seenSlugs.has(slug)) {
      slug = `${baseSlug}-${suffix++}`;
    }
    seenSlugs.add(slug);

    const categoryGroup = normalizeCategoryGroup(item.category, item.name, item.description);

    servers.push({
      ...item,
      categoryGroup,
      url: item.transport === "stdio-static" ? item.url : key,
      id: slug,
      slug,
    });
  };

  for (const s of FEATURED_SERVERS) addServer(s);
  for (const s of awesome) addServer(s);
  for (const s of registry.remotes) addServer(s);
  for (const s of registry.staticStdio) addServer(s);

  const remoteCount = servers.filter((s) => s.transport !== "stdio-static").length;
  const stdioCount = servers.filter((s) => s.transport === "stdio-static").length;

  const corpus: CorpusFile = {
    generatedAt: new Date().toISOString(),
    totalServers: servers.length,
    remoteServers: remoteCount,
    staticStdioServers: stdioCount,
    sources: [
      {
        name: "Featured Public & FounderMode Remote MCP Servers",
        url: "https://foundermode.network",
        count: servers.filter((s) => s.source === "featured").length,
      },
      {
        name: "awesome-remote-mcp-servers (jaw9c)",
        url: "https://github.com/jaw9c/awesome-remote-mcp-servers",
        count: servers.filter((s) => s.source === "awesome-remote-mcp").length,
      },
      {
        name: "Official Model Context Protocol Registry",
        url: "https://registry.modelcontextprotocol.io/v0.1/servers",
        count: servers.filter((s) => s.source === "official-mcp-registry").length,
      },
    ],
    servers,
  };

  const outPath = join(process.cwd(), "data", "corpus.json");
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(corpus, null, 2) + "\n", "utf8");

  console.log(
    `Saved ${corpus.totalServers} unique real public MCP servers (${corpus.remoteServers} remote HTTP/SSE + ${corpus.staticStdioServers} static stdio manifests) -> ${outPath}`,
  );
}

main().catch((err) => {
  console.error("Curation failed:", err);
  process.exit(1);
});
