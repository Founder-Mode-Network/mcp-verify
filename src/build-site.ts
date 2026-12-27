import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { OWASP_AGENTIC_REF } from "./analyzer.ts";
import type { BenchmarkReport, SecurityFinding, VerificationResult } from "./types.ts";

const SITE_URL = "https://foundermode.network/mcp-verified";

function esc(str: string | null | undefined): string {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function gradeClass(grade: string): string {
  if (grade === "A+" || grade === "A") return "grade-a";
  if (grade === "B") return "grade-b";
  if (grade === "C") return "grade-c";
  if (grade === "D" || grade === "F") return "grade-f";
  return "grade-na";
}

function statusBadge(r: VerificationResult): { label: string; cls: string } {
  switch (r.status) {
    case "verified_open":
      return { label: "Open Verified", cls: "badge-emerald" };
    case "verified_oauth":
      return r.oauth.discoveryStatus === "works"
        ? { label: "OAuth Works ✓", cls: "badge-sky" }
        : { label: "OAuth Detour", cls: "badge-amber" };
    case "verified_auth_apikey":
      return { label: "API Key / Bearer", cls: "badge-slate" };
    case "payment_required":
      return { label: "Payment Required (402)", cls: "badge-amber" };
    case "auth_broken":
      return { label: "OAuth Broken", cls: "badge-rose" };
    case "legacy_sse":
      return { label: "Legacy SSE", cls: "badge-amber" };
    case "timeout":
    case "network_error":
      return { label: "No Answer", cls: "badge-slate" };
    case "static_manifest":
      return { label: "Stdio Manifest", cls: "badge-violet" };
    default:
      return { label: r.status.replace(/_/g, " "), cls: "badge-rose" };
  }
}

function authFilterBucket(r: VerificationResult): string {
  if (r.status === "static_manifest") return "stdio-static";
  if (r.status === "verified_open") return "open";
  if (r.status === "payment_required") return "payment-required";
  if (r.oauth.discoveryStatus === "works") return "oauth-works";
  if (r.oauth.discoveryStatus === "works_with_detour") return "oauth-detour";
  if (r.oauth.discoveryStatus === "broken") return "oauth-broken";
  if (r.status === "verified_auth_apikey") return "api-key";
  return "unreachable";
}

function formatTokens(n: number): string {
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

const SHARED_CSS = `
:root {
  --bg: #0b0e14;
  --bg-elev: #111622;
  --bg-card: #151b29;
  --bg-hover: #1b2336;
  --border: #232d42;
  --border-strong: #32405e;
  --text: #eef2f9;
  --text-muted: #93a1bc;
  --text-dim: #667491;
  --emerald: #10b981;
  --emerald-bg: rgba(16, 185, 129, 0.13);
  --sky: #38bdf8;
  --sky-bg: rgba(56, 189, 248, 0.13);
  --amber: #f59e0b;
  --amber-bg: rgba(245, 158, 11, 0.14);
  --rose: #f43f5e;
  --rose-bg: rgba(244, 63, 94, 0.14);
  --violet: #a78bfa;
  --violet-bg: rgba(167, 139, 250, 0.14);
  --radius: 10px;
  --font-sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--font-sans); line-height: 1.5; -webkit-font-smoothing: antialiased; }
a { color: var(--sky); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 1240px; margin: 0 auto; padding: 0 20px; }
header.site-header { border-bottom: 1px solid var(--border); background: rgba(11, 14, 20, 0.92); backdrop-filter: blur(10px); position: sticky; top: 0; z-index: 40; }
.header-inner { display: flex; align-items: center; justify-content: space-between; gap: 16px; height: 60px; }
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; color: var(--text); letter-spacing: -0.02em; }
.brand:hover { text-decoration: none; }
.brand-mark { width: 28px; height: 28px; border-radius: 7px; background: linear-gradient(135deg, #10b981, #38bdf8); display: grid; place-items: center; color: #06131c; font-family: var(--font-mono); font-weight: 800; font-size: 13px; }
.brand-sub { font-size: 11px; color: var(--text-muted); font-weight: 500; border: 1px solid var(--border); padding: 2px 7px; border-radius: 999px; margin-left: 4px; }
nav.site-nav { display: flex; align-items: center; gap: 18px; font-size: 13.5px; }
nav.site-nav a { color: var(--text-muted); font-weight: 500; }
nav.site-nav a:hover, nav.site-nav a.active { color: var(--text); text-decoration: none; }
.btn { display: inline-flex; align-items: center; gap: 6px; padding: 7px 13px; border-radius: 8px; font-size: 13px; font-weight: 600; border: 1px solid var(--border-strong); background: var(--bg-card); color: var(--text); cursor: pointer; transition: background 0.15s; }
.btn:hover { background: var(--bg-hover); text-decoration: none; }
.btn-primary { background: linear-gradient(135deg, #10b981, #059669); border-color: #10b981; color: #04130d; }
.btn-primary:hover { filter: brightness(1.07); }
.hero { padding: 34px 0 22px; }
.eyebrow { display: inline-flex; align-items: center; gap: 8px; font-family: var(--font-mono); font-size: 11.5px; color: var(--emerald); background: var(--emerald-bg); border: 1px solid rgba(16,185,129,0.28); padding: 4px 10px; border-radius: 999px; margin-bottom: 12px; }
.hero h1 { margin: 0 0 10px; font-size: clamp(26px, 4vw, 38px); letter-spacing: -0.03em; line-height: 1.12; }
.hero p { margin: 0; max-width: 780px; color: var(--text-muted); font-size: 15.5px; }
.kpi-grid { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; margin: 22px 0; }
.kpi { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius); padding: 14px 16px; }
.kpi-label { font-size: 11.5px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; font-weight: 600; }
.kpi-val { font-family: var(--font-mono); font-size: 24px; font-weight: 700; margin-top: 4px; letter-spacing: -0.03em; }
.kpi-sub { font-size: 11.5px; color: var(--text-dim); margin-top: 2px; }
.insights-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 14px; margin-bottom: 22px; }
.card { background: var(--bg-card); border: 1px solid var(--border); border-radius: var(--radius); padding: 16px 18px; }
.card h2, .card h3 { margin: 0 0 8px; font-size: 14.5px; letter-spacing: -0.01em; }
.mono { font-family: var(--font-mono); }
.nowrap { white-space: nowrap; }
.muted { color: var(--text-muted); }
.dim { color: var(--text-dim); }
.charts-grid { display: grid; grid-template-columns: 1fr 1.35fr; gap: 14px; margin-bottom: 24px; }
.controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; background: var(--bg-elev); border: 1px solid var(--border); border-radius: var(--radius); padding: 12px; margin-bottom: 14px; }
.controls input, .controls select { background: var(--bg); color: var(--text); border: 1px solid var(--border-strong); border-radius: 7px; padding: 8px 10px; font-size: 13px; font-family: var(--font-sans); }
.controls input[type="search"] { flex: 1 1 230px; min-width: 190px; }
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); background: var(--bg-card); }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
thead th { text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); background: var(--bg-elev); padding: 11px 12px; border-bottom: 1px solid var(--border); white-space: nowrap; }
tbody td { padding: 11px 12px; border-bottom: 1px solid rgba(35, 45, 66, 0.7); vertical-align: middle; }
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover { background: var(--bg-hover); }
.server-cell { min-width: 220px; }
.server-name { font-weight: 600; color: var(--text); display: inline-flex; align-items: center; gap: 6px; }
.server-url { font-family: var(--font-mono); font-size: 11px; color: var(--text-dim); display: block; max-width: 270px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.score-pill { display: inline-flex; align-items: center; gap: 6px; font-family: var(--font-mono); font-weight: 700; padding: 3px 8px; border-radius: 6px; font-size: 12.5px; white-space: nowrap; }
.grade-a { background: var(--emerald-bg); color: var(--emerald); border: 1px solid rgba(16,185,129,0.3); }
.grade-b { background: var(--sky-bg); color: var(--sky); border: 1px solid rgba(56,189,248,0.3); }
.grade-c { background: var(--amber-bg); color: var(--amber); border: 1px solid rgba(245,158,11,0.3); }
.grade-f { background: var(--rose-bg); color: var(--rose); border: 1px solid rgba(244,63,94,0.3); }
.grade-na { background: var(--violet-bg); color: var(--violet); border: 1px solid rgba(167,139,250,0.3); }
.badge { display: inline-block; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; white-space: nowrap; }
.badge-emerald { background: var(--emerald-bg); color: var(--emerald); }
.badge-sky { background: var(--sky-bg); color: var(--sky); }
.badge-amber { background: var(--amber-bg); color: var(--amber); }
.badge-rose { background: var(--rose-bg); color: var(--rose); }
.badge-violet { background: var(--violet-bg); color: var(--violet); }
.badge-slate { background: rgba(148,163,184,0.14); color: #cbd5e1; }
.bar-track { height: 7px; border-radius: 999px; background: #1e2638; overflow: hidden; width: 100%; }
.bar-fill { height: 100%; border-radius: 999px; }
.code-box { background: #070a10; border: 1px solid var(--border); border-radius: 8px; padding: 11px 13px; font-family: var(--font-mono); font-size: 12px; color: #dbeafe; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
.submit-banner { margin: 28px 0; background: linear-gradient(135deg, rgba(16,185,129,0.09), rgba(56,189,248,0.08)); border: 1px solid var(--border-strong); border-radius: 12px; padding: 20px 22px; display: grid; grid-template-columns: 1.2fr 1fr; gap: 20px; align-items: center; }
footer.site-footer { border-top: 1px solid var(--border); margin-top: 40px; padding: 24px 0 36px; font-size: 12.5px; color: var(--text-muted); }
.footer-inner { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }
.detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin: 18px 0; }
.kv { display: flex; justify-content: space-between; gap: 12px; padding: 7px 0; border-bottom: 1px solid rgba(35,45,66,0.55); font-size: 13px; }
.kv:last-child { border-bottom: none; }
.finding-card { border-left: 3px solid var(--border-strong); background: var(--bg-elev); padding: 10px 13px; border-radius: 0 8px 8px 0; margin-bottom: 10px; }
.finding-critical { border-left-color: var(--rose); }
.finding-high { border-left-color: #fb7185; }
.finding-medium { border-left-color: var(--amber); }
.finding-low { border-left-color: var(--sky); }
@media (max-width: 1020px) {
  .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .insights-grid, .charts-grid, .submit-banner, .detail-grid { grid-template-columns: 1fr; }
}
@media (max-width: 640px) {
  .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .brand-sub { display: none; }
}
`;

function renderHeader(rootPrefix: string, active: "leaderboard" | "methodology" | "detail"): string {
  return `<header class="site-header">
  <div class="wrap header-inner">
    <a class="brand" href="${rootPrefix}index.html">
      <span class="brand-mark">MV</span>
      <span>MCP Verified</span>
      <span class="brand-sub">Live Executable Benchmarks</span>
    </a>
    <nav class="site-nav">
      <a href="${rootPrefix}index.html" class="${active === "leaderboard" ? "active" : ""}">Leaderboard</a>
      <a href="${rootPrefix}methodology/index.html" class="${active === "methodology" ? "active" : ""}">Methodology</a>
      <a href="${rootPrefix}data/results.json">results.json</a>
      <a href="${rootPrefix}llms.txt">llms.txt</a>
      <a href="${rootPrefix}index.html#submit" class="btn btn-primary">Verify Your MCP</a>
    </nav>
  </div>
</header>`;
}

function renderFooter(rootPrefix: string, report: BenchmarkReport): string {
  return `<footer class="site-footer">
  <div class="wrap footer-inner">
    <div>
      <strong>MCP Verified</strong> — Deterministic MCP Protocol, OAuth 2.1, Context-Bloat &amp; Security Leaderboard (FM-01..08 checks inspired by <a href="${OWASP_AGENTIC_REF}" target="_blank" rel="noopener">OWASP Agentic Top 10</a>).
      <span class="dim">Last live batch: ${esc(report.generatedAt.slice(0, 19).replace("T", " "))} UTC · Measured from ${esc(report.probeLocation.label)}.</span>
    </div>
    <div>
      Built by <a href="https://foundermode.network" target="_blank" rel="noopener">FounderMode</a> ·
      <a href="${rootPrefix}methodology/index.html">Rubric</a> ·
      <a href="${rootPrefix}data/results.json">Open Dataset</a> ·
      <a href="${rootPrefix}llms.txt">llms.txt</a>
    </div>
  </div>
</footer>`;
}

function buildGradeChartSvg(results: VerificationResult[]): string {
  const counts: Record<string, number> = { "A+": 0, A: 0, B: 0, C: 0, D: 0, F: 0 };
  for (const r of results) {
    if (r.score.grade in counts) counts[r.score.grade]++;
  }
  const entries = Object.entries(counts);
  const maxVal = Math.max(1, ...entries.map(([, v]) => v));
  const colors: Record<string, string> = {
    "A+": "#10b981",
    A: "#34d399",
    B: "#38bdf8",
    C: "#f59e0b",
    D: "#fb923c",
    F: "#f43f5e",
  };
  const bars = entries
    .map(([grade, count], idx) => {
      const y = 14 + idx * 30;
      const w = Math.max(4, Math.round((count / maxVal) * 240));
      return `<g transform="translate(0,${y})">
        <text x="0" y="14" fill="#eef2f9" font-family="ui-monospace,monospace" font-size="12" font-weight="700">${grade}</text>
        <rect x="34" y="2" width="240" height="16" rx="4" fill="#1e2638"/>
        <rect x="34" y="2" width="${w}" height="16" rx="4" fill="${colors[grade]}"/>
        <text x="${40 + w}" y="14" fill="#93a1bc" font-family="ui-monospace,monospace" font-size="11.5">${count}</text>
      </g>`;
    })
    .join("");
  return `<svg viewBox="0 0 330 200" width="100%" height="195" role="img" aria-label="Grade distribution chart">${bars}</svg>`;
}

function buildBloatChartSvg(results: VerificationResult[]): string {
  const top = results
    .filter((r) => r.tools.accessible && r.tools.estimatedModelTokens > 0)
    .sort((a, b) => b.tools.estimatedModelTokens - a.tools.estimatedModelTokens)
    .slice(0, 6);
  const maxTok = Math.max(1, ...top.map((r) => r.tools.estimatedModelTokens));

  const bars = top
    .map((r, idx) => {
      const y = 12 + idx * 31;
      const w = Math.max(8, Math.round((r.tools.estimatedModelTokens / maxTok) * 230));
      const label = r.name.length > 22 ? r.name.slice(0, 21) + "…" : r.name;
      const fill = r.tools.estimatedModelTokens > 25000 ? "#f43f5e" : "#f59e0b";
      return `<g transform="translate(0,${y})">
        <text x="0" y="14" fill="#eef2f9" font-size="11.5" font-weight="500">${esc(label)}</text>
        <rect x="165" y="2" width="230" height="16" rx="4" fill="#1e2638"/>
        <rect x="165" y="2" width="${w}" height="16" rx="4" fill="${fill}"/>
        <text x="${171 + w}" y="14" fill="#eef2f9" font-family="ui-monospace,monospace" font-size="11">${formatTokens(r.tools.estimatedModelTokens)} tok</text>
      </g>`;
    })
    .join("");
  return `<svg viewBox="0 0 470 202" width="100%" height="195" role="img" aria-label="Highest model-facing context-window token bloat MCP servers">${bars}</svg>`;
}

function renderIndexPage(report: BenchmarkReport): string {
  const s = report.summary;
  const oauthWorkingTotal = s.oauthWorksCount + s.oauthDetourCount;
  const oauthPct =
    s.oauthRequiredCount > 0 ? Math.round((oauthWorkingTotal / s.oauthRequiredCount) * 100) : 0;
  const topBloat = report.results
    .filter((r) => r.tools.accessible)
    .sort((a, b) => b.tools.estimatedModelTokens - a.tools.estimatedModelTokens)[0];
  const founderMode = report.results.find((r) => r.slug === "foundermode");

  const categoryGroups = Array.from(new Set(report.results.map((r) => r.categoryGroup))).sort();
  const protocols = Object.keys(s.protocolVersions).sort().reverse();

  const jsonLd = {
    "@context": "https://schema.org",
    "@type": "Dataset",
    name: "MCP Verified — Live Executable MCP Server Compatibility, OAuth 2.1, Latency & Security Benchmark",
    description:
      "Deterministic live protocol handshake (2026-07-28 & 2025-11-25), OAuth 2.1 RFC 9728 discovery, model-facing context-window token bloat, fastest-of-3 latency, and FM-01..08 security audit dataset across public MCP servers.",
    url: SITE_URL,
    version: report.schemaVersion,
    dateModified: report.generatedAt,
    creator: {
      "@type": "Organization",
      name: "FounderMode",
      url: "https://foundermode.network",
    },
    license: "https://opensource.org/licenses/MIT",
    distribution: [
      {
        "@type": "DataDownload",
        encodingFormat: "application/json",
        contentUrl: `${SITE_URL}/data/results.json`,
      },
    ],
  };

  const compactRows = report.results.map((r, idx) => ({
    rank: r.status === "static_manifest" ? null : idx + 1,
    slug: r.slug,
    name: r.name,
    vendor: r.vendor,
    categoryGroup: r.categoryGroup,
    url: r.url,
    status: r.status,
    badge: statusBadge(r),
    authBucket: authFilterBucket(r),
    protocol: r.protocolVersion ?? (r.status === "static_manifest" ? "stdio" : "—"),
    fastestMs: r.latency.fastestMs,
    medianMs: r.latency.medianMs,
    tools: r.tools.accessible ? r.tools.toolCount : null,
    modelTokens: r.tools.accessible ? r.tools.estimatedModelTokens : null,
    fullTokens: r.tools.accessible ? r.tools.estimatedFullTokens : null,
    bloatTier: r.tools.bloatTier,
    discoveryStatus: r.oauth.discoveryStatus,
    highCrit: r.securityFindings.filter((f) => f.severity === "critical" || f.severity === "high").length,
    totalFindings: r.securityFindings.length,
    score: r.score.total,
    grade: r.score.grade,
    gradeCls: gradeClass(r.score.grade),
    featured: Boolean(r.featured),
  }));

  const initialRowsHtml = compactRows
    .map((row) => {
      const rankTxt = row.rank !== null ? `#${row.rank}` : "—";
      const tokensTxt =
        row.modelTokens !== null
          ? `<span class="mono">${formatTokens(row.modelTokens)}</span> <span class="dim" style="font-size:11px">(${row.tools}t)</span>`
          : `<span class="dim">—</span>`;
      const latTxt =
        row.fastestMs !== null
          ? `<span class="mono">${row.fastestMs}ms</span>`
          : `<span class="dim">—</span>`;
      const secTxt =
        row.highCrit > 0
          ? `<span class="badge badge-rose">${row.highCrit} High/Crit</span>`
          : row.totalFindings > 0
            ? `<span class="badge badge-amber">${row.totalFindings} Med/Low</span>`
            : `<span class="badge badge-emerald">Clean</span>`;
      const star = row.featured ? `<span title="Featured" style="color:var(--amber)">★</span>` : "";
      return `<tr data-slug="${esc(row.slug)}">
        <td class="mono dim">${rankTxt}</td>
        <td class="server-cell">
          <a class="server-name" href="servers/${esc(row.slug)}/index.html">${star}${esc(row.name)}</a>
          <span class="server-url">${esc(row.url)}</span>
        </td>
        <td><span class="badge badge-slate">${esc(row.categoryGroup)}</span></td>
        <td><span class="badge ${row.badge.cls}">${esc(row.badge.label)}</span></td>
        <td class="mono nowrap">${esc(row.protocol)}</td>
        <td class="nowrap">${tokensTxt}</td>
        <td class="nowrap">${latTxt}</td>
        <td class="nowrap">${secTxt}</td>
        <td class="nowrap"><span class="score-pill ${row.gradeCls}">${row.grade} · ${row.score}</span></td>
      </tr>`;
    })
    .join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>MCP Verified — Live Executable MCP Server Compatibility, OAuth 2.1, Latency &amp; Security Leaderboard</title>
  <meta name="description" content="Deterministically verified benchmark of ${s.totalServers} public MCP servers: 2026-07-28 &amp; 2025-11-25 handshakes, OAuth 2.1 RFC 9728 discovery, model-facing context token bloat, fastest-of-3 latency, and FM-01..08 security checks." />
  <link rel="canonical" href="${SITE_URL}/" />
  <style>${SHARED_CSS}</style>
  <script type="application/ld+json">${JSON.stringify(jsonLd)}</script>
</head>
<body>
${renderHeader("", "leaderboard")}
<main class="wrap">
  <section class="hero">
    <div class="eyebrow">● LIVE DETERMINISTIC PROTOCOL BENCHMARK · ${s.reachableRemote} REACHABLE · MEASURED FROM ${esc(report.probeLocation.label)}</div>
    <h1>Every MCP directory lists URLs.<br/>We actually probe, score &amp; audit them.</h1>
    <p>
      Real MCP <code>2026-07-28</code> &amp; <code>2025-11-25</code> handshakes, 3-state OAuth 2.1 / RFC 9728 discovery,
      model-facing <code>tools/list</code> context-window token bloat (separating <code>outputSchema</code>), fastest-of-3 latency, and FM-01..08 security checks across
      <strong>${s.totalServers} public MCP servers</strong>.
    </p>
  </section>

  <section class="kpi-grid" aria-label="Headline benchmark metrics">
    <div class="kpi">
      <div class="kpi-label">Live Verified</div>
      <div class="kpi-val" style="color:var(--emerald)">${s.reachableRemote}<span class="dim" style="font-size:14px">/${s.remoteProbed}</span></div>
      <div class="kpi-sub">${s.verifiedOpen} open · ${s.verifiedOAuth + s.authBroken + s.verifiedApiKey} auth-gated</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">OAuth Discovery</div>
      <div class="kpi-val" style="color:var(--sky)">${oauthPct}%</div>
      <div class="kpi-sub">${s.oauthWorksCount} direct · ${s.oauthDetourCount} detour · ${s.oauthBrokenCount} broken</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Tools Audited</div>
      <div class="kpi-val">${s.totalToolsInspected.toLocaleString()}</div>
      <div class="kpi-sub">across ${s.toolsInspectedServers} open endpoints</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Model Context</div>
      <div class="kpi-val" style="color:var(--amber)">${s.medianModelContextTokens ? formatTokens(s.medianModelContextTokens) : "—"}</div>
      <div class="kpi-sub">median · max ${s.maxModelContextTokens ? formatTokens(s.maxModelContextTokens) : "—"} tok</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Fastest of 3</div>
      <div class="kpi-val">${s.medianFastestMs ?? "—"}ms</div>
      <div class="kpi-sub">median from ${esc(report.probeLocation.label)}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">FM-01..08 Flags</div>
      <div class="kpi-val" style="color:var(--rose)">${s.securityCriticalFindings + s.securityHighFindings}</div>
      <div class="kpi-sub">${s.securityCriticalFindings} crit · ${s.securityHighFindings} high · ${s.securityMediumFindings} med</div>
    </div>
  </section>

  <section class="insights-grid" aria-label="Key live findings">
    <div class="card">
      <span class="badge badge-rose" style="margin-bottom:8px">MODEL CONTEXT BLOAT</span>
      <h3>${topBloat ? esc(topBloat.name) : "Top Bloater"} loads ~${topBloat ? formatTokens(topBloat.tools.estimatedModelTokens) : "—"} model tokens</h3>
      <p class="muted" style="font-size:13px;margin:0">
        Measured strictly on model-facing schemas (<code>name</code>, <code>description</code>, <code>inputSchema</code> across ${topBloat?.tools.toolCount ?? 0} tools) — excluding <code>outputSchema</code> wire bytes.
        ${topBloat ? `<a href="servers/${esc(topBloat.slug)}/index.html">Inspect audit →</a>` : ""}
      </p>
    </div>
    <div class="card">
      <span class="badge badge-sky" style="margin-bottom:8px">OAUTH 2.1 THREE-STATE AUDIT</span>
      <h3>${s.oauthWorksCount} direct · ${s.oauthDetourCount} detour · ${s.oauthBrokenCount} broken</h3>
      <p class="muted" style="font-size:13px;margin:0">
        Separates strict RFC 9728 <code>WWW-Authenticate</code> discovery from servers that work via well-known fallback detours vs. genuinely broken 404 metadata chains.
      </p>
    </div>
    <div class="card">
      <span class="badge badge-amber" style="margin-bottom:8px">DOGFOODING FOUNDERMODE</span>
      <h3>FounderMode MCP scored ${founderMode ? `${founderMode.score.total}/100 (${founderMode.score.grade})` : "audited"} live</h3>
      <p class="muted" style="font-size:13px;margin:0">
        Benchmarking our own production MCP endpoint in public (${founderMode?.latency.fastestMs ?? "—"}ms fastest-of-3, HTTPS + HSTS) with the exact same deterministic rubric we run on every other server.
        ${founderMode ? `<a href="servers/${esc(founderMode.slug)}/index.html">View trace →</a>` : ""}
      </p>
    </div>
  </section>

  <section class="charts-grid" aria-label="Distribution charts">
    <div class="card">
      <h2>Verification Grade Distribution (${s.remoteProbed} Remote Endpoints)</h2>
      ${buildGradeChartSvg(report.results)}
    </div>
    <div class="card">
      <h2>Highest Model-Facing Context Bloat (excl. <code>outputSchema</code>)</h2>
      ${buildBloatChartSvg(report.results)}
    </div>
  </section>

  <section id="leaderboard" aria-label="Filterable leaderboard">
    <div class="controls">
      <input id="q" type="search" placeholder="Search servers by name, vendor, or URL..." aria-label="Search servers" />
      <select id="cat" aria-label="Filter by category group">
        <option value="">All Category Groups</option>
        ${categoryGroups.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("")}
      </select>
      <select id="auth" aria-label="Filter by auth type">
        <option value="">All Auth / Modes</option>
        <option value="open">Open (Tools Audited)</option>
        <option value="oauth-works">OAuth 2.1 (Works ✓)</option>
        <option value="oauth-detour">OAuth 2.1 (Works w/ Detour)</option>
        <option value="oauth-broken">OAuth 2.1 (Broken)</option>
        <option value="api-key">API Key / Bearer</option>
        <option value="payment-required">Payment Required (402)</option>
        <option value="stdio-static">Stdio (Static Manifest)</option>
        <option value="unreachable">Unreachable / Error</option>
      </select>
      <select id="proto" aria-label="Filter by protocol version">
        <option value="">All Protocols</option>
        ${protocols.map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join("")}
      </select>
      <select id="bloat" aria-label="Filter by model token bloat">
        <option value="">All Bloat Tiers</option>
        <option value="lean">Lean (&lt;1.5k tok)</option>
        <option value="moderate">Moderate (1.5k–5k)</option>
        <option value="heavy">Heavy (5k–15k)</option>
        <option value="bloated">Bloated (&gt;15k tok)</option>
      </select>
      <select id="sort" aria-label="Sort results">
        <option value="score-desc">Sort: Score (High → Low)</option>
        <option value="score-asc">Sort: Score (Low → High)</option>
        <option value="latency-asc">Sort: Fastest of 3</option>
        <option value="tokens-desc">Sort: Highest Model Tokens</option>
        <option value="tokens-asc">Sort: Leanest Model Tokens</option>
        <option value="sec-desc">Sort: Most FM-01..08 Flags</option>
      </select>
    </div>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;font-size:12.5px" class="muted">
      <span id="count-label">Showing ${compactRows.length} of ${compactRows.length} servers</span>
      <span>Latency = fastest of 3 samples from ${esc(report.probeLocation.label)} · Tokens = model-facing schema</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>MCP Server</th>
            <th>Category Group</th>
            <th>Auth / Status</th>
            <th>Protocol</th>
            <th>Model Tokens</th>
            <th>Fastest (3)</th>
            <th>FM Checks</th>
            <th>Score</th>
          </tr>
        </thead>
        <tbody id="tbody">
          ${initialRowsHtml}
        </tbody>
      </table>
    </div>
  </section>

  <section id="submit" class="submit-banner" aria-label="Submit or re-verify MCP server">
    <div>
      <span class="badge badge-emerald" style="margin-bottom:8px">OPEN VERIFICATION CLI</span>
      <h2 style="margin:0 0 6px;font-size:20px">Submit or Re-Verify Your MCP Server</h2>
      <p class="muted" style="font-size:13.5px;margin:0">
        Run <code>@foundermode/mcp-verify</code> locally against your own endpoint before shipping — zero opaque scoring, zero untrusted code execution.
      </p>
    </div>
    <div>
      <div style="display:flex;gap:8px;margin-bottom:8px">
        <input id="custom-url" type="url" value="https://api.foundermode.network/mcp" placeholder="https://your-mcp-server.com/mcp" style="flex:1;background:#070a10;color:var(--text);border:1px solid var(--border-strong);border-radius:7px;padding:8px 10px;font-family:var(--font-mono);font-size:12px" />
        <button id="copy-cmd" class="btn btn-primary" type="button">Copy CLI</button>
      </div>
      <div id="cli-preview" class="code-box">npx @foundermode/mcp-verify verify-url https://api.foundermode.network/mcp</div>
    </div>
  </section>
</main>
${renderFooter("", report)}
<script>
(function(){
  const DATA = ${JSON.stringify(compactRows).replace(/</g, "\\u003c")};
  const qEl = document.getElementById('q');
  const catEl = document.getElementById('cat');
  const authEl = document.getElementById('auth');
  const protoEl = document.getElementById('proto');
  const bloatEl = document.getElementById('bloat');
  const sortEl = document.getElementById('sort');
  const tbody = document.getElementById('tbody');
  const countLabel = document.getElementById('count-label');

  function escHtml(s){ return String(s||'').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
  function fmtTok(n){ return n >= 1000 ? (n/1000).toFixed(1) + 'k' : String(n); }

  function render(){
    const q = qEl.value.trim().toLowerCase();
    const cat = catEl.value;
    const auth = authEl.value;
    const proto = protoEl.value;
    const bloat = bloatEl.value;
    const sort = sortEl.value;

    let rows = DATA.filter(r => {
      if (q && !(r.name.toLowerCase().includes(q) || r.vendor.toLowerCase().includes(q) || r.url.toLowerCase().includes(q) || r.categoryGroup.toLowerCase().includes(q))) return false;
      if (cat && r.categoryGroup !== cat) return false;
      if (auth && r.authBucket !== auth) return false;
      if (proto && r.protocol !== proto) return false;
      if (bloat && r.bloatTier !== bloat) return false;
      return true;
    });

    rows.sort((a,b) => {
      if (sort === 'score-desc') return b.score - a.score || (a.fastestMs ?? 9e9) - (b.fastestMs ?? 9e9);
      if (sort === 'score-asc') return a.score - b.score || b.highCrit - a.highCrit;
      if (sort === 'latency-asc') return (a.fastestMs ?? 9e9) - (b.fastestMs ?? 9e9);
      if (sort === 'tokens-desc') return (b.modelTokens ?? -1) - (a.modelTokens ?? -1);
      if (sort === 'tokens-asc') return (a.modelTokens ?? 9e9) - (b.modelTokens ?? 9e9);
      if (sort === 'sec-desc') return b.highCrit - a.highCrit || b.totalFindings - a.totalFindings;
      return 0;
    });

    countLabel.textContent = 'Showing ' + rows.length + ' of ' + DATA.length + ' servers';
    tbody.innerHTML = rows.map(r => {
      const rankTxt = r.rank !== null ? '#' + r.rank : '—';
      const tokTxt = r.modelTokens !== null ? '<span class="mono">' + fmtTok(r.modelTokens) + '</span> <span class="dim" style="font-size:11px">(' + r.tools + 't)</span>' : '<span class="dim">—</span>';
      const latTxt = r.fastestMs !== null ? '<span class="mono">' + r.fastestMs + 'ms</span>' : '<span class="dim">—</span>';
      const secTxt = r.highCrit > 0 ? '<span class="badge badge-rose">' + r.highCrit + ' High/Crit</span>' : (r.totalFindings > 0 ? '<span class="badge badge-amber">' + r.totalFindings + ' Med/Low</span>' : '<span class="badge badge-emerald">Clean</span>');
      const star = r.featured ? '<span style="color:var(--amber)">★</span>' : '';
      return '<tr>' +
        '<td class="mono dim">' + rankTxt + '</td>' +
        '<td class="server-cell"><a class="server-name" href="servers/' + escHtml(r.slug) + '/index.html">' + star + escHtml(r.name) + '</a><span class="server-url">' + escHtml(r.url) + '</span></td>' +
        '<td><span class="badge badge-slate">' + escHtml(r.categoryGroup) + '</span></td>' +
        '<td><span class="badge ' + r.badge.cls + '">' + escHtml(r.badge.label) + '</span></td>' +
        '<td class="mono nowrap">' + escHtml(r.protocol) + '</td>' +
        '<td class="nowrap">' + tokTxt + '</td>' +
        '<td class="nowrap">' + latTxt + '</td>' +
        '<td class="nowrap">' + secTxt + '</td>' +
        '<td class="nowrap"><span class="score-pill ' + r.gradeCls + '">' + escHtml(r.grade) + ' · ' + r.score + '</span></td>' +
      '</tr>';
    }).join('');
  }

  [qEl, catEl, authEl, protoEl, bloatEl, sortEl].forEach(el => el.addEventListener('input', render));

  const urlInput = document.getElementById('custom-url');
  const cliPreview = document.getElementById('cli-preview');
  const copyBtn = document.getElementById('copy-cmd');
  urlInput.addEventListener('input', () => {
    const val = urlInput.value.trim() || 'https://your-mcp-server.com/mcp';
    cliPreview.textContent = 'npx @foundermode/mcp-verify verify-url ' + val;
  });
  copyBtn.addEventListener('click', () => {
    navigator.clipboard?.writeText(cliPreview.textContent);
    copyBtn.textContent = 'Copied!';
    setTimeout(() => copyBtn.textContent = 'Copy CLI', 1500);
  });
})();
</script>
</body>
</html>`;
}

function renderFindingHtml(f: SecurityFinding): string {
  const badgeCls =
    f.severity === "critical" || f.severity === "high"
      ? "badge-rose"
      : f.severity === "medium"
        ? "badge-amber"
        : "badge-sky";
  const toolsList =
    f.affectedTools && f.affectedTools.length > 0
      ? `<div class="mono dim" style="font-size:11.5px;margin-top:4px">Affected tools: ${esc(f.affectedTools.join(", "))}</div>`
      : "";
  return `<div class="finding-card finding-${esc(f.severity)}">
    <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;flex-wrap:wrap">
      <span class="badge ${badgeCls}">${esc(f.severity.toUpperCase())}</span>
      <span class="mono" style="font-size:12px;font-weight:700">${esc(f.ruleId)}</span>
      <strong style="font-size:13.5px">${esc(f.title)}</strong>
      <a href="${esc(f.referenceUrl)}" target="_blank" rel="noopener" style="font-size:11px;margin-left:auto">Reference ↗</a>
    </div>
    <div class="muted" style="font-size:13px">${esc(f.detail)}</div>
    ${toolsList}
  </div>`;
}

function renderServerDetailPage(r: VerificationResult, report: BenchmarkReport): string {
  const badge = statusBadge(r);
  const gCls = gradeClass(r.score.grade);

  const jsonLd = {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: `${r.name} MCP Server`,
    applicationCategory: r.categoryGroup,
    url: r.websiteUrl ?? r.url,
    description: r.description,
    dateModified: r.verifiedAt,
    review: {
      "@type": "Review",
      reviewRating: {
        "@type": "Rating",
        ratingValue: r.score.total,
        bestRating: 100,
        worstRating: 0,
      },
      author: { "@type": "Organization", name: "MCP Verified by FounderMode" },
    },
  };

  const rubricRows = r.score.categories
    .map((c) => {
      const pct = c.max > 0 ? Math.round((c.score / c.max) * 100) : 0;
      const color = pct >= 80 ? "#10b981" : pct >= 55 ? "#38bdf8" : pct >= 35 ? "#f59e0b" : "#f43f5e";
      return `<div style="margin-bottom:12px">
        <div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px">
          <strong>${esc(c.label)}</strong>
          <span class="mono">${c.score} / ${c.max}</span>
        </div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color}"></div></div>
        <div class="dim" style="font-size:11.5px;margin-top:3px">${esc(c.notes)}</div>
      </div>`;
    })
    .join("");

  const oauthSection = r.oauth.required
    ? `<div class="card">
        <h2>OAuth 2.1 &amp; RFC 9728 Discovery Trace</h2>
        <div class="kv"><span class="muted">Discovery Status</span><span class="badge ${r.oauth.discoveryStatus === "works" ? "badge-emerald" : r.oauth.discoveryStatus === "works_with_detour" ? "badge-amber" : "badge-rose"}">${esc(r.oauth.discoveryStatus)}</span></div>
        <div class="kv"><span class="muted">Strict RFC 9728 Header</span><span class="badge ${r.oauth.rfc9728Compliant ? "badge-emerald" : "badge-amber"}">${r.oauth.rfc9728Compliant ? "PASS" : "DETOUR / FAIL"}</span></div>
        <div class="kv"><span class="muted">WWW-Authenticate Scheme</span><span class="mono">${esc(r.oauth.wwwAuthenticate?.scheme ?? "Omitted")}</span></div>
        <div class="kv"><span class="muted">Header resource_metadata URL</span><span class="mono" style="font-size:11.5px;word-break:break-all">${esc(r.oauth.wwwAuthenticate?.resourceMetadataUrl ?? "Omitted")}</span></div>
        <div class="kv"><span class="muted">Protected Resource Metadata (PRM)</span><span class="badge ${r.oauth.prmValid ? "badge-emerald" : "badge-rose"}">${r.oauth.prmValid ? "Valid" : "Missing"}</span></div>
        <div class="kv"><span class="muted">PRM Resource Match</span><span class="mono" style="font-size:11.5px">${esc(r.oauth.prmResource ?? "—")} (${r.oauth.prmResourceMatchesEndpoint ? "Matches" : "Alias / Mismatch"})</span></div>
        <div class="kv"><span class="muted">Auth Server Metadata (RFC 8414)</span><span class="badge ${r.oauth.asmValid ? "badge-emerald" : "badge-rose"}">${r.oauth.asmValid ? "Valid" : "Unreachable"}</span></div>
        <div class="kv"><span class="muted">PKCE S256 Advertised</span><span class="badge ${r.oauth.hasPkceS256 ? "badge-emerald" : "badge-amber"}">${r.oauth.hasPkceS256 ? "Yes" : "No"}</span></div>
        <div class="kv"><span class="muted">Client Registration</span><span class="mono">${r.oauth.hasDynamicClientRegistration ? "DCR ✓" : "No DCR"}${r.oauth.hasClientIdMetadataSupport ? " · CIMD ✓" : ""}</span></div>
        ${
          r.oauth.issues.length > 0
            ? `<div style="margin-top:12px"><strong style="font-size:12.5px">Discovery Notes</strong><ul style="margin:6px 0 0 18px;font-size:12.5px;color:var(--text-muted)">${r.oauth.issues.map((i) => `<li>${esc(i)}</li>`).join("")}</ul></div>`
            : ""
        }
      </div>`
    : "";

  const toolsSection = r.tools.accessible
    ? `<section class="card" style="margin-top:16px">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:12px">
          <h2 style="margin:0">Tools &amp; Context-Window Token Audit (${r.tools.toolCount} tools)</h2>
          <div class="mono" style="font-size:12.5px">
            <strong>Model: ~${r.tools.estimatedModelTokens.toLocaleString()} tok</strong> (${(r.tools.modelSchemaBytes / 1024).toFixed(1)} KB) ·
            Full wire: ~${r.tools.estimatedFullTokens.toLocaleString()} tok (${(r.tools.totalSchemaBytes / 1024).toFixed(1)} KB${r.tools.outputSchemaBytes > 0 ? `, ${(r.tools.outputSchemaBytes / 1024).toFixed(1)} KB outputSchema` : ""}) ·
            <span class="badge ${r.tools.bloatTier === "lean" ? "badge-emerald" : r.tools.bloatTier === "moderate" ? "badge-sky" : r.tools.bloatTier === "heavy" ? "badge-amber" : "badge-rose"}">${r.tools.bloatTier.toUpperCase()}</span>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Tool Name</th>
                <th>Model Tokens</th>
                <th>Full Payload Tokens</th>
                <th>JSON Schema</th>
                <th>Param Docs</th>
                <th>Annotations</th>
                <th>Flags</th>
              </tr>
            </thead>
            <tbody>
              ${r.tools.tools
                .slice(0, 120)
                .map((t) => {
                  const annBadges: string[] = [];
                  if (t.readOnlyHint === true) annBadges.push(`<span class="badge badge-emerald">readOnly</span>`);
                  if (t.destructiveHint === true) annBadges.push(`<span class="badge badge-rose">destructive</span>`);
                  if (t.hasIdempotentHint) annBadges.push(`<span class="badge badge-sky">idempotent</span>`);
                  if (annBadges.length === 0) annBadges.push(`<span class="dim">none</span>`);
                  const docPct =
                    t.propertyCount > 0
                      ? `${Math.round((t.documentedPropertyCount / t.propertyCount) * 100)}% (${t.documentedPropertyCount}/${t.propertyCount})`
                      : "—";
                  return `<tr>
                    <td class="mono" style="font-weight:600">${esc(t.name)}</td>
                    <td class="mono nowrap">${t.estimatedModelTokens.toLocaleString()}</td>
                    <td class="mono dim nowrap">${t.estimatedFullTokens.toLocaleString()}${t.hasOutputSchema ? " *" : ""}</td>
                    <td><span class="badge ${t.schemaValid ? "badge-emerald" : "badge-rose"}">${t.schemaValid ? "Valid" : "Invalid"}</span></td>
                    <td class="mono dim nowrap">${docPct}</td>
                    <td>${annBadges.join(" ")}</td>
                    <td>${t.riskFlags.length > 0 ? t.riskFlags.map((fl) => `<span class="badge badge-amber">${esc(fl)}</span>`).join(" ") : `<span class="dim">None</span>`}</td>
                  </tr>`;
                })
                .join("")}
            </tbody>
          </table>
        </div>
        ${r.tools.toolsWithOutputSchemaCount > 0 ? `<div class="dim" style="font-size:11.5px;margin-top:8px">* Includes <code>outputSchema</code> bytes in full payload; only model-facing tokens (name, description, inputSchema) affect Context Efficiency score.</div>` : ""}
      </section>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${esc(r.name)} MCP Audit (${r.score.grade} · ${r.score.total}/100) — MCP Verified</title>
  <meta name="description" content="Live deterministic MCP verification report for ${esc(r.name)} (${esc(r.url)}): Score ${r.score.total}/100, status ${esc(r.status)}, fastest of 3: ${r.latency.fastestMs ?? "n/a"}ms." />
  <link rel="canonical" href="${SITE_URL}/servers/${esc(r.slug)}/" />
  <style>${SHARED_CSS}</style>
  <script type="application/ld+json">${JSON.stringify(jsonLd)}</script>
</head>
<body>
${renderHeader("../../", "detail")}
<main class="wrap" style="padding-top:24px">
  <div style="font-size:13px;margin-bottom:12px"><a href="../../index.html">← Back to Leaderboard</a> <span class="dim">/ ${esc(r.categoryGroup)}</span></div>

  <div class="card" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:16px">
    <div>
      <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:6px">
        <h1 style="margin:0;font-size:26px;letter-spacing:-0.02em">${esc(r.name)}</h1>
        <span class="badge ${badge.cls}">${esc(badge.label)}</span>
        <span class="badge badge-slate">${esc(r.categoryGroup)}</span>
      </div>
      <div class="mono muted" style="font-size:12.5px;word-break:break-all">${esc(r.url)}</div>
      <p class="muted" style="margin:8px 0 0;max-width:720px;font-size:13.5px">${esc(r.description)}</p>
    </div>
    <div style="text-align:right">
      <div class="score-pill ${gCls}" style="font-size:24px;padding:10px 16px">${r.score.grade} · ${r.score.total}/100</div>
      <div class="dim" style="font-size:11.5px;margin-top:6px">Rubric mode: <span class="mono">${esc(r.score.mode)}</span></div>
    </div>
  </div>

  <div class="detail-grid">
    <div class="card">
      <h2>Transparent Score Breakdown</h2>
      ${rubricRows}
    </div>
    <div class="card">
      <h2>Protocol, Latency &amp; Transport Telemetry</h2>
      <div class="kv"><span class="muted">Vendor / Maintainer</span><span>${esc(r.vendor)}</span></div>
      <div class="kv"><span class="muted">Handshake Mode</span><span class="mono">${esc(r.handshakeMode)}</span></div>
      <div class="kv"><span class="muted">Protocol Version</span><span class="mono">${esc(r.protocolVersion ?? "—")}</span></div>
      <div class="kv"><span class="muted">HTTP Status</span><span class="mono">${r.httpStatus ?? "—"}</span></div>
      <div class="kv"><span class="muted">Fastest / Median (${r.latency.sampleCount} samples)</span><span class="mono">${r.latency.fastestMs !== null ? `${r.latency.fastestMs}ms / ${r.latency.medianMs ?? r.latency.fastestMs}ms` : "—"}</span></div>
      <div class="kv"><span class="muted">Measured From</span><span class="mono">${esc(report.probeLocation.label)}</span></div>
      <div class="kv"><span class="muted">HTTPS / HSTS / nosniff</span><span class="mono">${r.securityHeaders.https ? "HTTPS ✓" : "HTTP ✗"} · ${r.securityHeaders.hsts ? "HSTS ✓" : "No HSTS"} · ${r.securityHeaders.xContentTypeOptions ? "nosniff ✓" : "No nosniff"}</span></div>
      <div class="kv"><span class="muted">Capabilities</span><span class="mono">${r.capabilities.length > 0 ? esc(r.capabilities.join(", ")) : "—"}</span></div>
      ${r.error ? `<div class="kv"><span class="muted">Probe Error</span><span class="mono" style="color:var(--rose);font-size:11.5px">${esc(r.error)}</span></div>` : ""}
    </div>
  </div>

  ${oauthSection ? `<div style="margin-top:16px">${oauthSection}</div>` : ""}

  <section class="card" style="margin-top:16px">
    <h2>Security Hygiene Findings — FM-01..08 (${r.securityFindings.length})</h2>
    ${
      r.securityFindings.length > 0
        ? r.securityFindings.map(renderFindingHtml).join("")
        : `<p class="muted" style="margin:0;font-size:13.5px">✓ Zero FM-01..08 security or transport findings detected during this deterministic probe.</p>`
    }
  </section>

  ${toolsSection}

  <section class="card" style="margin-top:16px">
    <h2>Reproduce This Audit Locally</h2>
    <div class="code-box">npx @foundermode/mcp-verify verify-url ${esc(r.url)}</div>
  </section>
</main>
${renderFooter("../../", report)}
</body>
</html>`;
}

function renderMethodologyPage(report: BenchmarkReport): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Methodology &amp; Scoring Rubric — MCP Verified</title>
  <meta name="description" content="Transparent deterministic 0-100 scoring rubric, MCP 2026-07-28 &amp; 2025-11-25 probing, 3-state OAuth discovery, model-facing token measurement, and FM-01..08 security checks." />
  <link rel="canonical" href="${SITE_URL}/methodology/" />
  <style>${SHARED_CSS}</style>
</head>
<body>
${renderHeader("../", "methodology")}
<main class="wrap" style="padding-top:28px;max-width:940px">
  <h1 style="margin:0 0 10px;font-size:32px;letter-spacing:-0.03em">Methodology &amp; Transparent Scoring Rubric</h1>
  <p class="muted" style="font-size:15px">
    Every score on MCP Verified is computed deterministically by <code>@foundermode/mcp-verify</code> from live HTTP protocol probes measured from <strong>${esc(report.probeLocation.label)}</strong>.
  </p>

  <div class="card" style="margin:20px 0">
    <h2>1. Protocol, Latency &amp; Token Measurement Rules</h2>
    <ul class="muted" style="font-size:13.5px;margin:0;padding-left:20px">
      <li><strong>Protocol Negotiation:</strong> Probes modern stateless <code>2026-07-28</code> (<code>server/discover</code>) first, then falls back cleanly to stateful <code>initialize</code> offering <code>2025-11-25</code>, recording the exact version each server negotiates.</li>
      <li><strong>Dual Token Metrics:</strong> Reports BOTH <em>model-facing tokens</em> (<code>name</code>, <code>title</code>, <code>description</code>, <code>inputSchema</code>) and <em>full wire payload tokens</em> (including <code>outputSchema</code>). Context Efficiency is scored strictly on model-facing tokens using a BPE-calibrated estimator (~3.6–4.0 chars/token on JSON schemas).</li>
      <li><strong>Honest Single-Run Latency:</strong> Reports <em>fastest of 3</em> and <em>median of 3</em> samples per run alongside the runner's exact network location (${esc(report.probeLocation.label)}). Multi-day p50/p95 percentiles are reserved for longitudinal history.</li>
      <li><strong>3-State OAuth 2.1 Discovery:</strong> Distinguishes <code>works</code> (strict RFC 9728 header + matching PRM + ASM + PKCE S256), <code>works_with_detour</code> (valid PRM/ASM discovered via well-known fallback), and <code>broken</code> (404 header pointer or unreachable metadata).</li>
      <li><strong>Zero Untrusted Code Execution:</strong> Never executes <code>npx</code> or <code>uvx</code> on third-party stdio packages.</li>
    </ul>
  </div>

  <div class="detail-grid">
    <div class="card">
      <h2>2A. Open Server Rubric (100 pts)</h2>
      <div class="kv"><span>Protocol &amp; Handshake</span><strong class="mono">25 pts</strong></div>
      <div class="kv"><span>JSON Schema &amp; Safety Annotations</span><strong class="mono">25 pts</strong></div>
      <div class="kv"><span>Context Efficiency (Model Tokens)</span><strong class="mono">20 pts</strong></div>
      <div class="kv"><span>Latency (Fastest / Median of 3)</span><strong class="mono">15 pts</strong></div>
      <div class="kv"><span>Security Hygiene (FM-01..08)</span><strong class="mono">15 pts</strong></div>
    </div>
    <div class="card">
      <h2>2B. Auth-Gated Server Rubric (100 pts)</h2>
      <div class="kv"><span>OAuth 2.1, RFC 9728 &amp; PKCE S256</span><strong class="mono">45 pts</strong></div>
      <div class="kv"><span>Transport &amp; Security Headers</span><strong class="mono">25 pts</strong></div>
      <div class="kv"><span>Latency (Fastest / Median of 3)</span><strong class="mono">15 pts</strong></div>
      <div class="kv"><span>Security Hygiene (FM-01..08)</span><strong class="mono">15 pts</strong></div>
    </div>
  </div>

  <div class="card" style="margin:18px 0">
    <h2>3. FounderMode Security Checks (FM-01..08)</h2>
    <p class="muted" style="font-size:13px;margin:0 0 12px">
      <code>FM-01</code> through <code>FM-08</code> are FounderMode's own deterministic check identifiers, inspired by the <a href="${OWASP_AGENTIC_REF}" target="_blank" rel="noopener">OWASP Top 10 for Agentic Applications</a> and the MCP Authorization Specification.
    </p>
    <div class="kv"><span class="mono">FM-01 (Critical)</span><span class="muted">Prompt injection / tool poisoning directives &amp; invisible Unicode in tool metadata</span></div>
    <div class="kv"><span class="mono">FM-02 (High)</span><span class="muted">Destructive or high-impact tools lacking <code>destructiveHint</code> / <code>readOnlyHint</code></span></div>
    <div class="kv"><span class="mono">FM-03 (High)</span><span class="muted">Overly broad arbitrary shell, code, or raw SQL execution surface</span></div>
    <div class="kv"><span class="mono">FM-04 (Medium)</span><span class="muted">Missing/vague tool descriptions (&lt;15 chars) or &lt;50% documented parameters</span></div>
    <div class="kv"><span class="mono">FM-05 (Med/High)</span><span class="muted">Excessive model-facing context bloat (&gt;40 tools or &gt;12,000 model tokens)</span></div>
    <div class="kv"><span class="mono">FM-06 (Medium)</span><span class="muted">Unauthenticated state-mutating tools exposed publicly</span></div>
    <div class="kv"><span class="mono">FM-07 (Low/High)</span><span class="muted">OAuth 2.1 discovery broken (High) or requires well-known fallback detour (Low)</span></div>
    <div class="kv"><span class="mono">FM-08 (Crit/Low)</span><span class="muted">Unencrypted HTTP transport (Critical), missing HSTS (Low), or pre-2025-03-26 protocol (Low)</span></div>
  </div>
</main>
${renderFooter("../", report)}
</body>
</html>`;
}

function buildLlmsTxt(report: BenchmarkReport): string {
  const s = report.summary;
  const top15 = report.results
    .filter((r) => r.status !== "static_manifest")
    .slice(0, 15)
    .map(
      (r, i) =>
        `${i + 1}. ${r.name} (${r.url}) — Score ${r.score.total}/100 (${r.score.grade}), ${r.status}, fastest=${r.latency.fastestMs ?? "n/a"}ms${r.tools.accessible ? `, ${r.tools.toolCount} tools / ~${r.tools.estimatedModelTokens} model tok (~${r.tools.estimatedFullTokens} full)` : ""}`,
    )
    .join("\n");

  const worstBloat = report.results
    .filter((r) => r.tools.accessible)
    .sort((a, b) => b.tools.estimatedModelTokens - a.tools.estimatedModelTokens)
    .slice(0, 8)
    .map(
      (r) =>
        `- ${r.name} (${r.url}): ~${r.tools.estimatedModelTokens.toLocaleString()} model tokens (~${r.tools.estimatedFullTokens.toLocaleString()} full payload) across ${r.tools.toolCount} tools`,
    )
    .join("\n");

  return `# MCP Verified — Live Executable MCP Server Leaderboard

> Deterministic live benchmark dataset built by FounderMode (${SITE_URL}).
> Package: @foundermode/mcp-verify v${report.harnessVersion}
> Last verified batch: ${report.generatedAt} (measured from ${report.probeLocation.label})

## Dataset Summary
- Total MCP servers indexed: ${s.totalServers} (${s.remoteProbed} live remote HTTP/SSE + ${s.staticManifestCount} static stdio manifests)
- Reachable & verified remote servers: ${s.reachableRemote} (${s.verifiedOpen} open with tools/list inspected, ${s.verifiedOAuth} OAuth 2.1, ${s.authBroken} broken OAuth, ${s.verifiedApiKey} API key)
- OAuth 2.1 3-state discovery: ${s.oauthWorksCount} works directly, ${s.oauthDetourCount} works with well-known detour, ${s.oauthBrokenCount} broken
- Total tools inspected: ${s.totalToolsInspected} across ${s.toolsInspectedServers} open servers
- Model-facing context tokens (name, description, inputSchema): median ~${s.medianModelContextTokens ?? "n/a"} tokens (max ~${s.maxModelContextTokens ?? "n/a"})
- Full tools/list wire payload (incl. outputSchema): median ~${s.medianFullPayloadTokens ?? "n/a"} tokens (max ~${s.maxFullPayloadTokens ?? "n/a"})
- Median fastest-of-3 latency from ${report.probeLocation.label}: ${s.medianFastestMs ?? "n/a"}ms
- FM-01..08 security findings (inspired by OWASP Agentic Top 10): ${s.securityCriticalFindings} critical, ${s.securityHighFindings} high, ${s.securityMediumFindings} medium, ${s.securityLowFindings} low

## Top 15 Live Verified Remote MCP Servers
${top15}

## Highest Model-Facing Context-Window Token Bloat
${worstBloat}

## Key URLs
- Leaderboard: ${SITE_URL}/
- Methodology: ${SITE_URL}/methodology/
- Raw Deterministic JSON Dataset: ${SITE_URL}/data/results.json
`;
}

function main() {
  const root = process.cwd();
  const resultsPath = join(root, "data", "results.json");
  const distDir = join(root, "dist");
  const report = JSON.parse(readFileSync(resultsPath, "utf8")) as BenchmarkReport;

  mkdirSync(join(distDir, "data"), { recursive: true });
  mkdirSync(join(distDir, "methodology"), { recursive: true });
  mkdirSync(join(distDir, "servers"), { recursive: true });

  copyFileSync(resultsPath, join(distDir, "data", "results.json"));
  writeFileSync(join(distDir, "index.html"), renderIndexPage(report), "utf8");
  writeFileSync(join(distDir, "methodology", "index.html"), renderMethodologyPage(report), "utf8");

  for (const r of report.results) {
    const dir = join(distDir, "servers", r.slug);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "index.html"), renderServerDetailPage(r, report), "utf8");
  }

  writeFileSync(join(distDir, "llms.txt"), buildLlmsTxt(report), "utf8");
  writeFileSync(
    join(distDir, "_headers"),
    `/data/results.json
  Access-Control-Allow-Origin: *
  Cache-Control: public, max-age=300, stale-while-revalidate=3600
  Content-Type: application/json; charset=utf-8

/llms.txt
  Access-Control-Allow-Origin: *
  Cache-Control: public, max-age=300, stale-while-revalidate=3600
  Content-Type: text/plain; charset=utf-8
`,
    "utf8",
  );
  writeFileSync(
    join(distDir, "robots.txt"),
    `User-agent: *\nAllow: /\nSitemap: ${SITE_URL}/sitemap.xml\n`,
    "utf8",
  );

  const sitemapUrls = [
    `${SITE_URL}/`,
    `${SITE_URL}/methodology/`,
    `${SITE_URL}/llms.txt`,
    `${SITE_URL}/data/results.json`,
    ...report.results.map((r) => `${SITE_URL}/servers/${r.slug}/`),
  ];
  const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${sitemapUrls.map((u) => `  <url><loc>${esc(u)}</loc><lastmod>${report.generatedAt.slice(0, 10)}</lastmod></url>`).join("\n")}
</urlset>\n`;
  writeFileSync(join(distDir, "sitemap.xml"), sitemapXml, "utf8");

  console.log(
    `Built static GEO-optimized leaderboard site in ${distDir}: 1 index + 1 methodology + ${report.results.length} server audit pages + llms.txt + sitemap.xml + data/results.json`,
  );
}

main();
