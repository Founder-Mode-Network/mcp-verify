import { sanitizePlainText, sanitizeToolName } from "./analyzer.ts";
import type {
  BillItem,
  CheckResponse,
  CheckUiState,
  DownReason,
  IndexRow,
  ScorePart,
  ServerDetailFile,
  SignInStep,
  UiFinding,
  UiState,
} from "./contract.ts";
import type {
  CorpusServer,
  ProbeLocation,
  SecurityFinding,
  ToolAuditSummary,
  VerificationResult,
} from "./types.ts";

export const GROUPS = [
  ["ai", "AI and agents", "AI & Agents"],
  ["work", "Productivity", "Productivity & Collab"],
  ["docs", "Docs and search", "Docs, Search & RAG"],
  ["dev", "Developer tools", "Developer Tools"],
  ["money", "Finance and shops", "Finance & Commerce"],
  ["sales", "Marketing", "CRM & Marketing"],
  ["design", "Design and media", "Design & Media"],
  ["sec", "Security", "Security"],
  ["data", "Data", "Database & Data"],
  ["see", "Analytics", "Observability & Analytics"],
  ["cloud", "Cloud", "Cloud & DevOps"],
  ["other", "Other", "Other & Vertical"],
] as const;

export const FOUND = {
  text: ["FM-01", "Hidden orders", false],
  http: ["FM-08", "No HTTPS", false],
  mark: ["FM-02", "Unmarked delete", false],
  exec: ["FM-03", "Runs commands", false],
  write: ["FM-06", "May write", false],
  auth: ["FM-07", "Sign-in fails", false],
  long: ["FM-05", "Long tool list", false],
  vague: ["FM-04", "Unclear tools", false],
  way: ["FM-07", "Sign-in detour", true],
  old: ["FM-08", "Old version", true],
  hsts: ["FM-08", "Missing header", true],
} as const;

export type FoundKey = keyof typeof FOUND;
const KEYS = Object.keys(FOUND) as FoundKey[];
const COST: Record<SecurityFinding["severity"], number> = {
  critical: 10,
  high: 6,
  medium: 3,
  low: 1,
};

export const SCORED_STATES: readonly UiState[] = ["open", "ok", "detour", "no", "key"];

export function placeLabel(loc?: ProbeLocation | null): string {
  if (!loc) return "one place";
  if (loc.country === "BE") return "Belgium";
  if (loc.country === "US") return "the United States";
  return loc.label || "one place";
}

export function groupOf(r: Pick<VerificationResult, "categoryGroup">): string {
  const match = GROUPS.find((g) => g[2] === r.categoryGroup);
  return (match ?? GROUPS[GROUPS.length - 1])[0];
}

export function findingKind(f: SecurityFinding): FoundKey {
  const n = f.ruleId.slice(-2);
  if (n === "08") {
    if (/HTTP Transport/.test(f.title)) return "http";
    if (/Legacy/.test(f.title)) return "old";
    return "hsts";
  }
  switch (n) {
    case "01":
      return "text";
    case "02":
      return "mark";
    case "03":
      return "exec";
    case "04":
      return "vague";
    case "05":
      return "long";
    case "06":
      return "write";
    case "07":
      return f.severity === "low" ? "way" : "auth";
    default:
      return "hsts";
  }
}

export function foundItems(r: VerificationResult): Array<{
  k: FoundKey;
  pts: number;
  tools: string[];
  detail: string;
}> {
  return r.securityFindings
    .map((f) => ({
      k: findingKind(f),
      pts: COST[f.severity],
      tools: (f.affectedTools ?? []).map(sanitizeToolName),
      detail: sanitizePlainText(f.detail, 240),
    }))
    .sort((a, b) => KEYS.indexOf(a.k) - KEYS.indexOf(b.k));
}

export function uiState(r: VerificationResult): UiState {
  const s = r.status;
  const d = r.oauth.discoveryStatus;
  if (s === "static_manifest") return "local";
  if (r.httpStatus === 402 || /pay/.test(s)) return "pay";
  if (s === "verified_open" || (s === "legacy_sse" && !r.oauth.required)) return "open";
  if (s === "verified_auth_apikey") return "key";
  if (s === "verified_oauth" || s === "auth_broken" || s === "legacy_sse") {
    return d === "works" ? "ok" : d === "works_with_detour" ? "detour" : "no";
  }
  return "down";
}

function n0(n: number | null | undefined): string {
  return Number(n ?? 0).toLocaleString("en-US");
}
function hostOf(u: string): string {
  try {
    return new URL(u).host;
  } catch {
    return sanitizePlainText(u, 80);
  }
}
function pathOf(u: string): string {
  try {
    return new URL(u).pathname.replace(/\/+$/, "");
  } catch {
    return "";
  }
}
function originOf(u: string): string {
  try {
    return new URL(u).origin;
  } catch {
    return sanitizePlainText(u, 80);
  }
}
function many(n: number, singular: string): string {
  return `${n0(n)} ${singular}${n === 1 ? "" : "s"}`;
}
function listWords(items: string[]): string {
  if (items.length < 2) return items.join("");
  return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}
function deadStatus(o: VerificationResult["oauth"]): string {
  return o.issues.join(" ").match(/returned HTTP (\d{3}|ERR)/)?.[1] || "error";
}
function safeDisplayUrl(u: string | null | undefined): string {
  if (!u) return "";
  try {
    const parsed = new URL(u);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return sanitizePlainText(`${parsed.origin}${parsed.pathname}`, 200);
    }
  } catch {
    // Strip query string and fragment even from relative or malformed URLs
    const stripped = u.split(/[?#]/)[0] || "";
    return sanitizePlainText(stripped, 120);
  }
  const stripped = u.split(/[?#]/)[0] || "";
  return sanitizePlainText(stripped, 120);
}

export function silentOAuth(r: VerificationResult): "" | "prm" | "asm" {
  const o = r.oauth;
  if (uiState(r) !== "no") return "";
  if (o.prmFromHeaderReachable === false && deadStatus(o) === "ERR") return "prm";
  if (o.prmValid && !o.asmValid && !o.asmHttpStatus) return "asm";
  return "";
}

export function buildNote(r: VerificationResult): [string, string] | null {
  if (r.completeness === "partial") {
    return [
      "Partial live check.",
      sanitizePlainText(
        r.partialReason ||
          "This server exceeded the live check limits, so we withheld the grade and kept every fix we could confirm.",
        260,
      ),
    ];
  }

  const T = r.tools;
  const o = r.oauth;
  const st = uiState(r);
  const lost = 100 - r.score.total;
  const miss = r.score.categories
    .filter((c) => c.key === "schema" || c.key === "bloat")
    .reduce((sum, c) => sum + (c.max - c.score), 3);

  if (silentOAuth(r)) {
    return [
      "This can be a short break.",
      "One address of the sign-in gave no answer at all, not even an error. It can be the server, or our connection. We ask again at the next check, and until then this score is not sure.",
    ];
  }
  if (st === "open" && !T.accessible) {
    return [
      "We didn't see its tools.",
      `That costs ${miss} of the ${lost} missing points. ${
        r.authDeclared === "api-key"
          ? "The public list says you need an API key here, so the tools are probably only for people with a key. "
          : ""
      }So this score says little about how good the server is.`,
    ];
  }
  if (st === "no" && /api key/i.test(o.wwwAuthenticate?.errorDescription || "")) {
    // Never echo untrusted raw error_description text into public/copied output
    return [
      "It says two things at once.",
      "The answer points agents toward sign-in metadata while also asking for an API key. With a key it may work fine, but an agent following sign-in gets stuck.",
    ];
  }
  if (r.admissionEvidence === "oauth_mcp_strict" && r.handshakeMode === "none") {
    return [
      "MCP sign-in verified.",
      "Sign-in metadata passed every strict check. Because tools sit behind sign-in, we did not read the tool list.",
    ];
  }
  return null;
}

const SIGN_IN_ORDER = [
  "address gave no",
  "a dead end",
  "misses one",
  "say where to",
  "Bearer kind",
  "describes the",
  "names an",
  "names the",
  "server gave no",
  "say how it",
  "PKCE",
];

function signInPos(item: BillItem): number {
  return SIGN_IN_ORDER.findIndex((w) => item.title.includes(w));
}

/**
 * Generates plain-text actionable improvement fixes (`bill[]`) in exact Round 5.5 order.
 * - For full scored results: mathematically guarantees `sum(pts) + score.total === 100`
 *   even when security deductions exceed the 15-point security cap.
 * - For partial results: preserves confirmed actionable fixes with `pts: null`.
 */
export function buildBill(r: VerificationResult, live = false): BillItem[] {
  const st = uiState(r);
  if (!SCORED_STATES.includes(st)) return [];

  const isPartial = r.completeness === "partial";
  const catMap = Object.fromEntries(r.score.categories.map((x) => [x.key, x]));
  const miss = (k: string) => (catMap[k] ? catMap[k].max - catMap[k].score : 0);
  const F = foundItems(r);

  // Allocate security deductions strictly within the 15-point security category budget
  // (in highest-risk order `KEYS`) so total security allocations never exceed `miss("security")`.
  let secBudget = miss("security");
  const allocatedSecByKey = new Map<FoundKey, number>();
  for (const f of F) {
    const take = Math.min(f.pts, secBudget);
    secBudget -= take;
    allocatedSecByKey.set(f.k, (allocatedSecByKey.get(f.k) ?? 0) + take);
  }
  const pay = (k: FoundKey) => allocatedSecByKey.get(k) ?? 0;

  const out: BillItem[] = [];
  const add = (
    pts: number,
    title: string,
    why: string,
    fix: string,
    code = "",
    ref = "",
    confirmedEvenIfZero = false,
  ) => {
    if (isPartial) {
      if (pts > 0 || confirmedEvenIfZero) {
        out.push({ pts: null, title, why, fix, code, ref });
      }
      return;
    }
    if (pts > 0) {
      out.push({ pts, title, why, fix, code, ref });
    }
  };

  const H = originOf(r.url);
  const o = r.oauth;
  const T = r.tools;

  if (!isPartial) {
    const speed = miss("latency");
    if (r.latency.fastestMs !== null) {
      add(
        speed,
        r.latency.fastestMs > 450 ? "It answers slowly" : "It could answer faster",
        `The fastest of our ${r.latency.sampleCount} answers took ${n0(r.latency.fastestMs)} ms, the middle one ${n0(r.latency.medianMs)} ms. Full points need 200 ms and 450 ms. We only ask from one place, so distance counts too.`,
        "Keep one instance warm, and answer initialize without waiting for a database.",
      );
    }
  }

  if (r.score.mode === "auth-gated") {
    const as = safeDisplayUrl(o.authorizationServers[0]) || H;
    const L = safeDisplayUrl(o.wwwAuthenticate?.resourceMetadataUrl);
    const D = o.discoveryStatus;
    const dead = Boolean(o.wwwAuthenticate?.resourceMetadataUrl) && o.prmFromHeaderReachable === false;
    const A = {
      bearer: ![401, 403].includes(o.httpStatus ?? 0)
        ? 8
        : o.wwwAuthenticate?.scheme?.toLowerCase() === "bearer"
          ? 0
          : 5,
      link:
        o.wwwAuthenticate?.resourceMetadataUrl && o.prmFromHeaderReachable
          ? 0
          : dead
            ? 9
            : D === "works_with_detour"
              ? 5
              : 10,
      prm: !o.prmValid ? 10 : o.prmResourceMatchesEndpoint ? 0 : 2,
      asm: o.asmValid ? 0 : 10,
      pkce: o.hasPkceS256 ? 0 : 7,
    };
    const s = r.securityHeaders;
    const part =
      D === "works" ? 0 : D === "works_with_detour" || D === "api_key" ? 1 : o.prmValid ? 3 : 5;
    const given = pay("auth") + pay("way");

    if (r.status === "verified_auth_apikey") {
      add(
        miss("oauth") + part + given,
        "An agent can't find out how to sign in",
        "It answers 401 and gives no sign-in information. That is normal for an API key, but somebody has to make that key by hand and paste it.",
        "Nothing is wrong if you only want API keys. If agents should sign in by themselves, publish the sign-in information of RFC 9728.",
        "",
        "RFC 9728",
      );
    } else {
      let rest = part + given;
      const take = () => {
        const x = rest;
        rest = 0;
        return x;
      };
      const prmUrl = `${H}/.well-known/oauth-protected-resource${pathOf(r.url)}`;
      const header = `HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer resource_metadata="${prmUrl}"`;
      const silent = silentOAuth(r);

      if (silent === "prm") {
        add(
          9 + A.bearer + (o.prmValid ? 0 : 10) + take(),
          "One sign-in address gave no answer",
          `The 401 answer sends agents to ${L}. We got no answer there, not even an error.`,
          "Does it open for you? Then it was a short break, and the next check sees that.",
          "",
          "RFC 9728",
        );
      } else if (dead) {
        add(
          9 + A.bearer + take(),
          "The sign-in address we get is a dead end",
          `The 401 answer sends agents to ${L}. We got a ${deadStatus(o)} there.${
            o.prmValid ? ` The real information is at ${safeDisplayUrl(o.prmUrl)}` : ""
          }`,
          "Send agents to the address that works.",
          header,
          "RFC 9728",
        );
      } else if (A.link) {
        add(
          A.link + A.bearer + take(),
          A.bearer
            ? "The 401 answer doesn't say where to sign in"
            : "The 401 answer misses one hint",
          o.prmValid
            ? `The information is there, at ${safeDisplayUrl(o.prmUrl)}. The answer doesn't point to it, so an agent has to guess the address. Most of the time that works.`
            : "The answer has no resource_metadata, so an agent has to guess where the sign-in information is.",
          "Add the address to the header of the 401 answer.",
          header,
          "RFC 9728",
        );
      } else if (A.bearer) {
        add(
          A.bearer + take(),
          "The 401 answer isn't of the Bearer kind",
          "Agents look for the word Bearer in the header to know how to sign in.",
          "Start the header with Bearer.",
          header,
          "RFC 6750",
        );
      }

      if (!o.prmValid && silent !== "prm") {
        add(
          10 + take(),
          "No page that describes the sign-in",
          `We looked at ${o.prmCheckedUrls.map(safeDisplayUrl).join(" and ")}. ${
            o.asmValid ? "An older way to sign in still works." : ""
          }`.trim(),
          "Publish this small file. It tells an agent which server handles the sign-in.",
          JSON.stringify({ resource: r.url, authorization_servers: [H] }, null, 2),
          "RFC 9728",
        );
      } else if (o.prmValid && A.prm) {
        add(
          2 + (A.link || A.asm ? 0 : take()),
          "The sign-in information names another address",
          `Agents connect to ${r.url}, and the information says it belongs to ${
            safeDisplayUrl(o.prmResource) || "nobody"
          }. A careful agent may stop there.`,
          `Make resource the exact address agents connect to. Or is the other one your real address? ${
            live ? "Then check that one." : "Tell us, and we check that one."
          }`,
          JSON.stringify({ resource: r.url }, null, 2),
          "RFC 9728",
        );
      }

      if (silent === "asm") {
        add(
          10 + A.pkce + take(),
          "The sign-in server gave no answer",
          `We asked ${safeDisplayUrl(o.asmUrl)} and got no answer, not even an error.`,
          "Does it open for you? Then it was a short break, and the next check sees that.",
          "",
          "RFC 8414",
        );
      } else if (A.asm && !o.discoveryTruncated) {
        add(
          10 + A.pkce + take(),
          "The sign-in server doesn't say how it works",
          `We asked ${safeDisplayUrl(o.asmUrl)} and got a ${
            o.asmHttpStatus || "dead line"
          }. Without it an agent can't open the sign-in page.`,
          "Publish this file on your sign-in server, with your own addresses. Then check that it opens in a browser.",
          JSON.stringify(
            {
              issuer: as,
              authorization_endpoint: `${as}/authorize`,
              token_endpoint: `${as}/token`,
              code_challenge_methods_supported: ["S256"],
            },
            null,
            2,
          ),
          "RFC 8414",
        );
      } else if (o.asmValid && A.pkce) {
        add(
          7 + take(),
          "It doesn't offer PKCE",
          "PKCE stops somebody who steals the sign-in code from using it. OAuth 2.1 asks for it.",
          "Support S256 and say so in the metadata.",
          '"code_challenge_methods_supported": ["S256"]',
          "RFC 7636",
        );
      }
      if (rest && !isPartial) {
        add(
          take(),
          "Small sign-in problems",
          "More than one part of the sign-in is not complete.",
          "See the sign-in steps below.",
        );
      }
    }

    if (!s.https) {
      add(
        10 + pay("http"),
        "The address we know has no encryption",
        `Our list says ${r.url}. On http:// others can read along, also with your keys. We did not ask the https:// address yet.`,
        live
          ? "Use the https:// address and check again."
          : "Is this your server? Tell us the https:// address and we check that one.",
        "",
        "FM-08",
        true,
      );
    }
    if (!s.hsts) {
      add(
        5 + pay("hsts"),
        "One header is missing: HSTS",
        "It tells browsers to only use encryption. Everything works without it, and most agents ignore it.",
        "Add this header to every answer.",
        "Strict-Transport-Security: max-age=31536000",
        "FM-08",
        true,
      );
    }
    if (!s.xContentTypeOptions) {
      add(
        5,
        "One header is missing: nosniff",
        "It stops a browser from guessing the type of a file. For an agent it makes no difference.",
        "Add this header to every answer.",
        "X-Content-Type-Options: nosniff",
        "",
        true,
      );
    }
  } else {
    if (!r.securityHeaders.https) {
      add(
        4 + pay("http"),
        "The address we know has no encryption",
        "On http:// others can read along.",
        "Use https://.",
        "",
        "FM-08",
        true,
      );
    }
    if (!r.protocolVersion || r.protocolVersion < "2025-03-26") {
      add(
        (r.protocolVersion ? 3 : 6) + pay("old"),
        "It answered with an old version of MCP",
        `We start with 2026-07-28 and step down. It answered in ${
          r.protocolVersion || "no version at all"
        }. That version has no way to say if a tool only reads.`,
        "Update the MCP library of your server.",
        "",
        "MCP",
        true,
      );
    }
    if (!r.serverInfo?.name) {
      add(
        2,
        "It doesn't say its name",
        "serverInfo.name is empty.",
        "Fill in serverInfo.",
        '"serverInfo": { "name": "your-server", "version": "1.0.0" }',
        "MCP",
        true,
      );
    }
    if (!r.capabilities.length) {
      add(
        2,
        "It doesn't say what it can do",
        "capabilities is empty.",
        "List what you support.",
        "",
        "",
        true,
      );
    }

    if (T.accessible && T.toolCount) {
      const v = 12 - Math.round((T.schemaValidityPct / 100) * 12);
      const d = 6 - Math.round((T.documentedParamsPct / 100) * 6);
      const a = 7 - Math.round((T.annotationCoveragePct / 100) * 7);
      const m = miss("bloat");
      const sortedTools = [...T.tools].sort((x, y) => y.estimatedModelTokens - x.estimatedModelTokens);
      const big = sortedTools[0];
      const vg = F.find((f) => f.k === "vague");
      const mk = F.find((f) => f.k === "mark");
      const ex = F.find((f) => f.k === "exec");
      const wr = F.find((f) => f.k === "write");
      const tx = F.find((f) => f.k === "text");
      const formatNames = (l: string[]) =>
        listWords(l.slice(0, 5).map((x) => (/[-_.A-Z]/.test(x) ? x : `"${x}"`))) +
        (l.length > 5 ? " and more" : "");

      if (tx) {
        add(
          pay("text"),
          "Hidden orders in tool text",
          `${formatNames(tx.tools)} ${
            tx.tools.length === 1 ? "contains" : "contain"
          } hidden directive or invisible Unicode text inside tool metadata.`,
          "Remove prompt-like instructions and invisible Unicode characters from tool descriptions and schemas.",
          "",
          "FM-01",
          true,
        );
      }
      if (mk) {
        add(
          pay("mark"),
          "A tool can delete, and doesn't say so",
          `${formatNames(mk.tools)} ${
            mk.tools.length === 1 ? "looks like it deletes or runs" : "look like they delete or run"
          } something. An agent can only ask you first if the tool is marked. We judge by the name and never called it.`,
          "Mark it, so the agent asks before it goes ahead.",
          `"annotations": {\n  "readOnlyHint": false,\n  "destructiveHint": true\n}`,
          "FM-02",
          true,
        );
      }
      if (ex) {
        add(
          pay("exec"),
          "A tool can run commands",
          `${formatNames(ex.tools)} ${
            ex.tools.length === 1 ? "takes" : "take"
          } code or commands. If somebody tricks the agent, the agent can run the wrong thing.`,
          "Limit what it may run, and keep it apart from everything else.",
          "",
          "FM-03",
          true,
        );
      }
      if (wr) {
        add(
          pay("write"),
          "Tools that may write, and nobody signs in",
          `By their name, ${formatNames(wr.tools)} ${
            wr.tools.length === 1 ? "changes" : "change"
          } something, and we could see ${
            wr.tools.length === 1 ? "it" : "them"
          } without signing in. We never called ${
            wr.tools.length === 1 ? "it" : "them"
          }. If the tool checks who you are, this is fine.`,
          "Ask people to sign in before a tool may change something. If a tool only reads, mark it with readOnlyHint.",
          `"annotations": { "readOnlyHint": true }`,
          "FM-06",
          true,
        );
      }
      if (a) {
        const missingCount = T.toolCount - T.annotatedToolsCount;
        const annTitle = T.annotatedToolsCount
          ? `${many(missingCount, "tool")} ${
              missingCount === 1 ? "doesn't say if it is safe" : "don't say if they are safe"
            }`
          : T.toolCount === 1
            ? "The tool doesn't say if it is safe"
            : "No tool says if it is safe";
        add(
          a,
          annTitle,
          "An agent can't tell a tool that only reads from one that deletes, so it asks you too often, or not at all.",
          "Add the hints to every tool. This is what it looks like for one that only reads.",
          `"annotations": {\n  "readOnlyHint": true,\n  "destructiveHint": false\n}`,
          "MCP",
          true,
        );
      }
      if (d || vg) {
        add(
          d + pay("vague"),
          vg?.tools.length
            ? `${many(vg.tools.length, "tool")} without a clear description`
            : "Not every input is explained",
          `${T.documentedParamsPct}% of the inputs have a description.${
            vg?.tools.length ? ` Too short or empty: ${formatNames(vg.tools)}.` : ""
          } An agent guesses what it doesn't understand.`,
          "Write one sentence for every tool and every input.",
          `"due_date": {\n  "type": "string",\n  "description": "The last day to pay, like 2027-01-31"\n}`,
          "FM-04",
          true,
        );
      }
      if (v) {
        add(
          v,
          "Some tools have a mistake in their inputs",
          `${T.validSchemaCount} of ${T.toolCount} tools describe their inputs in a valid way.`,
          "Check the inputs with a JSON Schema validator.",
          "",
          "JSON Schema",
          true,
        );
      }
      if ((m || pay("long")) && big) {
        add(
          m + pay("long"),
          T.estimatedModelTokens > 6000 ? "The tool list is long" : "The tool list could be shorter",
          `The model reads about ${n0(T.estimatedModelTokens)} tokens for ${many(
            T.toolCount,
            "tool",
          )}. The biggest is ${big.name} with ${n0(big.estimatedModelTokens)}. Full points need 1,500 or less.`,
          `${
            T.toolCount > 40 ? "Split the list, or let an agent search for the tool it needs. " : ""
          }Say in one sentence what a tool does, and leave out examples and long lists of options.${
            sortedTools.length > 2
              ? ` Start with the biggest: ${listWords(
                  sortedTools.slice(0, 3).map((t) => `${t.name} (${n0(t.estimatedModelTokens)})`),
                )}.`
              : ""
          }`,
          "",
          "FM-05",
          true,
        );
      }
    } else if (!isPartial) {
      if (T.accessible) {
        add(miss("schema") + miss("bloat"), "It has no tools", "The list of tools is empty.", "Add a tool.");
      } else {
        add(
          3 + miss("schema") + miss("bloat"),
          "We couldn't read its tools",
          "It let us in without a sign-in, but gave no list when we asked for the tools. Maybe that part does need one.",
          "Answer tools/list, or answer 401 right away so an agent knows it must sign in.",
        );
      }
    }

    if (!r.securityHeaders.hsts) {
      add(
        pay("hsts"),
        "One header is missing: HSTS",
        "It tells browsers to only use encryption. Everything works without it.",
        "Add this header to every answer.",
        "Strict-Transport-Security: max-age=31536000",
        "FM-08",
        true,
      );
    }
  }

  // Exact score conservation invariant for full scored results: sum(bill.pts) + score.total === 100
  if (!isPartial) {
    const targetMissing = Math.max(0, 100 - r.score.total);
    let currentSum = out.reduce((n, x) => n + (x.pts ?? 0), 0);

    if (currentSum > targetMissing) {
      let excess = currentSum - targetMissing;
      for (let i = out.length - 1; i >= 0 && excess > 0; i--) {
        const cur = out[i].pts ?? 0;
        if (cur <= 0) continue;
        const cut = Math.min(cur, excess);
        out[i].pts = cur - cut;
        excess -= cut;
      }
    } else if (currentSum < targetMissing) {
      const deficit = targetMissing - currentSum;
      if (out.length > 0 && out[out.length - 1].pts !== null) {
        out[out.length - 1].pts = (out[out.length - 1].pts ?? 0) + deficit;
      } else if (deficit > 0) {
        out.push({
          pts: deficit,
          title: "Other points lost",
          why: "One or more rubric checks did not earn full points.",
          fix: "Review the category scores below for details.",
          code: "",
          ref: "",
        });
      }
    }
  }

  const signTotal = out.filter((x) => signInPos(x) >= 0).reduce((n, x) => n + (x.pts ?? 0), 0);
  return out
    .filter((x) => x.pts === null || x.pts > 0)
    .sort((a, b) => {
      const p = signInPos(a);
      const q = signInPos(b);
      if (p >= 0 && q >= 0) return p - q;
      return (q >= 0 ? signTotal : (b.pts ?? 1)) - (p >= 0 ? signTotal : (a.pts ?? 1));
    });
}

export function buildWhy(r: VerificationResult, live = false): DownReason {
  const h = hostOf(r.url);
  const e = r.error || "";
  const s = r.httpStatus;
  const again = live
    ? "Is this the right address? Correct it, and check again."
    : "Does it live somewhere else now? Tell us the address and we check that one.";

  if (s === 402) {
    return {
      short: "Asks for money first",
      title: "It asks for money before it answers",
      why: `${h} answered 402, "payment required". We don't pay, so we see no more. That says nothing about the quality.`,
      fix: "Let initialize and tools/list answer for free. Ask for money when a tool is used.",
    };
  }
  if (s === 400) {
    return {
      short: "Turned our question down",
      title: "It turned our question down",
      why: `${h} answered 400, "bad request". We asked in every version of MCP, from the newest down to 2024-11-05.`,
      fix: `Answer an unknown version with the newest one you do know, not with an error. ${
        live ? "Then check again." : "Does your server work fine? Tell us."
      }`,
    };
  }
  if (s === 405) {
    return {
      short: "Doesn't take MCP here",
      title: "This address doesn't take MCP",
      why: `${r.url} answered 405, "method not allowed". Often the real address is one step deeper, like /mcp.`,
      fix: again,
    };
  }
  if (s === 404) {
    return {
      short: "404, nothing here",
      title: "There is nothing at this address",
      why: `${r.url} answered 404, "not found".`,
      fix: again,
    };
  }
  if (s === 200) {
    return {
      short: "A web page, not MCP",
      title: "We got a web page, not MCP",
      why: `${r.url} answered with HTML. An agent can't use that.`,
      fix: `Answer initialize with JSON at this address. ${again}`,
    };
  }
  if (/ENOTFOUND|DNS/i.test(e)) {
    return {
      short: "Name not found",
      title: "The name leads nowhere",
      why: `We couldn't find ${h} on the internet (DNS).`,
      fix: again,
    };
  }
  if (/timed? out|aborted/i.test(e) || r.status === "timeout") {
    return {
      short: "No answer in time",
      title: "It didn't answer in time",
      why: live
        ? `We asked ${h} and waited up to 8 seconds.`
        : `We asked ${h} three times, and waited up to 10 seconds.`,
      fix: "If it sleeps when nobody uses it, keep one instance warm.",
    };
  }
  return {
    short: "Hung up on us",
    title: "It ended the call",
    why: live
      ? `${h} closed the connection before it answered.`
      : `${h} closed the connection before it answered, three times.`,
    fix: "Look in your logs for our name, mcp-verify. A firewall may stop us.",
  };
}

export function buildSteps(r: VerificationResult): SignInStep[] {
  const o = r.oauth;
  if (!o.required) return [];
  const L = safeDisplayUrl(o.wwwAuthenticate?.resourceMetadataUrl);
  const out: SignInStep[] = [
    {
      status: "ok",
      title: "Call the server without a key",
      target: `POST ${safeDisplayUrl(r.url)}`,
      detail: `${o.httpStatus ?? 401}, "sign in first"`,
    },
  ];

  out.push(
    L
      ? {
          status: o.prmFromHeaderReachable ? "ok" : "no",
          title: "Read where to sign in",
          target: L,
          detail: o.prmFromHeaderReachable
            ? "200, the address works"
            : silentOAuth(r)
              ? "No answer"
              : `${deadStatus(o)}, a dead end`,
        }
      : {
          status: "mid",
          title: "Read where to sign in",
          target: "WWW-Authenticate",
          detail: "No address in the answer. We had to guess it",
        },
  );

  const guess = o.prmCheckedUrls
    .map(safeDisplayUrl)
    .filter((u) => u && u !== L);
  if (!L || !o.prmFromHeaderReachable) {
    out.push(
      o.prmValid
        ? {
            status: "mid",
            title: "Find the sign-in information another way",
            target: safeDisplayUrl(o.prmUrl),
            detail: "200, found it",
          }
        : {
            status: r.status === "verified_auth_apikey" || o.asmValid ? "mid" : "no",
            title: "Find the sign-in information another way",
            target: guess.join("  "),
            detail: "Not there",
          },
    );
  }

  if (o.prmValid) {
    out.push({
      status: o.prmResourceMatchesEndpoint ? "ok" : "mid",
      title: "Does it belong to this server?",
      target: safeDisplayUrl(o.prmResource),
      detail: o.prmResourceMatchesEndpoint
        ? "Yes, the same address"
        : "It names another address",
    });
  }

  if (r.status !== "verified_auth_apikey") {
    if (o.discoveryTruncated && !o.asmValid) {
      out.push({
        status: "skip",
        title: "Find the sign-in server",
        target: safeDisplayUrl(o.asmUrl || o.authorizationServers[0]),
        detail: "Skipped due to live check request budget",
      });
    } else {
      out.push({
        status: o.asmValid ? "ok" : "no",
        title: "Find the sign-in server",
        target: safeDisplayUrl(o.asmUrl),
        detail: o.asmValid
          ? "200, with a sign-in page and a token address"
          : o.asmHttpStatus
            ? `${o.asmHttpStatus}, not there`
            : "No answer",
      });

      if (o.asmValid) {
        out.push({
          status: o.hasPkceS256 ? "ok" : "no",
          title: "Is a stolen code useless? (PKCE)",
          target: "code_challenge_methods_supported",
          detail: o.hasPkceS256 ? "Yes, S256" : "Not offered",
        });
        out.push({
          status: o.hasDynamicClientRegistration || o.hasClientIdMetadataSupport ? "ok" : "mid",
          title: "Can a new agent register itself?",
          target: o.hasDynamicClientRegistration
            ? safeDisplayUrl(o.registrationEndpoint) || "registration_endpoint"
            : "client_id_metadata_document_supported",
          detail: o.hasDynamicClientRegistration
            ? "Yes"
            : o.hasClientIdMetadataSupport
              ? "Yes, with a client ID address"
              : "No, somebody adds it by hand. Costs no points",
        });
      }
    }
  }

  return out;
}

const PART_LABELS: Record<string, string> = {
  oauth: "Sign-in",
  transport: "Connection",
  latency: "Speed",
  security: "Warnings",
  protocol: "Speaks MCP",
  schema: "Clear tools",
  bloat: "Memory",
  reachability: "Answers",
};

export function buildParts(r: VerificationResult): ScorePart[] {
  const st = uiState(r);
  if (!SCORED_STATES.includes(st)) return [];
  const T = r.tools;
  const s = r.securityHeaders;
  const F = foundItems(r);

  return r.score.categories.map((c) => {
    let whyText = c.notes;
    if (c.key === "oauth") {
      whyText =
        st === "ok"
          ? "Complete, from the first answer to the sign-in page"
          : st === "key"
            ? "API key only"
            : st === "detour"
              ? "An agent gets there with a detour"
              : silentOAuth(r)
                ? "One address gave no answer"
                : "An agent doesn't get to the sign-in page";
    } else if (c.key === "transport") {
      const signInLoss =
        5 - c.score + (s.https ? 10 : 0) + (s.hsts ? 5 : 0) + (s.xContentTypeOptions ? 5 : 0);
      whyText =
        [
          s.https ? "HTTPS" : "No HTTPS",
          s.hsts ? "HSTS" : "no HSTS",
          s.xContentTypeOptions ? "nosniff" : "no nosniff",
        ].join(", ") + (signInLoss > 0 ? `. ${signInLoss} less because of the sign-in` : "");
    } else if (c.key === "latency") {
      whyText =
        r.latency.samplesMs.length > 0
          ? `${r.latency.samplesMs.map(n0).join(", ").replace(/, ([^,]*)$/, " and $1")} ms`
          : "No timing measured";
    } else if (c.key === "security") {
      if (F.length > 0) {
        const labels = F.map((f) => FOUND[f.k][1].toLowerCase()).filter(
          (x, idx, arr) => arr.indexOf(x) === idx,
        );
        whyText = listWords(labels)
          .replace(/^./, (x) => x.toUpperCase())
          .replace(/hsts|https/gi, (x) => x.toUpperCase());
      } else {
        whyText = "Nothing found";
      }
    } else if (c.key === "protocol") {
      whyText = `Answered in ${r.protocolVersion || "no version"}, ${
        T.accessible ? many(T.toolCount, "tool") : "no tools shown"
      }`;
    } else if (c.key === "schema") {
      whyText = !T.accessible
        ? "We couldn't read its tools"
        : `${T.schemaValidityPct}% valid, ${T.documentedParamsPct}% of the inputs explained, ${T.annotationCoveragePct}% say if they are safe`;
    } else if (c.key === "bloat") {
      whyText = !T.accessible
        ? "We couldn't read its tools"
        : `The model reads about ${n0(T.estimatedModelTokens)} tokens`;
    }
    return {
      key: c.key,
      label: PART_LABELS[c.key] || c.label,
      score: c.score,
      max: c.max,
      why: whyText,
    };
  });
}

export function buildUiFindings(r: VerificationResult): UiFinding[] {
  return foundItems(r).map((f) => ({
    ruleId: FOUND[f.k][0],
    key: f.k,
    label: FOUND[f.k][1],
    pts: f.pts,
    small: Boolean(FOUND[f.k][2]),
    tools: f.tools,
  }));
}

export function buildCheckResult(r: VerificationResult, live = false): CheckResponse["result"] {
  const st = uiState(r);
  const checkState: CheckUiState = st === "local" ? "down" : st;
  const isFull = r.completeness !== "partial";
  const scored = SCORED_STATES.includes(checkState) && isFull;
  const down = checkState === "down" || checkState === "pay" ? buildWhy(r, live) : null;
  const mode: CheckResponse["result"]["mode"] =
    r.score.mode === "open"
      ? "open"
      : r.score.mode === "auth-gated"
        ? "auth-gated"
        : "unreachable";

  return {
    state: checkState,
    mode,
    score: scored ? r.score.total : null,
    grade: scored ? r.score.grade : "N/A",
    httpStatus: r.httpStatus,
    protocolVersion: r.protocolVersion,
    supportedProtocolVersions: r.supportedProtocolVersions,
    handshakeMode: r.handshakeMode,
    latency: {
      fastestMs: r.latency.fastestMs,
      medianMs: r.latency.medianMs,
      samplesMs: r.latency.samplesMs,
      sampleCount: r.latency.sampleCount,
    },
    tools: {
      accessible: r.tools.accessible,
      toolCount: r.tools.accessible ? r.tools.toolCount : null,
      estimatedModelTokens: r.tools.accessible ? r.tools.estimatedModelTokens : null,
      estimatedFullTokens: r.tools.accessible ? r.tools.estimatedFullTokens : null,
      truncated: Boolean(r.tools.truncated),
    },
    note: SCORED_STATES.includes(checkState) ? buildNote(r) : null,
    parts: buildParts(r),
    bill: buildBill(r, live),
    steps: buildSteps(r),
    findings: buildUiFindings(r),
    down,
  };
}

export function buildIndexRow(r: VerificationResult): IndexRow {
  const st = uiState(r);
  const F = foundItems(r);
  const y = SCORED_STATES.includes(st) && r.completeness !== "partial";
  const T = r.tools.accessible ? r.tools : null;
  const displayName =
    r.slug === "foundermode"
      ? "Founder Mode"
      : r.source === "community"
        ? hostOf(r.url)
        : sanitizePlainText(r.name, 80);

  return {
    s: r.slug,
    n: displayName,
    u: r.url.replace(/^stdio:\/\//, ""),
    c: sanitizePlainText(r.category, 60),
    g: groupOf(r),
    st,
    v: r.protocolVersion || "",
    t: T ? T.estimatedModelTokens : null,
    k: T ? T.toolCount : null,
    ms: y ? r.latency.fastestMs : null,
    m: y ? r.latency.sampleCount : 0,
    w: y ? F.filter((f) => !FOUND[f.k][2]).map((f) => f.k) : [],
    lo: y ? F.filter((f) => FOUND[f.k][2]).map((f) => f.k) : [],
    p: y ? r.score.total : null,
    gr: y ? r.score.grade : "",
    r: null,
    x: st === "down" || st === "pay" ? buildWhy(r, false).short : "",
    ...(st === "down" || st === "pay" ? { d: r.verifiedAt.slice(0, 10) } : {}),
  };
}

function endOrder(row: IndexRow): number {
  if (row.st === "pay") return 1;
  if (row.st === "local") return 2;
  if (row.st === "down") return 3;
  return 0;
}

export function rankRows(rows: IndexRow[]): IndexRow[] {
  const sorted = [...rows].sort(
    (a, b) =>
      endOrder(a) - endOrder(b) ||
      (b.p ?? -1) - (a.p ?? -1) ||
      a.n.localeCompare(b.n, "en", { sensitivity: "base" }),
  );
  let currentRank = 0;
  for (let i = 0; i < sorted.length; i++) {
    if (i === 0 || sorted[i - 1].p !== sorted[i].p) {
      currentRank = i + 1;
    }
    sorted[i].r = sorted[i].p === null ? null : currentRank;
  }
  return sorted;
}

function toolSafetyTag(t: ToolAuditSummary): string {
  if (t.readOnlyHint === true) return "read";
  if (t.destructiveHint === true) return "del";
  if (t.readOnlyHint === false || t.destructiveHint === false) return "chg";
  if (t.hasIdempotentHint || t.hasOpenWorldHint) return "part";
  return "";
}

/**
 * Strictly allowlisted, sanitized `/data/servers/<slug>.json` record.
 */
export function buildServerDetailFile(params: {
  result: VerificationResult;
  row: IndexRow;
  corpus?: CorpusServer;
  generationId: string;
  scannerVersion: string;
  place: string;
  scoredTotal: number;
}): ServerDetailFile {
  const { result: r, row, corpus, generationId, scannerVersion, place, scoredTotal } = params;
  const isCommunity = r.source === "community";

  return {
    schemaVersion: "2.1.0",
    generationId,
    checkedAt: r.verifiedAt,
    scannerVersion,
    place,
    rank: row.r,
    scoredTotal,
    row,
    name: row.n,
    vendor: isCommunity ? hostOf(r.url) : sanitizePlainText(r.vendor, 80),
    category: row.c,
    description: isCommunity
      ? `Community-submitted MCP endpoint at ${hostOf(r.url)}.`
      : sanitizePlainText(r.description, 260),
    url: r.url,
    websiteUrl: isCommunity ? "" : r.websiteUrl || "",
    repositoryUrl: isCommunity ? "" : r.repositoryUrl || "",
    source: r.source,
    admissionEvidence: r.admissionEvidence || "ineligible",
    result: buildCheckResult(r, false),
    connection: {
      serverInfo: r.serverInfo
        ? sanitizePlainText(
            [r.serverInfo.name, r.serverInfo.version].filter(Boolean).join(" "),
            100,
          )
        : "",
      capabilities: r.capabilities
        .map((c) => sanitizePlainText(c, 40))
        .filter(Boolean)
        .slice(0, 16),
      contentType: sanitizePlainText((r.contentType || "").split(";")[0], 60),
      https: r.securityHeaders.https,
      hsts: r.securityHeaders.hsts,
      nosniff: r.securityHeaders.xContentTypeOptions,
      sessionIdReturned: r.sessionIdReturned,
      modelSchemaKb: Math.round(r.tools.modelSchemaBytes / 1024),
      fullSchemaKb: Math.round(r.tools.totalSchemaBytes / 1024),
      scopes: (r.oauth.scopesSupported ?? [])
        .map((s) => sanitizePlainText(s, 48))
        .filter(Boolean)
        .slice(0, 20),
      quietSignIn: Boolean(silentOAuth(r)),
    },
    staticPackage: corpus?.staticManifest
      ? {
          registryType:
            corpus.staticManifest.registryType || corpus.staticManifest.packageRegistry || "",
          packageIdentifier: corpus.staticManifest.packageIdentifier,
          requiresApiKey: Boolean(
            corpus.staticManifest.requiresApiKey ?? corpus.staticManifest.hasEnvSecrets,
          ),
          version: corpus.version || "",
        }
      : null,
    toolsTable: [...r.tools.tools]
      .sort((a, b) => b.estimatedModelTokens - a.estimatedModelTokens)
      .map((t) => [
        sanitizeToolName(t.name),
        t.estimatedModelTokens,
        t.documentedPropertyCount,
        t.propertyCount,
        toolSafetyTag(t),
        [
          ...new Set(
            t.riskFlags
              .map((f) => f.match(/FM-(\d\d)/)?.[1])
              .filter((x): x is string => Boolean(x)),
          ),
        ],
      ]),
  };
}
