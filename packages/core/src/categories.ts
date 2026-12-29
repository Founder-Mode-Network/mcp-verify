export const CATEGORY_GROUPS = [
  "AI & Agents",
  "Cloud & DevOps",
  "CRM & Marketing",
  "Database & Data",
  "Design & Media",
  "Developer Tools",
  "Docs, Search & RAG",
  "Finance & Commerce",
  "Observability & Analytics",
  "Productivity & Collab",
  "Security",
  "Other & Vertical",
] as const;

export type CategoryGroup = (typeof CATEGORY_GROUPS)[number];

const EXACT_MAP: Record<string, CategoryGroup> = {
  "AI & Agents": "AI & Agents",
  Memory: "AI & Agents",
  "Cloud & DevOps": "Cloud & DevOps",
  "CRM & Marketing": "CRM & Marketing",
  Advertising: "CRM & Marketing",
  "Database & Data": "Database & Data",
  "Data Analysis": "Database & Data",
  "Specialised Dataset": "Database & Data",
  "Design & Media": "Design & Media",
  "Developer Tools": "Developer Tools",
  "Software Development": "Developer Tools",
  "Internal Developer Portal": "Developer Tools",
  "MCP Directory": "Developer Tools",
  "Service Discovery": "Developer Tools",
  "Docs, Search & RAG": "Docs, Search & RAG",
  "Web Scraping": "Docs, Search & RAG",
  "Web Data Extraction Platform": "Docs, Search & RAG",
  Learning: "Docs, Search & RAG",
  "Finance & Commerce": "Finance & Commerce",
  "E-Commerce": "Finance & Commerce",
  "Observability & Analytics": "Observability & Analytics",
  "Market Intelligence": "Observability & Analytics",
  Forecasting: "Observability & Analytics",
  "Productivity & Collab": "Productivity & Collab",
  "Document Management": "Productivity & Collab",
  Communication: "Productivity & Collab",
  CMS: "Productivity & Collab",
  Automation: "Productivity & Collab",
  "Link shortener": "Productivity & Collab",
  "Outbound Phone Calls": "Productivity & Collab",
  Security: "Security",
  "Threat Intelligence": "Security",
};

export function normalizeCategoryGroup(
  rawCategory: string,
  name = "",
  description = "",
): CategoryGroup {
  if (rawCategory in EXACT_MAP) return EXACT_MAP[rawCategory];

  const text = `${rawCategory} ${name} ${description}`.toLowerCase();
  if (
    /(database|postgres|sql|supabase|neon|airtable|snowflake|bigquery|mongo|redis|clickhouse|planetscale|turso)/.test(
      text,
    )
  ) {
    return "Database & Data";
  }
  if (
    /(payment|stripe|paypal|square|invoice|billing|finance|crypto|stock|trading|bank|accounting|tax|ecommerce|shopify)/.test(
      text,
    )
  ) {
    return "Finance & Commerce";
  }
  if (
    /(crm|salesforce|hubspot|attio|close|intercom|zendesk|support|sales|marketing|seo|ahrefs|mail|email|gmail|outlook)/.test(
      text,
    )
  ) {
    return "CRM & Marketing";
  }
  if (
    /(jira|asana|linear|notion|clickup|trello|monday|project|task|calendar|calendly|meeting|slack|discord|teams|productivity|notes|poll)/.test(
      text,
    )
  ) {
    return "Productivity & Collab";
  }
  if (/(security|semgrep|auth|oauth|vuln|audit|compliance|snyk|wiz|vault|secret|stytch)/.test(text)) {
    return "Security";
  }
  if (
    /(observability|sentry|datadog|grafana|honeycomb|log|monitor|trace|incident|pagerduty|analytics|posthog|amplitude)/.test(
      text,
    )
  ) {
    return "Observability & Analytics";
  }
  if (
    /(cloud|cloudflare|vercel|netlify|aws|gcp|azure|kubernetes|docker|deploy|hosting|infra|buildkite|ci\/cd|github|gitlab|bitbucket)/.test(
      text,
    )
  ) {
    return "Cloud & DevOps";
  }
  if (
    /(docs|documentation|wiki|context7|deepwiki|search|exa|rag|knowledge|research|arxiv|paper|library|crawl|fetch|browser)/.test(
      text,
    )
  ) {
    return "Docs, Search & RAG";
  }
  if (/(design|figma|canva|image|video|audio|voice|media|cloudinary|3d)/.test(text)) {
    return "Design & Media";
  }
  if (/(ai|llm|agent|model|hugging|openai|anthropic|prompt|thinking|founder)/.test(text)) {
    return "AI & Agents";
  }
  if (/(code|sdk|api|dev|repo|git|debug|test|mcp)/.test(text)) {
    return "Developer Tools";
  }
  return "Other & Vertical";
}
