import { bindings, defineConfig, triggers } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig(({ mode }) => {
  const isStaging = mode === "staging";

  return {
    worker: {
      name: isStaging ? "mcp-verify-api-stg" : "mcp-verify-api",
      compatibilityDate: "2026-12-17",
      compatibilityFlags: ["global_fetch_strictly_public"],
      entrypoint,
      workersDev: false,
      previewUrls: false,
      domains: [isStaging ? "verify-stg.foundermode.network" : "verify.foundermode.network"],
      // Free 15-minute cron (96/100k daily invocations = $0) + 23h40m cutoff guarantees strictly <= 24h physical retention even with cron jitter
      triggers: [triggers.scheduled({ schedule: "*/15 * * * *" })],
      // Hard $0 + privacy guarantee: never log private check URLs or incur observability charges
      observability: {
        enabled: false,
      },
      env: {
        DB: bindings.d1({
          name: isStaging ? "mcp-verified-community-stg" : "mcp-verified-community",
        }),
        ALLOWED_ORIGINS: bindings.text(
          isStaging ? "https://stg.foundermode.network" : "https://foundermode.network",
        ),
        TURNSTILE_ALLOWED_HOSTNAMES: bindings.text(
          isStaging ? "stg.foundermode.network" : "foundermode.network",
        ),
        PAGES_DATA_URL: bindings.text("https://mcp-verified.pages.dev"),
        KILL_SWITCH: bindings.text("0"),
        GLOBAL_DAILY_CHECK_CAP: bindings.text("1000"),
        PER_IP_DAILY_CHECK_CAP: bindings.text("10"),
        GLOBAL_DAILY_SUBMIT_CAP: bindings.text("25"),
        PER_IP_DAILY_SUBMIT_CAP: bindings.text("5"),
        TARGET_COOLDOWN_SEC: bindings.text("120"),
      },
    },
  };
});
