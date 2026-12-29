import {
  DAILY_NODE_BUDGET,
  LATEST_STATELESS_VERSION,
  parseWwwAuthenticate,
  probeServerCore,
  STATEFUL_VERSION_LADDER,
  USER_AGENT,
} from "../packages/core/src/probe-core.ts";
import type { CorpusServer, VerificationResult } from "../packages/core/src/types.ts";
import { createNodeHttpTransport } from "./safe-http.ts";

export { LATEST_STATELESS_VERSION, parseWwwAuthenticate, STATEFUL_VERSION_LADDER, USER_AGENT };

export interface ProbeOptions {
  timeoutMs?: number;
  latencySamples?: number;
  allowLocal?: boolean;
  strictPublicPolicy?: boolean;
  isBlockedDestination?: (url: string, hostname: string) => boolean;
}

export async function probeServer(
  server: CorpusServer,
  options: ProbeOptions = {},
): Promise<VerificationResult> {
  const transport = createNodeHttpTransport({
    isBlockedDestination: options.isBlockedDestination,
  });
  return probeServerCore(server, transport, {
    ...DAILY_NODE_BUDGET,
    requestTimeoutMs: options.timeoutMs ?? DAILY_NODE_BUDGET.requestTimeoutMs,
    latencySamples: options.latencySamples ?? DAILY_NODE_BUDGET.latencySamples,
    allowLocal: options.allowLocal ?? false,
    strictPublicPolicy: options.strictPublicPolicy ?? server.source === "community",
  });
}
