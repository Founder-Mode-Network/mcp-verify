import type { SharedRequestBudget } from "../../packages/core/src/probe-core.ts";

export interface TurnstileVerifyResult {
	ok: boolean;
	reason?: string;
}

/**
 * Strict server-side Cloudflare Turnstile validation (frozen v1 contract):
 * Requires `success === true`, exact `action === "check"` (rejects missing action),
 * and non-empty exact `hostname` allowlist match.
 */
export async function verifyTurnstileToken(params: {
	token: string;
	secret: string;
	allowedHostnames: Array<string>;
	remoteIp?: string | null;
	sharedBudget?: SharedRequestBudget;
	fetchImpl?: typeof fetch;
}): Promise<TurnstileVerifyResult> {
	const { token, secret, allowedHostnames, remoteIp, sharedBudget, fetchImpl = fetch } = params;

	if (!token || token.length > 2048 || !secret || allowedHostnames.length === 0) {
		return { ok: false, reason: "Missing Turnstile token, secret, or hostname allowlist" };
	}

	if (sharedBudget && !sharedBudget.tryReserve()) {
		return { ok: false, reason: "Request budget exhausted before Turnstile verification" };
	}

	const form = new URLSearchParams();
	form.set("secret", secret);
	form.set("response", token);
	if (remoteIp) {
		form.set("remoteip", remoteIp);
	}

	try {
		let timeoutMs = 3500;
		if (sharedBudget) {
			const rem = sharedBudget.remainingMs();
			if (rem <= 100) {
				return { ok: false, reason: "Request deadline exceeded before Turnstile verification" };
			}
			timeoutMs = Math.min(3500, rem);
		}
		const res = await fetchImpl("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded" },
			body: form.toString(),
			signal: AbortSignal.timeout(timeoutMs),
		});
		if (!res.ok) {
			return { ok: false, reason: `Turnstile API HTTP ${res.status}` };
		}
		const rawData: unknown = await res.json();
		if (!rawData || typeof rawData !== "object" || Array.isArray(rawData)) {
			return { ok: false, reason: "Invalid Turnstile API payload" };
		}
		const success = "success" in rawData ? rawData.success : undefined;
		const errorCodes =
			"error-codes" in rawData && Array.isArray(rawData["error-codes"])
				? rawData["error-codes"].filter((c): c is string => typeof c === "string")
				: [];
		const action = "action" in rawData ? rawData.action : undefined;
		const hostname =
			"hostname" in rawData && typeof rawData.hostname === "string" ? rawData.hostname : "";

		if (success !== true) {
			return {
				ok: false,
				reason: `Turnstile failed (${errorCodes.join(",") || "unknown"})`,
			};
		}
		if (action !== "check") {
			return {
				ok: false,
				reason: `Unexpected or missing Turnstile action: ${String(action)}`,
			};
		}
		const host = hostname.toLowerCase();
		if (!host || !allowedHostnames.includes(host)) {
			return { ok: false, reason: `Unexpected Turnstile hostname: ${host}` };
		}
		return { ok: true };
	} catch (error) {
		return {
			ok: false,
			reason: error instanceof Error ? error.message : "Turnstile verification error",
		};
	}
}
