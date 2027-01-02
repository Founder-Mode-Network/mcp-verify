const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

const SUBMIT_TOKEN_PURPOSE = "mcp-verify-submit" as const;
const SUBMIT_TOKEN_TTL_SEC = 15 * 60;

export interface SubmitTokenClaims {
	iat: number;
	exp: number;
	jti: string;
	purpose: typeof SUBMIT_TOKEN_PURPOSE;
	scannerVersion: string;
	canonicalUrl: string;
	evidenceTier: "handshake_verified" | "oauth_mcp_strict";
}

function toBase64Url(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function fromBase64Url(str: string): Uint8Array<ArrayBuffer> | null {
	if (!/^[A-Za-z0-9_-]+$/.test(str)) {
		return null;
	}
	const padded = str.replaceAll("-", "+").replaceAll("_", "/") + "===".slice((str.length + 3) % 4);
	try {
		const binary = atob(padded);
		const buf = new ArrayBuffer(binary.length);
		const out = new Uint8Array(buf);
		for (let i = 0; i < binary.length; i++) {
			out[i] = binary.charCodeAt(i);
		}
		return out;
	} catch {
		return null;
	}
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
	return crypto.subtle.importKey(
		"raw",
		TEXT_ENCODER.encode(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign", "verify"],
	);
}

export async function sha256Hex(input: string): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(input));
	return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Normalizes IPv6 addresses to their `/64` prefix so rotating interface IDs cannot bypass
 * per-visitor daily quotas, then computes a rotating daily keyed HMAC (zero raw IP stored).
 */
export function normalizeVisitorIp(rawIp: string | null): string {
	const ip = (rawIp ?? "").trim().toLowerCase();
	if (!ip) {
		return "unknown";
	}
	if (!ip.includes(":")) {
		return ip;
	} // IPv4

	// Expand `::` into full 8 hextets to extract canonical /64 prefix
	const [leftRaw, rightRaw] = ip.split("::");
	const left = leftRaw ? leftRaw.split(":").filter(Boolean) : [];
	const right = rightRaw !== undefined ? rightRaw.split(":").filter(Boolean) : [];
	const missing = rightRaw !== undefined ? Math.max(0, 8 - left.length - right.length) : 0;
	const full = [...left, ...Array<string>(missing).fill("0"), ...right].slice(0, 8);
	const prefix64 = full
		.slice(0, 4)
		.map((h) => h.padStart(4, "0"))
		.join(":");
	return `${prefix64}::/64`;
}

export async function computeDailyVisitorKey(
	rawIp: string | null,
	secret: string,
	utcDay: string,
): Promise<string> {
	const normalized = normalizeVisitorIp(rawIp);
	const key = await importHmacKey(secret);
	const sig = await crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(`${utcDay}|${normalized}`));
	return toBase64Url(new Uint8Array(sig)).slice(0, 32);
}

export function constantTimeEqual(a: string, b: string): boolean {
	const ba = TEXT_ENCODER.encode(a);
	const bb = TEXT_ENCODER.encode(b);
	if (ba.length !== bb.length) {
		return false;
	}
	let diff = 0;
	for (let i = 0; i < ba.length; i++) {
		diff |= ba[i] ^ bb[i];
	}
	return diff === 0;
}

export async function signSubmitToken(
	params: {
		canonicalUrl: string;
		evidenceTier: "handshake_verified" | "oauth_mcp_strict";
		scannerVersion: string;
		nowSec?: number;
	},
	secret: string,
): Promise<{ token: string; expiresAt: string }> {
	const iat = params.nowSec ?? Math.floor(Date.now() / 1000);
	const exp = iat + SUBMIT_TOKEN_TTL_SEC;
	const claims: SubmitTokenClaims = {
		iat,
		exp,
		jti: crypto.randomUUID(),
		purpose: SUBMIT_TOKEN_PURPOSE,
		scannerVersion: params.scannerVersion,
		canonicalUrl: params.canonicalUrl,
		evidenceTier: params.evidenceTier,
	};
	const payloadB64 = toBase64Url(TEXT_ENCODER.encode(JSON.stringify(claims)));
	const signingInput = `v1.${payloadB64}`;
	const key = await importHmacKey(secret);
	const sig = await crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(signingInput));
	const sigB64 = toBase64Url(new Uint8Array(sig));

	return {
		token: `${signingInput}.${sigB64}`,
		expiresAt: new Date(exp * 1000).toISOString(),
	};
}

export async function verifySubmitToken(
	token: string,
	expectedCanonicalUrl: string,
	secret: string,
	nowSec = Math.floor(Date.now() / 1000),
): Promise<{ ok: true; claims: SubmitTokenClaims } | { ok: false; reason: string }> {
	if (!token || token.length > 2048 || !secret) {
		return { ok: false, reason: "Missing token" };
	}
	const parts = token.split(".");
	if (parts.length !== 3 || parts[0] !== "v1") {
		return { ok: false, reason: "Malformed token format" };
	}
	const [ver, payloadB64, sigB64] = parts;
	const sigBytes = fromBase64Url(sigB64);
	const payloadBytes = fromBase64Url(payloadB64);
	if (!sigBytes || !payloadBytes) {
		return { ok: false, reason: "Invalid token encoding" };
	}

	const key = await importHmacKey(secret);
	const validSig = await crypto.subtle.verify(
		"HMAC",
		key,
		sigBytes,
		TEXT_ENCODER.encode(`${ver}.${payloadB64}`),
	);
	if (!validSig) {
		return { ok: false, reason: "Invalid token signature" };
	}

	let rawClaims: unknown;
	try {
		rawClaims = JSON.parse(TEXT_DECODER.decode(payloadBytes));
	} catch {
		return { ok: false, reason: "Invalid token payload" };
	}
	if (!rawClaims || typeof rawClaims !== "object" || Array.isArray(rawClaims)) {
		return { ok: false, reason: "Invalid token payload" };
	}

	const purpose = "purpose" in rawClaims ? rawClaims.purpose : undefined;
	const exp = "exp" in rawClaims ? rawClaims.exp : undefined;
	const iat = "iat" in rawClaims ? rawClaims.iat : undefined;
	const jti = "jti" in rawClaims ? rawClaims.jti : undefined;
	const scannerVersion = "scannerVersion" in rawClaims ? rawClaims.scannerVersion : undefined;
	const canonicalUrl = "canonicalUrl" in rawClaims ? rawClaims.canonicalUrl : undefined;
	const evidenceTier = "evidenceTier" in rawClaims ? rawClaims.evidenceTier : undefined;

	if (purpose !== SUBMIT_TOKEN_PURPOSE) {
		return { ok: false, reason: "Wrong token purpose" };
	}
	if (typeof exp !== "number" || exp < nowSec) {
		return { ok: false, reason: "Token expired" };
	}
	if (typeof iat !== "number" || iat > nowSec + 60) {
		return { ok: false, reason: "Invalid token issue time" };
	}
	if (canonicalUrl !== expectedCanonicalUrl) {
		return { ok: false, reason: "Token URL mismatch" };
	}
	if (evidenceTier !== "handshake_verified" && evidenceTier !== "oauth_mcp_strict") {
		return { ok: false, reason: "Invalid evidence tier" };
	}
	if (typeof jti !== "string" || typeof scannerVersion !== "string") {
		return { ok: false, reason: "Invalid token payload" };
	}

	return {
		ok: true,
		claims: { iat, exp, jti, purpose, scannerVersion, canonicalUrl, evidenceTier },
	};
}
