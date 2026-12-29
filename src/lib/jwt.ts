import { base64UrlToBytes, bytesToBase64Url, bytesToUtf8, utf8ToBytes } from "./crypto";
import { unauthorized } from "./http";
import { isPlainObject } from "./validation";

const JWT_ALGORITHM = "HS256";

export interface AuthUser {
	id: string;
	username: string;
	tokenVersion: number;
}

export interface JwtClaims {
	sub: string;
	username: string;
	iat: number;
	exp: number;
	tv: number;
}

type JwtClaimValue =
	| string
	| number
	| boolean
	| null
	| undefined
	| Array<JwtClaimValue>
	| { [key: string]: JwtClaimValue };

interface JwtPayloadObject {
	[key: string]: JwtClaimValue;
}

export function extractBearerToken(request: Request): string {
	const header = request.headers.get("authorization");
	if (header === null || header.trim() === "") {
		throw unauthorized("token_missing");
	}
	const trimmed = header.trim();
	const match = /^Bearer[ \t]+(\S+)$/i.exec(trimmed);
	if (!match) {
		if (/^Bearer$/i.test(trimmed)) {
			throw unauthorized("token_missing");
		}
		throw unauthorized("invalid_token");
	}
	return match[1];
}

function parseClaimsObject(payload: JwtPayloadObject): JwtClaims | null {
	const sub = payload.sub;
	const username = payload.username;
	const iat = payload.iat;
	const exp = payload.exp;
	const tv = payload.tv;
	if (
		typeof sub !== "string" ||
		sub.length === 0 ||
		typeof username !== "string" ||
		username.length === 0 ||
		typeof iat !== "number" ||
		!Number.isFinite(iat) ||
		typeof exp !== "number" ||
		!Number.isFinite(exp) ||
		typeof tv !== "number" ||
		!Number.isInteger(tv)
	) {
		return null;
	}
	return { sub, username, iat, exp, tv };
}

function decodeJsonSegment(segment: string): JwtPayloadObject | null {
	const bytes = base64UrlToBytes(segment);
	if (!bytes) {
		return null;
	}
	try {
		const parsed: unknown = JSON.parse(bytesToUtf8(bytes));
		return isPlainObject(parsed) ? parsed : null;
	} catch {
		return null;
	}
}

async function importHmacKey(
	secret: Uint8Array,
	usage: Array<"sign" | "verify">,
): Promise<CryptoKey> {
	return crypto.subtle.importKey(
		"raw",
		new Uint8Array(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		usage,
	);
}

export async function signJwtToken(
	claims: { sub: string; username: string; tv: number; exp: number },
	secret: Uint8Array,
): Promise<string> {
	const headerB64 = bytesToBase64Url(
		utf8ToBytes(JSON.stringify({ alg: JWT_ALGORITHM, typ: "JWT" })),
	);
	const payload: JwtClaims = {
		sub: claims.sub,
		username: claims.username,
		tv: claims.tv,
		iat: Math.floor(Date.now() / 1000),
		exp: claims.exp,
	};
	const payloadB64 = bytesToBase64Url(utf8ToBytes(JSON.stringify(payload)));
	const signingInput = `${headerB64}.${payloadB64}`;
	const key = await importHmacKey(secret, ["sign"]);
	const sig = new Uint8Array(
		await crypto.subtle.sign("HMAC", key, new Uint8Array(utf8ToBytes(signingInput))),
	);
	return `${signingInput}.${bytesToBase64Url(sig)}`;
}

export async function verifyJwtToken(token: string, secret: Uint8Array): Promise<JwtClaims> {
	const parts = token.split(".");
	if (parts.length !== 3) {
		throw unauthorized("invalid_token");
	}
	const [headerB64, payloadB64, sigB64] = parts;
	if (!headerB64 || !payloadB64 || !sigB64) {
		throw unauthorized("invalid_token");
	}
	const header = decodeJsonSegment(headerB64);
	if (!header || header.alg !== JWT_ALGORITHM || header.crit !== undefined) {
		throw unauthorized("invalid_token");
	}
	const sigBytes = base64UrlToBytes(sigB64);
	if (!sigBytes || sigBytes.byteLength !== 32) {
		throw unauthorized("invalid_token");
	}
	let validSignature: boolean;
	try {
		const key = await importHmacKey(secret, ["verify"]);
		validSignature = await crypto.subtle.verify(
			"HMAC",
			key,
			new Uint8Array(sigBytes),
			new Uint8Array(utf8ToBytes(`${headerB64}.${payloadB64}`)),
		);
	} catch {
		throw unauthorized("invalid_token");
	}
	if (!validSignature) {
		throw unauthorized("invalid_token");
	}
	const payload = decodeJsonSegment(payloadB64);
	if (!payload) {
		throw unauthorized("invalid_token");
	}
	const claims = parseClaimsObject(payload);
	if (!claims) {
		throw unauthorized("invalid_token");
	}
	const nowSec = Math.floor(Date.now() / 1000);
	const nbf = payload.nbf;
	if (nbf !== undefined && (typeof nbf !== "number" || !Number.isFinite(nbf) || nbf > nowSec)) {
		throw unauthorized("invalid_token");
	}
	if (claims.exp <= nowSec) {
		throw unauthorized("token_expired");
	}
	return claims;
}

export async function authenticateRequest(
	request: Request,
	db: D1Database,
	secret: Uint8Array,
): Promise<AuthUser> {
	const token = extractBearerToken(request);
	const payload = await verifyJwtToken(token, secret);
	const row = await db
		.prepare("SELECT id, username, token_version, disabled FROM users WHERE id = ?")
		.bind(payload.sub)
		.first<{
			id: string;
			username: string;
			token_version: number;
			disabled: number;
		}>();
	if (!row || row.disabled !== 0 || row.token_version !== payload.tv) {
		throw unauthorized("invalid_token");
	}
	return {
		id: row.id,
		username: row.username,
		tokenVersion: row.token_version,
	};
}
