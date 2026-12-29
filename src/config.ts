export interface AppConfig {
	jwtKey: Uint8Array;
	tokenTtlSeconds: number;
	loginMaxFailures: number;
	loginWindowSeconds: number;
	loginBlockSeconds: number;
}

function parsePositiveInt(
	raw: string | undefined,
	fallback: number,
	min: number,
	max: number,
): number {
	if (raw === undefined) {
		return fallback;
	}
	const value = Number(raw);
	if (!Number.isInteger(value) || value < min || value > max) {
		return fallback;
	}
	return value;
}

export function loadConfig(env: Env): AppConfig {
	if (!env.DB) {
		throw new Error("Missing D1 binding: DB. Configure the database binding in wrangler.jsonc.");
	}
	if (typeof env.JWT_SECRET !== "string" || env.JWT_SECRET.length === 0) {
		throw new Error(
			"Missing JWT_SECRET secret. Set it with `wrangler secret put JWT_SECRET` or in .dev.vars for local development.",
		);
	}
	const jwtKey = new TextEncoder().encode(env.JWT_SECRET);
	if (jwtKey.byteLength < 32) {
		throw new Error("JWT_SECRET must be at least 32 bytes (256 bits) of random data.");
	}
	return {
		jwtKey,
		tokenTtlSeconds: parsePositiveInt(env.TOKEN_TTL_SECONDS, 3600, 60, 604_800),
		loginMaxFailures: parsePositiveInt(env.LOGIN_MAX_FAILURES, 5, 1, 100),
		loginWindowSeconds: parsePositiveInt(env.LOGIN_WINDOW_SECONDS, 900, 10, 86_400),
		loginBlockSeconds: parsePositiveInt(env.LOGIN_BLOCK_SECONDS, 900, 1, 86_400),
	};
}
