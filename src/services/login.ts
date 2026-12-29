import type { AppConfig } from "../config";
import { sha256Hex } from "../lib/crypto";
import { invalidCredentials, invalidRequest, rateLimited } from "../lib/http";
import { verifyDummyPassword, verifyPassword } from "../lib/password";
import { isValidPasswordString, normalizeUsername, utcSecondsToIso } from "../lib/validation";
import type { JsonObject } from "../lib/validation";

interface LoginDeps {
	db: D1Database;
	config: AppConfig;
	signToken: (claims: {
		sub: string;
		username: string;
		tv: number;
		exp: number;
	}) => Promise<string>;
	request: Request;
}

interface UserRow {
	id: string;
	username: string;
	password_hash: string;
	token_version: number;
	disabled: number;
}

interface RateLimitRow {
	window_start: number;
	failures: number;
	blocked_until: number;
}

export function getClientIp(request: Request): string {
	const cfIp = request.headers.get("cf-connecting-ip");
	if (cfIp && cfIp.trim()) {
		return cfIp.trim();
	}
	const forwarded = request.headers.get("x-forwarded-for");
	if (forwarded) {
		const first = forwarded.split(",")[0]?.trim();
		if (first) {
			return first;
		}
	}
	return "unknown";
}

function rateLimitKey(ip: string, username: string): Promise<string> {
	return sha256Hex(`${ip}\u0000${username}`);
}

async function recordFailedLogin(
	db: D1Database,
	key: string,
	nowSec: number,
	config: AppConfig,
): Promise<void> {
	const windowCutoff = nowSec - config.loginWindowSeconds;
	await db
		.prepare(
			`INSERT INTO login_rate_limits (rate_key, window_start, failures, blocked_until)
			 VALUES (?1, ?2, 1, 0)
			 ON CONFLICT(rate_key) DO UPDATE SET
			   window_start = CASE
			     WHEN login_rate_limits.window_start <= ?3
			       OR (login_rate_limits.blocked_until > 0 AND login_rate_limits.blocked_until <= ?2)
			     THEN ?2 ELSE login_rate_limits.window_start END,
			   failures = CASE
			     WHEN login_rate_limits.window_start <= ?3
			       OR (login_rate_limits.blocked_until > 0 AND login_rate_limits.blocked_until <= ?2)
			     THEN 1 ELSE login_rate_limits.failures + 1 END,
			   blocked_until = CASE
			     WHEN login_rate_limits.window_start <= ?3
			       OR (login_rate_limits.blocked_until > 0 AND login_rate_limits.blocked_until <= ?2)
			     THEN CASE WHEN 1 >= ?4 THEN ?2 + ?5 ELSE 0 END
			     ELSE CASE WHEN login_rate_limits.failures + 1 >= ?4 THEN ?2 + ?5 ELSE login_rate_limits.blocked_until END
			   END`,
		)
		.bind(key, nowSec, windowCutoff, config.loginMaxFailures, config.loginBlockSeconds)
		.run();
}

export async function handleLogin(body: JsonObject, deps: LoginDeps): Promise<Response> {
	const username = normalizeUsername(body.username);
	const passwordValue = body.password;
	if (username === null || !isValidPasswordString(passwordValue)) {
		throw invalidRequest("Invalid username or password format.");
	}
	const password = passwordValue;
	const db = deps.db;
	const config = deps.config;
	const nowSec = Math.floor(Date.now() / 1000);
	const key = await rateLimitKey(getClientIp(deps.request), username);

	const rateRow = await db
		.prepare(
			"SELECT window_start, failures, blocked_until FROM login_rate_limits WHERE rate_key = ?",
		)
		.bind(key)
		.first<RateLimitRow>();
	if (rateRow && rateRow.blocked_until > nowSec) {
		throw rateLimited(rateRow.blocked_until - nowSec);
	}

	const user = await db
		.prepare(
			"SELECT id, username, password_hash, token_version, disabled FROM users WHERE username = ?",
		)
		.bind(username)
		.first<UserRow>();

	let valid = false;
	if (user && user.disabled === 0) {
		valid = await verifyPassword(password, user.password_hash);
	} else {
		// Unknown or disabled account: burn the same Argon2id work to reduce
		// timing differences, and never reveal whether the username exists.
		await verifyDummyPassword(password);
	}

	if (!valid || !user) {
		await recordFailedLogin(db, key, nowSec, config);
		throw invalidCredentials();
	}

	await db.prepare("DELETE FROM login_rate_limits WHERE rate_key = ?").bind(key).run();

	const expSec = nowSec + config.tokenTtlSeconds;
	const token = await deps.signToken({
		sub: user.id,
		username: user.username,
		tv: user.token_version,
		exp: expSec,
	});
	return new Response(
		JSON.stringify({
			token,
			tokenType: "Bearer",
			expiresAtUtc: utcSecondsToIso(expSec),
		}),
		{
			status: 200,
			headers: {
				"content-type": "application/json; charset=utf-8",
				"cache-control": "no-store",
			},
		},
	);
}
