import { env } from "cloudflare:workers";
import { describe, expect, it } from "vite-plus/test";
import { sha256Hex } from "../src/lib/crypto";
import {
	api,
	asJsonObject,
	createUser,
	DEFAULT_PASSWORD,
	errorCode,
	fieldNumber,
	fieldString,
	hex32,
	login,
	loginToken,
	parsePullBody,
	pull,
	pullAll,
	push,
	pushResults,
	randomHex,
	send,
	status,
	TEST_JWT_SECRET,
	uniqueUsername,
	userCount,
} from "./helpers";
import type { JsonObject, PushChange } from "./helpers";

function b64urlBytes(bytes: Uint8Array): string {
	let binary = "";
	for (const byte of bytes) {
		binary += String.fromCharCode(byte);
	}
	return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll(/=+$/g, "");
}

function b64url(value: string): string {
	return b64urlBytes(new TextEncoder().encode(value));
}

function decodeJwtPayload(token: string): JsonObject {
	const parts = token.split(".");
	if (parts.length !== 3) {
		throw new Error("Expected a 3-part JWT.");
	}
	const padded = parts[1].replaceAll("-", "+").replaceAll("_", "/");
	const padLen = (4 - (padded.length % 4)) % 4;
	const binary = atob(`${padded}${"=".repeat(padLen)}`);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		bytes[i] = binary.charCodeAt(i);
	}
	const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
	return asJsonObject(parsed);
}

async function signHs256Jwt(payload: JsonObject, secretText: string): Promise<string> {
	const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
	const body = b64url(JSON.stringify(payload));
	const data = new TextEncoder().encode(`${header}.${body}`);
	const key = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(secretText),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, data));
	return `${header}.${body}.${b64urlBytes(sig)}`;
}

async function decompressText(response: Response, format: "gzip" | "deflate"): Promise<string> {
	if (!response.body) {
		throw new Error("Expected response body.");
	}
	const stream = response.body.pipeThrough(new DecompressionStream(format));
	return new Response(stream).text();
}

function makeChange(
	overrides: Partial<PushChange> &
		Pick<PushChange, "changeId" | "entityType" | "entityId" | "operation">,
): PushChange {
	return {
		changedAtUtc: "2026-12-30T14:22:05.0000000Z",
		...overrides,
	};
}

function listPayload(id: string, name: string, extra: JsonObject = {}): JsonObject {
	return {
		id,
		name,
		groupId: "",
		sortOrder: 1,
		colorKey: "blue",
		iconKey: "list",
		backgroundImagePath: String.raw`C:\Users\local\bg.png`,
		createdAt: "2026-12-30T09:00:00",
		updatedAtUtc: "2026-12-30T14:22:05.0000000Z",
		...extra,
	};
}

function groupPayload(id: string, name: string, extra: JsonObject = {}): JsonObject {
	return {
		id,
		name,
		sortOrder: 0,
		isCollapsed: false,
		createdAt: "2026-12-30T09:00:00",
		updatedAtUtc: "2026-12-30T14:22:05.0000000Z",
		...extra,
	};
}

function taskPayload(
	id: string,
	listId: string,
	title: string,
	extra: JsonObject = {},
): JsonObject {
	return {
		id,
		listId,
		groupName: "Work",
		priority: 2,
		title,
		notes: "line 1\nline 2",
		isCompleted: false,
		isImportant: true,
		isMyDay: false,
		dueDate: "2026-12-30T18:30:00",
		reminder: "2026-12-30T17:30:00",
		completedAt: "",
		createdAt: "2026-12-30T09:00:00",
		updatedAtUtc: "2026-12-30T14:22:05.0000000Z",
		repeatKey: "none",
		steps: [
			{ id: "step-1", title: "First step", isCompleted: false },
			{ id: "step-2", title: "Second step", isCompleted: true },
		],
		attachments: [{ id: "att-1", fileName: "report.pdf", sizeText: "12 KB" }],
		...extra,
	};
}

function entityMap<T extends { entityId: string }>(changes: Array<T>) {
	return new Map(changes.map((c) => [c.entityId, c]));
}

describe("login and authentication", () => {
	it("logs in with valid credentials and rejects bad ones generically", async () => {
		const user = await createUser(uniqueUsername("alice"));
		const ok = await login(user.username.toUpperCase(), user.password);
		expect(ok.status).toBe(200);
		expect(ok.headers.get("cache-control")).toBe("no-store");
		expect(ok.body.tokenType).toBe("Bearer");
		const storedHash = await env.DB.prepare("SELECT password_hash FROM users WHERE id = ?")
			.bind(user.id)
			.first<{ password_hash: string }>();
		expect(storedHash?.password_hash).toMatch(
			/^\$pbkdf2-sha256\$i=100000\$[0-9a-f]{32}\$[0-9a-f]{64}$/,
		);

		const token = fieldString(ok.body, "token");
		const claims = decodeJwtPayload(token);
		expect(claims.sub).toBe(user.id);
		expect(claims.username).toBe(user.username);
		expect(claims.tv).toBe(1);
		const iat = fieldNumber(claims, "iat");
		const exp = fieldNumber(claims, "exp");
		expect(exp).toBeGreaterThan(iat);
		const expectedExpiry = new Date(exp * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
		expect(ok.body.expiresAtUtc).toBe(expectedExpiry);

		const wrong = await login(user.username, "wrong password here");
		expect(wrong.status).toBe(401);
		expect(errorCode(wrong)).toBe("invalid_credentials");
		expect(wrong.body).toEqual({
			error: {
				code: "invalid_credentials",
				message: "Invalid username or password.",
			},
		});

		const unknownName = uniqueUsername("ghost");
		const unknown = await login(unknownName, "does not matter");
		expect(unknown.status).toBe(401);
		expect(unknown.body).toEqual(wrong.body);
		expect(await userCount(unknownName)).toBe(0);

		const badFormat = await login("Bad Name!", "short");
		expect(badFormat.status).toBe(400);
		expect(errorCode(badFormat)).toBe("invalid_request");
	});

	it("rate-limits failed logins per IP and username", async () => {
		const user = await createUser(uniqueUsername("limited"));
		const ipHeaders = { "cf-connecting-ip": "203.0.113.77" };
		for (let i = 0; i < 5; i++) {
			const failed = await login(user.username, "definitely wrong", ipHeaders);
			expect(failed.status).toBe(401);
			expect(errorCode(failed)).toBe("invalid_credentials");
		}
		const blocked = await login(user.username, user.password, ipHeaders);
		expect(blocked.status).toBe(429);
		expect(errorCode(blocked)).toBe("rate_limited");
		expect(Number(blocked.headers.get("retry-after"))).toBeGreaterThan(0);
		expect(blocked.headers.get("cache-control")).toBe("no-store");

		// A different IP has its own bucket.
		const otherIp = await login(user.username, user.password, {
			"cf-connecting-ip": "203.0.113.78",
		});
		expect(otherIp.status).toBe(200);
	});

	it("returns precise 401 codes for missing, invalid, expired, tampered, and alg:none tokens", async () => {
		const user = await createUser(uniqueUsername("tokens"));
		const token = await loginToken(user);
		expect((await status(token)).status).toBe(200);

		const missing = await status("");
		// send() only sets the header when token !== undefined; empty string is a garbage bearer value.
		expect(missing.status).toBe(401);
		const noHeader = await api("QUERY", { body: { op: "status" } });
		expect(noHeader.status).toBe(401);
		expect(errorCode(noHeader)).toBe("token_missing");

		const bareBearer = await api("QUERY", {
			body: { op: "status" },
			headers: { authorization: "Bearer" },
		});
		expect(bareBearer.status).toBe(401);
		expect(errorCode(bareBearer)).toBe("token_missing");

		const garbage = await status("this is not a jwt");
		expect(garbage.status).toBe(401);
		expect(errorCode(garbage)).toBe("invalid_token");

		const now = Math.floor(Date.now() / 1000);
		const expired = await signHs256Jwt(
			{
				sub: user.id,
				username: user.username,
				tv: 1,
				iat: now - 7200,
				exp: now - 3600,
			},
			TEST_JWT_SECRET,
		);
		const expiredRes = await status(expired);
		expect(expiredRes.status).toBe(401);
		expect(errorCode(expiredRes)).toBe("token_expired");

		const tamperedExpired = `${expired.slice(0, -1)}${expired.endsWith("a") ? "b" : "a"}`;
		const tamperedExpiredRes = await status(tamperedExpired);
		expect(tamperedExpiredRes.status).toBe(401);
		expect(errorCode(tamperedExpiredRes)).toBe("invalid_token");

		const futureNbf = await signHs256Jwt(
			{
				sub: user.id,
				username: user.username,
				tv: 1,
				iat: now,
				nbf: now + 3600,
				exp: now + 7200,
			},
			TEST_JWT_SECRET,
		);
		const futureNbfRes = await status(futureNbf);
		expect(futureNbfRes.status).toBe(401);
		expect(errorCode(futureNbfRes)).toBe("invalid_token");

		const tampered = `${token.slice(0, -1)}${token.endsWith("a") ? "b" : "a"}`;
		const tamperedRes = await status(tampered);
		expect(tamperedRes.status).toBe(401);
		expect(errorCode(tamperedRes)).toBe("invalid_token");

		const noneHeader = b64url(JSON.stringify({ alg: "none", typ: "JWT" }));
		const nonePayload = b64url(
			JSON.stringify({
				sub: user.id,
				username: user.username,
				iat: now,
				exp: now + 3600,
				tv: 1,
			}),
		);
		const noneRes = await status(`${noneHeader}.${nonePayload}.`);
		expect(noneRes.status).toBe(401);
		expect(errorCode(noneRes)).toBe("invalid_token");

		const wrongKey = await signHs256Jwt(
			{
				sub: user.id,
				username: user.username,
				tv: 1,
				iat: now,
				exp: now + 3600,
			},
			"a-different-secret-that-is-long-enough-123456",
		);
		const wrongKeyRes = await status(wrongKey);
		expect(wrongKeyRes.status).toBe(401);
		expect(errorCode(wrongKeyRes)).toBe("invalid_token");
	});

	it("invalidates old tokens immediately when token_version is bumped", async () => {
		const user = await createUser(uniqueUsername("reset"));
		const oldToken = await loginToken(user);
		expect((await status(oldToken)).status).toBe(200);

		await env.DB.prepare("UPDATE users SET token_version = token_version + 1 WHERE id = ?")
			.bind(user.id)
			.run();

		const stale = await status(oldToken);
		expect(stale.status).toBe(401);
		expect(errorCode(stale)).toBe("invalid_token");

		const fresh = await login(user.username, user.password);
		expect(fresh.status).toBe(200);
		const freshToken = fieldString(fresh.body, "token");
		const claims = decodeJwtPayload(freshToken);
		expect(claims.tv).toBe(2);
		expect((await status(freshToken)).status).toBe(200);
	});

	it("rejects tokens for disabled users and does not reveal the account", async () => {
		const user = await createUser(uniqueUsername("disabled"), DEFAULT_PASSWORD, {
			disabled: true,
		});
		const response = await login(user.username, user.password);
		expect(response.status).toBe(401);
		expect(response.body).toEqual({
			error: {
				code: "invalid_credentials",
				message: "Invalid username or password.",
			},
		});
	});
});

describe("single URL routing, methods, status, and errors", () => {
	it("serves QUERY status and rejects method/op mismatches and unsupported versions", async () => {
		const user = await createUser(uniqueUsername("routing"));
		const token = await loginToken(user);

		const ok = await status(token, { apiVersion: 1 });
		expect(ok.status).toBe(200);
		expect(ok.headers.get("cache-control")).toBe("no-store");
		expect(ok.body.username).toBe(user.username);
		expect(ok.body.cursor).toBe(0);
		expect(typeof ok.body.serverTimeUtc).toBe("string");
		expect(ok.body.serverTimeUtc).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$/);

		const unknownOp = await api("QUERY", { token, body: { op: "nope" } });
		expect(unknownOp.status).toBe(400);
		expect(errorCode(unknownOp)).toBe("invalid_request");

		const queryLogin = await api("QUERY", {
			body: { op: "login", username: user.username, password: user.password },
		});
		expect(queryLogin.status).toBe(400);
		expect(errorCode(queryLogin)).toBe("invalid_request");

		const queryNoToken = await api("QUERY", { body: { op: "status" } });
		expect(queryNoToken.status).toBe(401);
		expect(errorCode(queryNoToken)).toBe("token_missing");

		const queryPush = await api("QUERY", {
			token,
			body: { op: "push", deviceId: randomHex(16), changes: [] },
		});
		expect(queryPush.status).toBe(400);
		expect(errorCode(queryPush)).toBe("invalid_request");

		const postStatus = await api("POST", {
			token,
			body: { op: "status" },
		});
		expect(postStatus.status).toBe(400);
		expect(errorCode(postStatus)).toBe("invalid_request");

		const postPull = await api("POST", {
			token,
			body: { op: "pull", since: 0 },
		});
		expect(postPull.status).toBe(400);
		expect(errorCode(postPull)).toBe("invalid_request");

		const badVersion = await status(token, { apiVersion: 2 });
		expect(badVersion.status).toBe(400);
		expect(errorCode(badVersion)).toBe("unsupported_api_version");

		const loginBadVersion = await api("POST", {
			body: {
				op: "login",
				username: user.username,
				password: user.password,
				apiVersion: 99,
			},
		});
		expect(loginBadVersion.status).toBe(400);
		expect(errorCode(loginBadVersion)).toBe("unsupported_api_version");
	});

	it("returns 405 with Allow for disallowed methods and 404 for every other path", async () => {
		for (const method of ["GET", "PUT", "PATCH"]) {
			const response = await send(method);
			expect(response.status).toBe(405);
			expect(response.headers.get("allow")).toBe("QUERY, POST, DELETE");
			expect(response.headers.get("cache-control")).toBe("no-store");
			const body = asJsonObject(await response.json());
			expect(errorCode({ status: 405, headers: response.headers, body })).toBe(
				"method_not_allowed",
			);
		}
		const head = await send("HEAD");
		expect(head.status).toBe(405);
		expect(head.headers.get("allow")).toBe("QUERY, POST, DELETE");
		expect(head.headers.get("cache-control")).toBe("no-store");

		for (const path of ["/api", "/login", "/health", "/sync", "/v1"]) {
			const response = await api("GET", { url: `https://todoly.test${path}` });
			expect(response.status).toBe(404);
			expect(errorCode(response)).toBe("not_found");
			expect(response.headers.get("cache-control")).toBe("no-store");
		}
		const postPath = await api("POST", {
			url: "https://todoly.test/api",
			body: { op: "login", username: "a", password: "b" },
		});
		expect(postPath.status).toBe(404);

		const teapot = await send("GET", { url: "https://todoly.test/teapot" });
		expect(teapot.status).toBe(418);
		expect(await teapot.text()).toBe("I'm a teapot!");
		expect(teapot.headers.get("cache-control")).toBe("no-store");

		const preflight = await send("OPTIONS", {
			headers: {
				origin: "https://app.example.com",
				"access-control-request-method": "QUERY",
				"access-control-request-headers": "authorization, content-type",
			},
		});
		expect(preflight.status).toBe(204);
		expect(preflight.headers.get("access-control-allow-origin")).toBe("https://app.example.com");
		const allowedMethods = preflight.headers.get("access-control-allow-methods");
		for (const method of ["QUERY", "POST", "DELETE"]) {
			expect(allowedMethods).toContain(method);
		}
		expect(preflight.headers.get("cache-control")).toBe("no-store");
	});
});

describe("push, pull, idempotency, and opacity", () => {
	it("returns an empty pull for a fresh account", async () => {
		const user = await createUser(uniqueUsername("fresh"));
		const token = await loginToken(user);
		const response = await pull(token, 0);
		expect(response.status).toBe(200);
		expect(response.headers.get("cache-control")).toBe("no-store");
		expect(response.body).toEqual({ cursor: 0, hasMore: false, changes: [] });
	});

	it("pushes entities, preserves payloads byte-for-byte, and is idempotent on retry", async () => {
		const user = await createUser(uniqueUsername("opaque"));
		const token = await loginToken(user);
		const groupId = hex32(0x1_01);
		const listId = hex32(0x1_02);
		const taskId = hex32(0x1_03);
		const deviceId = randomHex(16);

		const group = groupPayload(groupId, "Projects", {
			extraGroupField: { nested: true, values: [1, 2, 3] },
		});
		const list = listPayload(listId, "Sprint", {
			groupId,
			unknownListField: "round-trip me",
		});
		const task = taskPayload(taskId, listId, "Ship sync backend", {
			neverHeardOfIt: { deep: ["a", null, true, 4.5] },
		});
		const changes = [
			makeChange({
				changeId: "0".repeat(31) + "1",
				entityType: "ListGroup",
				entityId: groupId,
				operation: "upsert",
				changedAtUtc: "2026-12-30T14:20:01Z",
				payload: group,
			}),
			makeChange({
				changeId: "0".repeat(31) + "2",
				entityType: "List",
				entityId: listId,
				operation: "upsert",
				changedAtUtc: "2026-12-30T14:20:02.5Z",
				payload: list,
			}),
			makeChange({
				changeId: "0".repeat(31) + "3",
				entityType: "Task",
				entityId: taskId,
				operation: "upsert",
				changedAtUtc: "2026-12-30T14:22:05.1234567Z",
				payload: task,
			}),
		];

		const first = await push(token, changes, deviceId, {
			extraEnvelopeField: "ignored",
		});
		const firstResults = pushResults(first);
		expect(firstResults).toEqual([
			{ changeId: changes[0].changeId, status: "applied", serverSeq: 1 },
			{ changeId: changes[1].changeId, status: "applied", serverSeq: 2 },
			{ changeId: changes[2].changeId, status: "applied", serverSeq: 3 },
		]);

		const pulled = await pull(token, 0);
		expect(pulled.status).toBe(200);
		expect(pulled.headers.get("cache-control")).toBe("no-store");
		const body = parsePullBody(pulled.body);
		expect(body.cursor).toBe(3);
		expect(body.hasMore).toBe(false);
		expect(body.changes).toHaveLength(3);
		expect(body.changes.map((c) => c.seq)).toEqual([1, 2, 3]);
		expect(body.changes.map((c) => c.entityId)).toEqual([groupId, listId, taskId]);
		expect(body.changes.map((c) => c.operation)).toEqual(["upsert", "upsert", "upsert"]);
		expect(body.changes[0].changedAtUtc).toBe("2026-12-30T14:20:01.0000000Z");
		expect(body.changes[1].changedAtUtc).toBe("2026-12-30T14:20:02.5000000Z");
		expect(body.changes[2].changedAtUtc).toBe("2026-12-30T14:22:05.1234567Z");
		const byId = entityMap(body.changes);
		expect(byId.get(groupId)!.payload).toEqual(group);
		expect(byId.get(listId)!.payload).toEqual(list);
		expect(byId.get(taskId)!.payload).toEqual(task);
		expect(byId.get(listId)?.payload?.backgroundImagePath).toBe(String.raw`C:\Users\local\bg.png`);
		expect(byId.get(taskId)?.payload?.dueDate).toBe("2026-12-30T18:30:00");

		const retry = await push(token, changes, deviceId);
		expect(pushResults(retry)).toEqual(firstResults);
		const statusAfter = await status(token);
		expect(statusAfter.body.cursor).toBe(3);

		const countChanges = await env.DB.prepare("SELECT COUNT(*) AS n FROM changes WHERE user_id = ?")
			.bind(user.id)
			.first<{ n: number }>();
		const countProcessed = await env.DB.prepare(
			"SELECT COUNT(*) AS n FROM processed_changes WHERE user_id = ?",
		)
			.bind(user.id)
			.first<{ n: number }>();
		expect(countChanges?.n).toBe(3);
		expect(countProcessed?.n).toBe(3);

		const empty = await push(token, []);
		expect(empty.status).toBe(200);
		expect(empty.body).toEqual({ results: [] });
		expect((await status(token)).body.cursor).toBe(3);

		const noNew = await pull(token, 3);
		expect(noNew.body).toEqual({ cursor: 3, hasMore: false, changes: [] });
	});
});

async function seedListAndTask(username: string, listId = hex32(0x2_01), taskId = hex32(0x2_02)) {
	const user = await createUser(username);
	const token = await loginToken(user);
	const response = await push(token, [
		makeChange({
			changeId: randomHex(16),
			entityType: "List",
			entityId: listId,
			operation: "upsert",
			changedAtUtc: "2026-12-30T10:00:00.0000000Z",
			payload: listPayload(listId, "Base list"),
		}),
		makeChange({
			changeId: randomHex(16),
			entityType: "Task",
			entityId: taskId,
			operation: "upsert",
			changedAtUtc: "2026-12-30T10:00:01.0000000Z",
			payload: taskPayload(taskId, listId, "Base task"),
		}),
	]);
	expect(pushResults(response).every((r) => r.status === "applied")).toBe(true);
	return { user, token, listId, taskId };
}

describe("conflict resolution", () => {
	it("is order-independent for different timestamps and ignores the older edit with authority", async () => {
		const older: PushChange = {
			changeId: "a".repeat(32),
			entityType: "Task",
			entityId: hex32(0x2_02),
			operation: "upsert",
			changedAtUtc: "2026-12-30T11:00:00.0000000Z",
			payload: taskPayload(hex32(0x2_02), hex32(0x2_01), "Older device"),
		};
		const newer: PushChange = {
			changeId: "b".repeat(32),
			entityType: "Task",
			entityId: hex32(0x2_02),
			operation: "upsert",
			changedAtUtc: "2026-12-30T12:00:00.0000000Z",
			payload: taskPayload(hex32(0x2_02), hex32(0x2_01), "Newer device"),
		};

		const first = await seedListAndTask(uniqueUsername("order1"));
		const newerFirst = await push(first.token, [newer]);
		const newerFirstResult = pushResults(newerFirst)[0];
		expect(newerFirstResult.status).toBe("applied");
		const olderAfter = await push(first.token, [older]);
		const olderResult = pushResults(olderAfter)[0];
		expect(olderResult.status).toBe("ignored");
		expect(olderResult.serverSeq).toBe(newerFirstResult.serverSeq);
		expect(olderResult.authoritative?.operation).toBe("upsert");
		expect(olderResult.authoritative?.payload?.title).toBe("Newer device");
		const finalFirst = await pullAll(first.token);
		const finalTaskFirst = finalFirst.changes.find((c) => c.entityId === first.taskId)!;
		expect(finalTaskFirst.payload?.title).toBe("Newer device");

		const second = await seedListAndTask(uniqueUsername("order2"));
		const olderFirst = await push(second.token, [older]);
		expect(pushResults(olderFirst)[0].status).toBe("applied");
		const newerAfter = await push(second.token, [newer]);
		expect(pushResults(newerAfter)[0].status).toBe("applied");
		const finalSecond = await pullAll(second.token);
		const finalTaskSecond = finalSecond.changes.find((c) => c.entityId === second.taskId)!;
		expect(finalTaskSecond.payload).toEqual(finalTaskFirst.payload);
		expect(finalTaskSecond.changedAtUtc).toBe(newer.changedAtUtc);

		const third = await seedListAndTask(uniqueUsername("order3"));
		const batchNewerFirst = await push(third.token, [newer, older]);
		const batchNewerResults = pushResults(batchNewerFirst);
		expect(batchNewerResults[0].status).toBe("applied");
		expect(batchNewerResults[1].status).toBe("ignored");
		expect(batchNewerResults[1].authoritative?.payload?.title).toBe("Newer device");
	});

	it("breaks exact timestamp ties with delete over upsert, then greater changeId", async () => {
		const ts = "2026-12-30T13:00:00.0000000Z";
		const lowUpsert: PushChange = {
			changeId: "1".repeat(32),
			entityType: "Task",
			entityId: hex32(0x2_02),
			operation: "upsert",
			changedAtUtc: ts,
			payload: taskPayload(hex32(0x2_02), hex32(0x2_01), "Low ID upsert"),
		};
		const highUpsert: PushChange = {
			changeId: "f".repeat(32),
			entityType: "Task",
			entityId: hex32(0x2_02),
			operation: "upsert",
			changedAtUtc: ts,
			payload: taskPayload(hex32(0x2_02), hex32(0x2_01), "High ID upsert"),
		};
		const del: PushChange = {
			changeId: "0".repeat(32),
			entityType: "Task",
			entityId: hex32(0x2_02),
			operation: "delete",
			changedAtUtc: ts,
		};

		const upsertUser1 = await seedListAndTask(uniqueUsername("tie-upsert-1"));
		await push(upsertUser1.token, [lowUpsert, highUpsert]);
		let task = (await pullAll(upsertUser1.token)).changes.find(
			(c) => c.entityId === upsertUser1.taskId,
		)!;
		expect(task.payload?.title).toBe("High ID upsert");
		expect(task.changedAtUtc).toBe(ts);

		const upsertUser2 = await seedListAndTask(uniqueUsername("tie-upsert-2"));
		await push(upsertUser2.token, [highUpsert, lowUpsert]);
		const tieResults = pushResults(await push(upsertUser2.token, [lowUpsert]));
		expect(tieResults[0].status).toBe("ignored");
		expect(tieResults[0].authoritative?.payload?.title).toBe("High ID upsert");
		task = (await pullAll(upsertUser2.token)).changes.find(
			(c) => c.entityId === upsertUser2.taskId,
		)!;
		expect(task.payload?.title).toBe("High ID upsert");

		const deleteUser1 = await seedListAndTask(uniqueUsername("tie-del-1"));
		await push(deleteUser1.token, [highUpsert, del]);
		let finalDelete = (await pullAll(deleteUser1.token)).changes.find(
			(c) => c.entityId === deleteUser1.taskId,
		)!;
		expect(finalDelete.operation).toBe("delete");
		expect(finalDelete.payload).toBeNull();

		const deleteUser2 = await seedListAndTask(uniqueUsername("tie-del-2"));
		const delFirst = await push(deleteUser2.token, [del]);
		expect(pushResults(delFirst)[0].status).toBe("applied");
		const upsertAfterDelete = await push(deleteUser2.token, [highUpsert]);
		const ignored = pushResults(upsertAfterDelete)[0];
		expect(ignored.status).toBe("ignored");
		expect(ignored.authoritative?.operation).toBe("delete");
		expect(ignored.authoritative?.payload).toBeNull();
		finalDelete = (await pullAll(deleteUser2.token)).changes.find(
			(c) => c.entityId === deleteUser2.taskId,
		)!;
		expect(finalDelete.operation).toBe("delete");
	});

	it("propagates deletes via pull, ignores stale edits, and revives on strictly newer edits", async () => {
		const { user, token, listId, taskId } = await seedListAndTask(uniqueUsername("delete-flow"));
		const beforeDelete = fieldNumber((await status(token)).body, "cursor");
		const deleteChange: PushChange = {
			changeId: randomHex(16),
			entityType: "Task",
			entityId: taskId,
			operation: "delete",
			changedAtUtc: "2026-12-30T15:00:00.0000000Z",
		};
		const deleteRes = await push(token, [deleteChange]);
		expect(pushResults(deleteRes)[0].status).toBe("applied");

		const otherDevice = await pull(token, beforeDelete);
		const otherBody = parsePullBody(otherDevice.body);
		expect(otherBody.cursor).toBe(beforeDelete + 1);
		expect(otherBody.changes).toHaveLength(1);
		expect(otherBody.changes[0]).toMatchObject({
			entityType: "Task",
			entityId: taskId,
			operation: "delete",
			payload: null,
		});

		const staleDeleteEdit: PushChange = {
			changeId: randomHex(16),
			entityType: "Task",
			entityId: taskId,
			operation: "upsert",
			changedAtUtc: "2026-12-30T14:00:00.0000000Z",
			payload: taskPayload(taskId, listId, "Stale edit"),
		};
		const staleRes = await push(token, [staleDeleteEdit]);
		const stale = pushResults(staleRes)[0];
		expect(stale.status).toBe("ignored");
		expect(stale.authoritative?.operation).toBe("delete");
		expect(stale.authoritative?.payload).toBeNull();

		let current = (await pullAll(token)).changes.find((c) => c.entityId === taskId)!;
		expect(current.operation).toBe("delete");
		expect(current.payload).toBeNull();

		const revive: PushChange = {
			changeId: randomHex(16),
			entityType: "Task",
			entityId: taskId,
			operation: "upsert",
			changedAtUtc: "2026-12-30T16:00:00.0000000Z",
			payload: taskPayload(taskId, listId, "Revived task"),
		};
		const reviveRes = await push(token, [revive]);
		expect(pushResults(reviveRes)[0].status).toBe("applied");
		current = (await pullAll(token)).changes.find((c) => c.entityId === taskId)!;
		expect(current.operation).toBe("upsert");
		expect(current.payload?.title).toBe("Revived task");

		const changesCount = await env.DB.prepare("SELECT COUNT(*) AS n FROM changes WHERE user_id = ?")
			.bind(user.id)
			.first<{ n: number }>();
		// list + base task + delete + revived upsert; stale edit consumed no seq.
		expect(changesCount?.n).toBe(4);
	});
});

describe("list relationship and cascade behavior", () => {
	it("validates Task.listId, rejects missing parents, and cascades List deletes", async () => {
		const user = await createUser(uniqueUsername("cascade"));
		const token = await loginToken(user);
		const list1 = hex32(0x3_01);
		const list2 = hex32(0x3_02);
		const task1 = hex32(0x3_03);
		const task2 = hex32(0x3_04);
		const task3 = hex32(0x3_05);
		const newTask = hex32(0x3_06);
		const missingList = hex32(0x3_99);

		const baseTs = "2026-12-30T10:00:00.0000000Z";
		const base = await push(token, [
			makeChange({
				changeId: randomHex(16),
				entityType: "List",
				entityId: list1,
				operation: "upsert",
				changedAtUtc: baseTs,
				payload: listPayload(list1, "List 1", { groupId: "missing-group" }),
			}),
			makeChange({
				changeId: randomHex(16),
				entityType: "List",
				entityId: list2,
				operation: "upsert",
				changedAtUtc: baseTs,
				payload: listPayload(list2, "List 2"),
			}),
			makeChange({
				changeId: randomHex(16),
				entityType: "Task",
				entityId: task1,
				operation: "upsert",
				changedAtUtc: baseTs,
				payload: taskPayload(task1, list1, "Task 1"),
			}),
			makeChange({
				changeId: randomHex(16),
				entityType: "Task",
				entityId: task2,
				operation: "upsert",
				changedAtUtc: baseTs,
				payload: taskPayload(task2, list1, "Task 2"),
			}),
			makeChange({
				changeId: randomHex(16),
				entityType: "Task",
				entityId: task3,
				operation: "upsert",
				changedAtUtc: baseTs,
				payload: taskPayload(task3, list2, "Task 3"),
			}),
		]);
		expect(pushResults(base).map((r) => r.status)).toEqual([
			"applied",
			"applied",
			"applied",
			"applied",
			"applied",
		]);

		const cursorBefore = fieldNumber((await status(token)).body, "cursor");
		expect(cursorBefore).toBe(5);
		const deleteTs = "2026-12-30T11:00:00.0000000Z";
		const listDeleteChangeId = "d".repeat(32);
		const deleteRes = await push(token, [
			makeChange({
				changeId: listDeleteChangeId,
				entityType: "List",
				entityId: list1,
				operation: "delete",
				changedAtUtc: deleteTs,
			}),
		]);
		const deleteResults = pushResults(deleteRes);
		expect(deleteResults).toEqual([
			{ changeId: listDeleteChangeId, status: "applied", serverSeq: 6 },
		]);

		const afterDelete = await pull(token, cursorBefore);
		const body = parsePullBody(afterDelete.body);
		expect(body.cursor).toBe(8);
		expect(body.changes.map((c) => c.seq)).toEqual([6, 7, 8]);
		const byId = entityMap(body.changes);
		expect(byId.get(list1)).toMatchObject({
			operation: "delete",
			changedAtUtc: deleteTs,
			payload: null,
		});
		expect(byId.get(task1)).toMatchObject({
			operation: "delete",
			changedAtUtc: deleteTs,
			payload: null,
		});
		expect(byId.get(task2)).toMatchObject({
			operation: "delete",
			changedAtUtc: deleteTs,
			payload: null,
		});
		expect(byId.has(task3)).toBe(false);

		const cascadeRows = await env.DB.prepare(
			`SELECT entity_id, change_id, changed_at, operation, origin_device_id
			 FROM changes WHERE user_id = ? AND entity_type = 'Task' AND operation = 'delete'
			 ORDER BY entity_id`,
		)
			.bind(user.id)
			.all<{
				entity_id: string;
				change_id: string;
				changed_at: string;
				operation: string;
				origin_device_id: string;
			}>();
		expect(cascadeRows.results).toHaveLength(2);
		expect(cascadeRows.results.map((r) => r.entity_id)).toEqual([task1, task2]);
		for (const row of cascadeRows.results) {
			expect(row.changed_at).toBe(deleteTs);
			const expected = (await sha256Hex(`cascade:${listDeleteChangeId}:${row.entity_id}`)).slice(
				0,
				32,
			);
			expect(row.change_id).toBe(expected);
		}

		const upsertTs = "2026-12-30T12:00:00.0000000Z";
		const upserts = await push(token, [
			makeChange({
				changeId: randomHex(16),
				entityType: "Task",
				entityId: task1,
				operation: "upsert",
				changedAtUtc: upsertTs,
				payload: taskPayload(task1, list1, "Try to revive under deleted list"),
			}),
			makeChange({
				changeId: randomHex(16),
				entityType: "Task",
				entityId: newTask,
				operation: "upsert",
				changedAtUtc: upsertTs,
				payload: taskPayload(newTask, list1, "New orphan"),
			}),
			makeChange({
				changeId: randomHex(16),
				entityType: "Task",
				entityId: task3,
				operation: "upsert",
				changedAtUtc: upsertTs,
				payload: taskPayload(task3, missingList, "Missing parent"),
			}),
		]);
		const upsertResults = pushResults(upserts);
		expect(upsertResults[0].status).toBe("ignored");
		expect(upsertResults[0].authoritative).toMatchObject({
			entityType: "Task",
			entityId: task1,
			operation: "delete",
			changedAtUtc: deleteTs,
			payload: null,
		});
		expect(upsertResults[1].status).toBe("ignored");
		expect(upsertResults[1].authoritative).toBeNull();
		expect(upsertResults[2].status).toBe("rejected");
		expect(upsertResults[2].error?.code).toBe("parent_missing");

		const finalState = await pullAll(token);
		expect(finalState.changes.find((c) => c.entityId === task1)?.operation).toBe("delete");
		expect(finalState.changes.find((c) => c.entityId === newTask)).toBeUndefined();
		expect(finalState.changes.find((c) => c.entityId === task3)?.payload?.title).toBe("Task 3");
	});
});

describe("pagination", () => {
	it("pages with limit=1 without gaps or duplicates and advances to latest state", async () => {
		const user = await createUser(uniqueUsername("paging"));
		const token = await loginToken(user);
		const ids = Array.from({ length: 7 }, (_, i) => hex32(0x4_00 + i));
		const changes: Array<PushChange> = ids.map((id, i) =>
			makeChange({
				changeId: randomHex(16),
				entityType: "ListGroup",
				entityId: id,
				operation: "upsert",
				changedAtUtc: `2026-12-30T10:00:0${i}.0000000Z`,
				payload: groupPayload(id, `Group ${i}`),
			}),
		);
		expect(pushResults(await push(token, changes)).every((r) => r.status === "applied")).toBe(true);

		const all = await pullAll(token, 0, 1);
		expect(all.pages).toBe(7);
		expect(all.cursor).toBe(7);
		expect(all.changes.map((c) => c.seq)).toEqual([1, 2, 3, 4, 5, 6, 7]);
		expect(new Set(all.changes.map((c) => c.entityId)).size).toBe(7);

		const firstPage = await pull(token, 0, 2);
		const firstBody = parsePullBody(firstPage.body);
		expect(firstBody.cursor).toBe(2);
		expect(firstBody.hasMore).toBe(true);
		expect(firstBody.changes.map((c) => c.seq)).toEqual([1, 2]);

		const lastPage = await pull(token, 6, 2);
		const lastBody = parsePullBody(lastPage.body);
		expect(lastBody.cursor).toBe(7);
		expect(lastBody.hasMore).toBe(false);
		expect(lastBody.changes.map((c) => c.seq)).toEqual([7]);

		// Update entity 3; its latest state moves to seq 8 and must appear once.
		const update = await push(token, [
			makeChange({
				changeId: randomHex(16),
				entityType: "ListGroup",
				entityId: ids[2],
				operation: "upsert",
				changedAtUtc: "2026-12-30T11:00:00.0000000Z",
				payload: groupPayload(ids[2], "Group 2 updated"),
			}),
		]);
		expect(pushResults(update)[0].serverSeq).toBe(8);

		const updatedAll = await pullAll(token, 0, 1);
		expect(updatedAll.pages).toBe(7);
		expect(updatedAll.cursor).toBe(8);
		expect(updatedAll.changes.map((c) => c.seq)).toEqual([1, 2, 4, 5, 6, 7, 8]);
		expect(new Set(updatedAll.changes.map((c) => c.entityId)).size).toBe(7);
		const updatedGroup = updatedAll.changes.find((c) => c.entityId === ids[2])!;
		expect(updatedGroup.payload?.name).toBe("Group 2 updated");
		expect(updatedGroup.changedAtUtc).toBe("2026-12-30T11:00:00.0000000Z");

		const end = await pull(token, 8, 1);
		expect(end.body).toEqual({ cursor: 8, hasMore: false, changes: [] });
	});
});

describe("user isolation", () => {
	it("scopes reads/writes by token subject and ignores userId/username in bodies", async () => {
		const userA = await createUser(uniqueUsername("alice"));
		const userB = await createUser(uniqueUsername("bob"));
		const tokenA = await loginToken(userA);
		const tokenB = await loginToken(userB);
		const listId = hex32(0x5_01);
		const sharedChangeId = "c".repeat(32);

		const pushA = await push(
			tokenA,
			[
				makeChange({
					changeId: sharedChangeId,
					entityType: "List",
					entityId: listId,
					operation: "upsert",
					changedAtUtc: "2026-12-30T10:00:00.0000000Z",
					payload: listPayload(listId, "Alice list"),
				}),
			],
			randomHex(16),
			{ userId: userB.id, username: userB.username },
		);
		expect(pushResults(pushA)[0].status).toBe("applied");

		const pushB = await push(
			tokenB,
			[
				makeChange({
					changeId: sharedChangeId,
					entityType: "List",
					entityId: listId,
					operation: "upsert",
					changedAtUtc: "2026-12-30T10:00:00.0000000Z",
					payload: listPayload(listId, "Bob list"),
				}),
			],
			randomHex(16),
			{ userId: userA.id, username: userA.username },
		);
		expect(pushResults(pushB)[0].status).toBe("applied");

		const pullA = await pull(tokenA, 0, undefined, {
			userId: userB.id,
			username: userB.username,
		});
		const bodyA = parsePullBody(pullA.body);
		expect(bodyA.changes).toHaveLength(1);
		expect(bodyA.changes[0].payload?.name).toBe("Alice list");

		const pullB = await pull(tokenB, 0);
		const bodyB = parsePullBody(pullB.body);
		expect(bodyB.changes).toHaveLength(1);
		expect(bodyB.changes[0].payload?.name).toBe("Bob list");

		const statusA = await api("QUERY", {
			token: tokenA,
			body: { op: "status", userId: userB.id, username: userB.username },
		});
		expect(statusA.body.username).toBe(userA.username);
		expect(statusA.body.cursor).toBe(1);

		const statusB = await status(tokenB);
		expect(statusB.body.username).toBe(userB.username);
		expect(statusB.body.cursor).toBe(1);

		// Bob's token cannot write into Alice's account by naming her user ID.
		const crossWrite = await push(
			tokenB,
			[
				makeChange({
					changeId: randomHex(16),
					entityType: "List",
					entityId: listId,
					operation: "upsert",
					changedAtUtc: "2026-12-30T11:00:00.0000000Z",
					payload: listPayload(listId, "Bob overwrite"),
				}),
			],
			randomHex(16),
			{ userId: userA.id },
		);
		expect(pushResults(crossWrite)[0].status).toBe("applied");
		const aliceAfterCrossWrite = parsePullBody((await pull(tokenA, 0)).body);
		expect(aliceAfterCrossWrite.changes[0].payload?.name).toBe("Alice list");
	});
});

describe("limits, validation, transactions, and concurrency", () => {
	it("rejects batches over 500 changes and bodies over 5 MB with 413", async () => {
		const user = await createUser(uniqueUsername("limits"));
		const token = await loginToken(user);

		const tooMany: Array<PushChange> = Array.from({ length: 501 }, (_, i) =>
			makeChange({
				changeId: randomHex(16),
				entityType: "ListGroup",
				entityId: hex32(0x6_00 + i),
				operation: "upsert",
				changedAtUtc: "2026-12-30T10:00:00.0000000Z",
				payload: groupPayload(hex32(0x6_00 + i), `Group ${i}`),
			}),
		);
		const tooManyRes = await push(token, tooMany);
		expect(tooManyRes.status).toBe(413);
		expect(errorCode(tooManyRes)).toBe("payload_too_large");
		expect((await status(token)).body.cursor).toBe(0);

		const hugePayload = "x".repeat(5 * 1024 * 1024 + 128);
		const hugeChange = makeChange({
			changeId: randomHex(16),
			entityType: "ListGroup",
			entityId: hex32(0x6_ff),
			operation: "upsert",
			payload: groupPayload(hex32(0x6_ff), "Huge", { huge: hugePayload }),
		});
		const hugeRes = await api("POST", {
			token,
			rawBody: JSON.stringify({
				op: "push",
				deviceId: randomHex(16),
				changes: [hugeChange],
			}),
		});
		expect(hugeRes.status).toBe(413);
		expect(errorCode(hugeRes)).toBe("payload_too_large");
		expect((await status(token)).body.cursor).toBe(0);
	});

	it("fails malformed envelopes with 400 and applies nothing", async () => {
		const user = await createUser(uniqueUsername("envelope"));
		const token = await loginToken(user);
		const goodChange = makeChange({
			changeId: randomHex(16),
			entityType: "ListGroup",
			entityId: hex32(0x7_01),
			operation: "upsert",
			changedAtUtc: "2026-12-30T10:00:00.0000000Z",
			payload: groupPayload(hex32(0x7_01), "Should not apply"),
		});

		const badBodies = [
			"not json at all",
			"[]",
			JSON.stringify({ op: "push", deviceId: randomHex(16) }),
			JSON.stringify({ op: "push", deviceId: "BAD", changes: [goodChange] }),
			JSON.stringify({
				op: "push",
				deviceId: randomHex(16),
				changes: "not-an-array",
			}),
			JSON.stringify({
				op: "push",
				deviceId: randomHex(16),
				changes: [goodChange],
				apiVersion: 2,
			}),
		];
		for (const rawBody of badBodies) {
			const response = await api("POST", { token, rawBody });
			expect(response.status).toBe(400);
			expect(["invalid_request", "unsupported_api_version"]).toContain(errorCode(response));
		}
		expect((await status(token)).body.cursor).toBe(0);
		expect((await pull(token, 0)).body).toEqual({
			cursor: 0,
			hasMore: false,
			changes: [],
		});
	});

	it("isolates rejected changes and preserves valid siblings in order", async () => {
		const user = await createUser(uniqueUsername("rejects"));
		const token = await loginToken(user);
		const listId = hex32(0x8_01);
		const taskId = hex32(0x8_02);
		const ts = "2026-12-30T10:00:00.0000000Z";
		const results = pushResults(
			await push(token, [
				{
					changeId: randomHex(16),
					entityType: "UnknownThing",
					entityId: hex32(0x8_03),
					operation: "upsert",
					changedAtUtc: ts,
					payload: { id: hex32(0x8_03) },
				},
				{
					changeId: randomHex(16),
					entityType: "Task",
					entityId: hex32(0x8_04),
					operation: "upsert",
					changedAtUtc: ts,
					payload: { id: hex32(0x8_04), title: "No listId" },
				},
				makeChange({
					changeId: randomHex(16),
					entityType: "Task",
					entityId: hex32(0x8_05),
					operation: "upsert",
					changedAtUtc: ts,
					payload: taskPayload(hex32(0x8_05), hex32(0x8_ff), "No parent"),
				}),
				makeChange({
					changeId: randomHex(16),
					entityType: "ListGroup",
					entityId: hex32(0x8_06),
					operation: "upsert",
					changedAtUtc: "1999-12-31T23:59:59Z",
					payload: groupPayload(hex32(0x8_06), "Too old"),
				}),
				{
					changeId: randomHex(16),
					entityType: "ListGroup",
					entityId: "not-32-hex",
					operation: "upsert",
					changedAtUtc: ts,
					payload: { id: "not-32-hex" },
				},
				makeChange({
					changeId: randomHex(16),
					entityType: "List",
					entityId: listId,
					operation: "upsert",
					changedAtUtc: ts,
					payload: listPayload(listId, "Valid list"),
				}),
				makeChange({
					changeId: randomHex(16),
					entityType: "Task",
					entityId: taskId,
					operation: "upsert",
					changedAtUtc: ts,
					payload: taskPayload(taskId, listId, "Valid task"),
				}),
				"not-an-object",
			]),
		);

		expect(results.map((r) => r.status)).toEqual([
			"rejected",
			"rejected",
			"rejected",
			"rejected",
			"rejected",
			"applied",
			"applied",
			"rejected",
		]);
		expect(results[0].error?.code).toBe("unsupported_entity_type");
		expect(results[1].error?.code).toBe("invalid_payload");
		expect(results[2].error?.code).toBe("parent_missing");
		expect(results[3].error?.code).toBe("invalid_change");
		expect(results[4].error?.code).toBe("invalid_change");
		expect(results[5].serverSeq).toBe(1);
		expect(results[6].serverSeq).toBe(2);
		expect(results[7].error?.code).toBe("invalid_change");
		expect((await status(token)).body.cursor).toBe(2);

		const pulled = await pull(token, 0);
		const body = parsePullBody(pulled.body);
		expect(body.changes.map((c) => c.entityId)).toEqual([listId, taskId]);
	});

	it("serializes concurrent pushes for one user with contiguous unique seqs", async () => {
		const user = await createUser(uniqueUsername("concurrent"));
		const token = await loginToken(user);
		const count = 12;
		const responses = await Promise.all(
			Array.from({ length: count }, (_, i) => {
				const id = hex32(0x9_00 + i);
				return push(token, [
					makeChange({
						changeId: randomHex(16),
						entityType: "ListGroup",
						entityId: id,
						operation: "upsert",
						changedAtUtc: "2026-12-30T10:00:00.0000000Z",
						payload: groupPayload(id, `Concurrent ${i}`),
					}),
				]);
			}),
		);

		const seqs: Array<number> = [];
		for (const response of responses) {
			expect(response.status).toBe(200);
			const result = pushResults(response)[0];
			expect(result.status).toBe("applied");
			expect(typeof result.serverSeq).toBe("number");
			seqs.push(result.serverSeq!);
		}
		seqs.sort((a, b) => a - b);
		expect(seqs).toEqual(Array.from({ length: count }, (_, i) => i + 1));

		const pulled = await pullAll(token, 0, 5);
		expect(pulled.changes).toHaveLength(count);
		expect(pulled.changes.map((c) => c.seq).sort((a, b) => a - b)).toEqual(
			Array.from({ length: count }, (_, i) => i + 1),
		);
		expect(pulled.cursor).toBe(count);

		const dbSeqs = await env.DB.prepare("SELECT seq FROM changes WHERE user_id = ? ORDER BY seq")
			.bind(user.id)
			.all<{ seq: number }>();
		expect(dbSeqs.results.map((r) => r.seq)).toEqual(
			Array.from({ length: count }, (_, i) => i + 1),
		);
		const statusRes = await status(token);
		expect(statusRes.body.cursor).toBe(count);
	});
});

describe("response compression", () => {
	it("compresses large QUERY pull responses with gzip and deflate and leaves small responses uncompressed", async () => {
		const user = await createUser(uniqueUsername("compress"));
		const token = await loginToken(user);

		const smallRes = await send("QUERY", {
			token,
			body: { op: "status" },
			headers: { "accept-encoding": "gzip" },
		});
		expect(smallRes.status).toBe(200);
		expect(smallRes.headers.get("content-encoding")).toBeNull();
		const smallVary = smallRes.headers.get("vary") ?? "";
		expect(smallVary === "*" || smallVary.includes("Accept-Encoding")).toBe(true);
		expect(smallRes.headers.get("cache-control")).toBe("no-store");

		const listId = hex32(0xa_01);
		const changes: Array<PushChange> = [
			makeChange({
				changeId: randomHex(16),
				entityType: "List",
				entityId: listId,
				operation: "upsert",
				payload: listPayload(listId, "Compression list"),
			}),
		];
		for (let i = 0; i < 12; i++) {
			const taskId = hex32(0xa_10 + i);
			changes.push(
				makeChange({
					changeId: randomHex(16),
					entityType: "Task",
					entityId: taskId,
					operation: "upsert",
					payload: taskPayload(taskId, listId, `Compressible task ${i}`, {
						notes: "repeated compressible content ".repeat(10),
					}),
				}),
			);
		}
		expect(pushResults(await push(token, changes)).every((r) => r.status === "applied")).toBe(true);

		const gzipRes = await send("QUERY", {
			token,
			body: { op: "pull", since: 0 },
			headers: { "accept-encoding": "gzip", origin: "https://app.example.com" },
		});
		expect(gzipRes.status).toBe(200);
		expect(gzipRes.headers.get("content-encoding")).toBe("gzip");
		expect(gzipRes.headers.get("access-control-allow-origin")).toBe("https://app.example.com");
		const gzipVary = gzipRes.headers.get("vary") ?? "";
		expect(gzipVary === "*" || gzipVary.includes("Accept-Encoding")).toBe(true);
		expect(gzipRes.headers.get("cache-control")).toBe("no-store");
		const gzipJson = asJsonObject(JSON.parse(await decompressText(gzipRes, "gzip")));
		const gzipBody = parsePullBody(gzipJson);
		expect(gzipBody.changes).toHaveLength(13);
		expect(gzipBody.cursor).toBe(13);

		const deflateRes = await send("QUERY", {
			token,
			body: { op: "pull", since: 0 },
			headers: { "accept-encoding": "deflate" },
		});
		expect(deflateRes.status).toBe(200);
		expect(deflateRes.headers.get("content-encoding")).toBe("deflate");
		const deflateVary = deflateRes.headers.get("vary") ?? "";
		expect(deflateVary === "*" || deflateVary.includes("Accept-Encoding")).toBe(true);
		expect(deflateRes.headers.get("cache-control")).toBe("no-store");
		const deflateJson = asJsonObject(JSON.parse(await decompressText(deflateRes, "deflate")));
		const deflateBody = parsePullBody(deflateJson);
		expect(deflateBody.changes).toHaveLength(13);
		expect(deflateBody.cursor).toBe(13);
	});
});
