import { SELF } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { hashPassword } from "../src/lib/password";

export const TEST_JWT_SECRET = "test-only-jwt-secret-that-is-at-least-32-bytes-long-0123456789";
export const DEFAULT_PASSWORD = "correct horse battery staple";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | Array<JsonValue>;
export interface JsonObject {
	[key: string]: JsonValue;
}

export interface ApiResponse {
	status: number;
	headers: Headers;
	body: JsonObject;
}

interface RequestOptions {
	body?: unknown;
	rawBody?: string;
	token?: string;
	headers?: Record<string, string>;
	url?: string;
}

const passwordHashCache = new Map<string, Promise<string>>();

export function hashCodePassword(password: string): Promise<string> {
	let cached = passwordHashCache.get(password);
	if (!cached) {
		cached = hashPassword(password);
		passwordHashCache.set(password, cached);
	}
	return cached;
}

export function randomHex(bytes = 16): string {
	const arr = new Uint8Array(bytes);
	crypto.getRandomValues(arr);
	return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hex32(n: number): string {
	return n.toString(16).padStart(32, "0");
}

let userCounter = 0;
export function uniqueUsername(prefix = "user"): string {
	userCounter += 1;
	return `${prefix}.${userCounter}.${randomHex(4)}`;
}

export interface TestUser {
	id: string;
	username: string;
	password: string;
}

export async function createUser(
	username = uniqueUsername(),
	password = DEFAULT_PASSWORD,
	options: { disabled?: boolean; tokenVersion?: number } = {},
): Promise<TestUser> {
	const id = randomHex(16);
	const hash = await hashCodePassword(password);
	await env.DB.prepare(
		`INSERT INTO users (id, username, password_hash, token_version, disabled, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
	)
		.bind(
			id,
			username.toLowerCase(),
			hash,
			options.tokenVersion ?? 1,
			options.disabled ? 1 : 0,
			new Date().toISOString(),
		)
		.run();
	return { id, username: username.toLowerCase(), password };
}

export async function send(method: string, options: RequestOptions = {}): Promise<Response> {
	const headers = new Headers(options.headers ?? {});
	if (options.token !== undefined) {
		headers.set("authorization", `Bearer ${options.token}`);
	}
	if (
		(options.body !== undefined || options.rawBody !== undefined) &&
		!headers.has("content-type")
	) {
		headers.set("content-type", "application/json");
	}
	const init: RequestInit = { method, headers };
	if (options.body !== undefined) {
		init.body = JSON.stringify(options.body);
	} else if (options.rawBody !== undefined) {
		init.body = options.rawBody;
	}
	const request = new Request(options.url ?? "https://todoly.test/", init);
	return SELF.fetch(request);
}

function isJsonValue(value: unknown): value is JsonValue {
	if (
		value === null ||
		typeof value === "string" ||
		typeof value === "boolean" ||
		(typeof value === "number" && Number.isFinite(value))
	) {
		return true;
	}
	if (typeof value !== "object") {
		return false;
	}
	if (Array.isArray(value)) {
		for (let i = 0; i < value.length; i++) {
			const item: unknown = value[i];
			if (!isJsonValue(item)) {
				return false;
			}
		}
		return true;
	}
	for (const [, item] of Object.entries(value)) {
		if (!isJsonValue(item)) {
			return false;
		}
	}
	return true;
}

export function isJsonObject(value: unknown): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value) && isJsonValue(value);
}

export function asJsonObject(value: unknown): JsonObject {
	if (!isJsonObject(value)) {
		throw new Error("Expected a JSON object.");
	}
	return value;
}

export function asArray(value: unknown, label = "array"): Array<unknown> {
	if (!Array.isArray(value)) {
		throw new Error(`Expected ${label}.`);
	}
	const out: Array<unknown> = [];
	for (let i = 0; i < value.length; i++) {
		const item: unknown = value[i];
		out.push(item);
	}
	return out;
}

export function asString(value: unknown, label = "string"): string {
	if (typeof value !== "string") {
		throw new Error(`Expected ${label}.`);
	}
	return value;
}

export function asNumber(value: unknown, label = "number"): number {
	if (typeof value !== "number" || !Number.isFinite(value)) {
		throw new Error(`Expected ${label}.`);
	}
	return value;
}

export function fieldString(object: JsonObject, key: string): string {
	return asString(object[key], `field "${key}"`);
}

export function fieldNumber(object: JsonObject, key: string): number {
	return asNumber(object[key], `field "${key}"`);
}

export async function api(method: string, options: RequestOptions = {}): Promise<ApiResponse> {
	const response = await send(method, options);
	let body: JsonObject = {};
	const text = await response.text();
	if (text.length > 0) {
		try {
			const parsed: unknown = JSON.parse(text);
			if (isJsonObject(parsed)) {
				body = parsed;
			}
		} catch {
			body = {};
		}
	}
	return { status: response.status, headers: response.headers, body };
}

export async function login(
	username: string,
	password = DEFAULT_PASSWORD,
	headers: Record<string, string> = {},
): Promise<ApiResponse> {
	return api("POST", {
		body: { op: "login", username, password },
		headers,
	});
}

export async function loginToken(user: TestUser): Promise<string> {
	const response = await login(user.username, user.password);
	if (response.status !== 200 || typeof response.body.token !== "string") {
		throw new Error(`Login failed with status ${response.status}`);
	}
	return response.body.token;
}

export function errorCode(response: ApiResponse): string | undefined {
	const error = response.body.error;
	if (typeof error === "object" && error !== null && !Array.isArray(error)) {
		const code = error.code;
		return typeof code === "string" ? code : undefined;
	}
	return undefined;
}

export async function status(token: string, extra: JsonObject = {}): Promise<ApiResponse> {
	return api("QUERY", { token, body: { op: "status", ...extra } });
}

export async function pull(
	token: string,
	since = 0,
	limit?: number,
	extra: JsonObject = {},
): Promise<ApiResponse> {
	const body: JsonObject = { op: "pull", since, ...extra };
	if (limit !== undefined) {
		body.limit = limit;
	}
	return api("QUERY", { token, body });
}

export interface PushChange {
	changeId: string;
	entityType: string;
	entityId: string;
	operation: string;
	changedAtUtc: string;
	payload?: JsonObject | null;
}

export async function push(
	token: string,
	changes: Array<unknown>,
	deviceId = randomHex(16),
	extra: JsonObject = {},
): Promise<ApiResponse> {
	return api("POST", {
		token,
		body: { op: "push", deviceId, changes, ...extra },
	});
}

export interface PullChange {
	seq: number;
	entityType: string;
	entityId: string;
	operation: string;
	changedAtUtc: string;
	payload: JsonObject | null;
}

export interface PullBody {
	cursor: number;
	hasMore: boolean;
	changes: Array<PullChange>;
}

function parsePayload(value: unknown): JsonObject | null {
	if (value === null) {
		return null;
	}
	return asJsonObject(value);
}

function parsePullChange(value: unknown): PullChange {
	const change = asJsonObject(value);
	return {
		seq: fieldNumber(change, "seq"),
		entityType: fieldString(change, "entityType"),
		entityId: fieldString(change, "entityId"),
		operation: fieldString(change, "operation"),
		changedAtUtc: fieldString(change, "changedAtUtc"),
		payload: parsePayload(change.payload),
	};
}

export function parsePullBody(body: JsonObject): PullBody {
	const hasMore = body.hasMore;
	if (typeof hasMore !== "boolean") {
		throw new Error("Expected hasMore boolean.");
	}
	return {
		cursor: fieldNumber(body, "cursor"),
		hasMore,
		changes: asArray(body.changes, "changes").map(parsePullChange),
	};
}

export async function pullAll(
	token: string,
	since = 0,
	limit = 500,
): Promise<{ changes: Array<PullChange>; cursor: number; pages: number }> {
	let cursor = since;
	let pages = 0;
	const changes: Array<PullChange> = [];
	for (;;) {
		const response = await pull(token, cursor, limit);
		if (response.status !== 200) {
			throw new Error(`pull failed: ${response.status}`);
		}
		const body = parsePullBody(response.body);
		changes.push(...body.changes);
		cursor = body.cursor;
		pages += 1;
		if (!body.hasMore) {
			break;
		}
		if (pages > 1000) {
			throw new Error("pagination did not terminate");
		}
	}
	return { changes, cursor, pages };
}

export interface PushResultBody {
	changeId: string | null;
	status: "applied" | "ignored" | "rejected";
	serverSeq?: number;
	authoritative?: {
		entityType: string;
		entityId: string;
		operation: string;
		changedAtUtc: string;
		payload: JsonObject | null;
	} | null;
	error?: { code: string; message: string };
}

function parseAuthoritative(value: unknown): PushResultBody["authoritative"] {
	if (value === null || value === undefined) {
		return value === null ? null : undefined;
	}
	const auth = asJsonObject(value);
	return {
		entityType: fieldString(auth, "entityType"),
		entityId: fieldString(auth, "entityId"),
		operation: fieldString(auth, "operation"),
		changedAtUtc: fieldString(auth, "changedAtUtc"),
		payload: parsePayload(auth.payload),
	};
}

function parsePushResult(value: unknown): PushResultBody {
	const result = asJsonObject(value);
	const changeId = result.changeId;
	if (changeId !== null && typeof changeId !== "string") {
		throw new Error("Expected changeId.");
	}
	const status = fieldString(result, "status");
	if (status !== "applied" && status !== "ignored" && status !== "rejected") {
		throw new Error("Unexpected push result status.");
	}
	const parsed: PushResultBody = { changeId, status };
	if (typeof result.serverSeq === "number") {
		parsed.serverSeq = result.serverSeq;
	}
	if (result.authoritative !== undefined) {
		parsed.authoritative = parseAuthoritative(result.authoritative);
	}
	if (result.error !== undefined) {
		const error = asJsonObject(result.error);
		parsed.error = {
			code: fieldString(error, "code"),
			message: fieldString(error, "message"),
		};
	}
	return parsed;
}

export function pushResults(response: ApiResponse): Array<PushResultBody> {
	if (response.status !== 200) {
		throw new Error(`push failed with status ${response.status}`);
	}
	return asArray(response.body.results, "push results").map(parsePushResult);
}

export async function userCount(username: string): Promise<number> {
	const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE username = ?")
		.bind(username.toLowerCase())
		.first<{ n: number }>();
	return row?.n ?? 0;
}
