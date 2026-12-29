import compress from "@elysia/compress";
import cors from "@elysia/cors";
import { Elysia } from "elysia";
import { loadConfig } from "./config";
import {
	ApiError,
	apiErrorResponse,
	invalidRequest,
	jsonResponse,
	payloadTooLarge,
	unsupportedApiVersion,
} from "./lib/http";
import { authenticateRequest, signJwtToken } from "./lib/jwt";
import { MAX_BODY_BYTES, isPlainObject } from "./lib/validation";
import type { JsonObject } from "./lib/validation";
import { handleLogin } from "./services/login";
import { handlePush, parsePushEnvelope } from "./services/push";
import { handlePull, handleStatus } from "./services/query";

const ALLOWED_METHODS = ["QUERY", "POST", "DELETE"] as const;
const ALLOW_HEADER = ALLOWED_METHODS.join(", ");

async function getRuntime() {
	const { env } = await import("cloudflare:workers");
	const config = loadConfig(env);
	return { db: env.DB, config };
}

async function readBodyText(request: Request): Promise<string> {
	const contentLength = request.headers.get("content-length");
	if (contentLength !== null) {
		const declared = Number(contentLength);
		if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
			throw payloadTooLarge();
		}
	}
	if (!request.body) {
		return "";
	}
	const reader = request.body.getReader();
	const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
	let total = 0;
	let text = "";
	try {
		for (;;) {
			const chunk: unknown = await reader.read();
			if (typeof chunk !== "object" || chunk === null) {
				throw new TypeError("Invalid stream chunk");
			}
			if ("done" in chunk && chunk.done === true) {
				break;
			}
			const value = "value" in chunk ? chunk.value : undefined;
			if (!ArrayBuffer.isView(value) || Object.getPrototypeOf(value) !== Uint8Array.prototype) {
				continue;
			}
			total += value.byteLength;
			if (total > MAX_BODY_BYTES) {
				await reader.cancel().catch(() => {});
				throw payloadTooLarge();
			}
			text += decoder.decode(value, { stream: true });
		}
		text += decoder.decode();
		return text;
	} catch (error) {
		if (error instanceof ApiError) {
			throw error;
		}
		if (error instanceof TypeError) {
			throw invalidRequest("Request body must be valid UTF-8 JSON.");
		}
		throw error;
	} finally {
		reader.releaseLock();
	}
}

async function readJsonObject(request: Request): Promise<JsonObject> {
	const text = await readBodyText(request);
	if (text.trim() === "") {
		throw invalidRequest("Request body must be a JSON object.");
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		throw invalidRequest("Request body must be valid JSON.");
	}
	if (!isPlainObject(parsed)) {
		throw invalidRequest("Request body must be a JSON object.");
	}
	return parsed;
}

function validateApiVersion(body: JsonObject): void {
	if (body.apiVersion === undefined) {
		return;
	}
	if (body.apiVersion !== 1) {
		throw unsupportedApiVersion();
	}
}

function getOp(body: JsonObject): string {
	if (typeof body.op !== "string" || body.op.length === 0) {
		throw invalidRequest("Unknown op.");
	}
	return body.op;
}

function ensureNoStore(response: Response): Response {
	if (response.headers.get("cache-control") === "no-store") {
		return response;
	}
	const headers = new Headers(response.headers);
	headers.set("cache-control", "no-store");
	return new Response(response.body, {
		status: response.status,
		statusText: response.statusText,
		headers,
	});
}

async function runHandler(handler: () => Response | Promise<Response>): Promise<Response> {
	try {
		return await handler();
	} catch (error) {
		if (error instanceof ApiError) {
			return apiErrorResponse(error);
		}
		// Never log request bodies, credentials, tokens, or user data.
		console.error("Unhandled request error:", error instanceof Error ? error.name : "unknown");
		return apiErrorResponse(new ApiError(500, "server_error", "Internal server error."));
	}
}

function methodNotAllowed(): Response {
	return jsonResponse(
		405,
		{ error: { code: "method_not_allowed", message: "Method not allowed." } },
		{ allow: ALLOW_HEADER },
	);
}

function notFound(): Response {
	return jsonResponse(404, {
		error: { code: "not_found", message: "Not found." },
	});
}

async function handleQueryRequest(request: Request): Promise<Response> {
	const body = await readJsonObject(request);
	validateApiVersion(body);
	const op = getOp(body);
	if (op !== "status" && op !== "pull") {
		// Includes method/op mismatches such as op "login" or "push" on QUERY.
		throw invalidRequest("Unknown op.");
	}
	const { db, config } = await getRuntime();
	// Authenticate before executing any read so unauthenticated requests never
	// reach operation logic.
	const user = await authenticateRequest(request, db, config.jwtKey);
	if (op === "status") {
		return handleStatus(db, user);
	}
	return handlePull(db, user.id, body);
}

async function handlePostRequest(request: Request): Promise<Response> {
	const body = await readJsonObject(request);
	validateApiVersion(body);
	const op = getOp(body);
	const { db, config } = await getRuntime();

	if (op === "login") {
		return handleLogin(body, {
			db,
			config,
			request,
			signToken: (claims) => signJwtToken(claims, config.jwtKey),
		});
	}

	if (op !== "push") {
		// Unknown op or an op belonging to another HTTP method.
		throw invalidRequest("Unknown op.");
	}

	const user = await authenticateRequest(request, db, config.jwtKey);
	const envelope = parsePushEnvelope(body);
	return handlePush(db, user.id, envelope.deviceId, envelope.changes);
}

async function handleDeleteRequest(request: Request): Promise<Response> {
	const { db, config } = await getRuntime();
	await authenticateRequest(request, db, config.jwtKey);
	const body = await readJsonObject(request);
	validateApiVersion(body);
	getOp(body);
	throw invalidRequest("Unknown op.");
}

// export here for AOT
export const app = new Elysia()
	.wrap((handle) => async (request, server) => ensureNoStore(await handle(request, server)))
	.use(compress())
	.use(
		cors({
			origin: true,
			methods: [...ALLOWED_METHODS],
			allowedHeaders: ["Authorization", "Content-Type"],
			credentials: false,
			maxAge: 600,
		}),
	)
	.query("/", { parse: "none" }, ({ request }) => runHandler(() => handleQueryRequest(request)))
	.post("/", { parse: "none" }, ({ request }) => runHandler(() => handlePostRequest(request)))
	.delete("/", { parse: "none" }, ({ request }) => runHandler(() => handleDeleteRequest(request)))
	.all("/", () => methodNotAllowed())
	.all("/teapot", ({ status }) => status(418, "I'm a teapot!"))
	.all("*", () => notFound())
	.onError(({ error }) => {
		if (error instanceof ApiError) {
			return apiErrorResponse(error);
		}
		console.error("Unhandled routing error:", error instanceof Error ? error.name : "unknown");
		return apiErrorResponse(new ApiError(500, "server_error", "Internal server error."));
	});

export default {
	fetch: (request: Request) => app.handle(request),
};
