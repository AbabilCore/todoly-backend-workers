export type ErrorCode =
	| "invalid_request"
	| "unsupported_api_version"
	| "invalid_credentials"
	| "token_missing"
	| "invalid_token"
	| "token_expired"
	| "method_not_allowed"
	| "not_found"
	| "payload_too_large"
	| "rate_limited"
	| "server_error";

export interface ErrorBody {
	error: {
		code: ErrorCode;
		message: string;
	};
}

export class ApiError extends Error {
	readonly status: number;
	readonly code: ErrorCode;
	readonly headers?: Record<string, string>;

	constructor(status: number, code: ErrorCode, message: string, headers?: Record<string, string>) {
		super(message);
		this.name = "ApiError";
		this.status = status;
		this.code = code;
		this.headers = headers;
	}
}

export const NO_STORE = "no-store";

export function jsonResponse(
	status: number,
	body: unknown,
	extraHeaders?: Record<string, string>,
): Response {
	const headers: Record<string, string> = {
		"content-type": "application/json; charset=utf-8",
		"cache-control": NO_STORE,
		...(extraHeaders ?? {}),
	};
	return new Response(JSON.stringify(body), { status, headers });
}

export function errorBody(code: ErrorCode, message: string): ErrorBody {
	return { error: { code, message } };
}

export function apiErrorResponse(error: ApiError): Response {
	return jsonResponse(error.status, errorBody(error.code, error.message), error.headers);
}

export function invalidRequest(message = "Invalid request."): ApiError {
	return new ApiError(400, "invalid_request", message);
}

export function unsupportedApiVersion(): ApiError {
	return new ApiError(400, "unsupported_api_version", "Unsupported API version.");
}

export function payloadTooLarge(message = "Request payload is too large."): ApiError {
	return new ApiError(413, "payload_too_large", message);
}

export function unauthorized(code: "token_missing" | "invalid_token" | "token_expired"): ApiError {
	const messages = {
		token_missing: "Authentication token is required.",
		invalid_token: "Invalid authentication token.",
		token_expired: "Authentication token has expired.",
	} as const;
	return new ApiError(401, code, messages[code]);
}

export function invalidCredentials(): ApiError {
	return new ApiError(401, "invalid_credentials", "Invalid username or password.");
}

export function rateLimited(retryAfterSeconds: number): ApiError {
	return new ApiError(
		429,
		"rate_limited",
		"Too many failed login attempts. Please try again later.",
		{ "retry-after": String(Math.max(1, Math.ceil(retryAfterSeconds))) },
	);
}
