import { invalidRequest, jsonResponse } from "../lib/http";
import { DEFAULT_PULL_LIMIT, MAX_PULL_LIMIT, nowUtcCanonical } from "../lib/validation";
import type { JsonObject } from "../lib/validation";

export async function getCursor(db: D1Database, userId: string): Promise<number> {
	const row = await db
		.prepare(
			`SELECT MAX(
			   COALESCE((SELECT next_seq - 1 FROM user_seq WHERE user_id = ?), 0),
			   COALESCE((SELECT MAX(seq) FROM changes WHERE user_id = ?), 0)
			 ) AS cursor`,
		)
		.bind(userId, userId)
		.first<{ cursor: number | null }>();
	const cursor = Number(row?.cursor ?? 0);
	return Number.isFinite(cursor) && cursor > 0 ? cursor : 0;
}

export async function handleStatus(
	db: D1Database,
	user: { id: string; username: string },
): Promise<Response> {
	const cursor = await getCursor(db, user.id);
	return jsonResponse(200, {
		username: user.username,
		cursor,
		serverTimeUtc: nowUtcCanonical(),
	});
}

interface PullRow {
	entity_type: string;
	entity_id: string;
	deleted: number;
	payload_json: string | null;
	version_changed_at: string;
	server_seq: number;
}

export function parsePullParams(body: JsonObject): {
	since: number;
	limit: number;
} {
	let since = 0;
	if (body.since !== undefined) {
		if (typeof body.since !== "number" || !Number.isSafeInteger(body.since) || body.since < 0) {
			throw invalidRequest("Invalid since cursor.");
		}
		since = body.since;
	}
	let limit = DEFAULT_PULL_LIMIT;
	if (body.limit !== undefined) {
		if (typeof body.limit !== "number" || !Number.isSafeInteger(body.limit) || body.limit < 1) {
			throw invalidRequest("Invalid limit.");
		}
		limit = Math.min(body.limit, MAX_PULL_LIMIT);
	}
	return { since, limit };
}

export async function handlePull(
	db: D1Database,
	userId: string,
	body: JsonObject,
): Promise<Response> {
	const { since, limit } = parsePullParams(body);
	const result = await db
		.prepare(
			`SELECT entity_type, entity_id, deleted, payload_json, version_changed_at, server_seq
			 FROM entities
			 WHERE user_id = ? AND server_seq > ?
			 ORDER BY server_seq ASC
			 LIMIT ?`,
		)
		.bind(userId, since, limit + 1)
		.all<PullRow>();
	const rows = result.results ?? [];
	const hasMore = rows.length > limit;
	const page = hasMore ? rows.slice(0, limit) : rows;
	const changes = page.map((row) => {
		let payload: unknown = null;
		if (row.deleted === 0) {
			try {
				payload = JSON.parse(row.payload_json ?? "null");
			} catch {
				payload = null;
			}
		}
		return {
			seq: row.server_seq,
			entityType: row.entity_type,
			entityId: row.entity_id,
			operation: row.deleted === 0 ? "upsert" : "delete",
			changedAtUtc: row.version_changed_at,
			payload: row.deleted === 0 ? payload : null,
		};
	});
	const last = page.at(-1);
	const cursor = last ? last.server_seq : since;
	return jsonResponse(200, { cursor, hasMore, changes });
}
