import { sha256Hex } from "../lib/crypto";
import { invalidRequest, jsonResponse, payloadTooLarge } from "../lib/http";
import {
	MAX_CHANGES,
	MAX_PAYLOAD_BYTES,
	isPlainObject,
	isValidHex32,
	nowUtcCanonical,
	normalizeUtcTimestamp,
} from "../lib/validation";
import type { EntityType, JsonObject, JsonValue, Operation } from "../lib/validation";

interface Authoritative {
	entityType: EntityType;
	entityId: string;
	operation: Operation;
	changedAtUtc: string;
	payload: JsonObject | null;
}

export type PushResult =
	| { changeId: string | null; status: "applied"; serverSeq: number }
	| {
			changeId: string | null;
			status: "ignored";
			serverSeq?: number;
			authoritative: Authoritative | null;
	  }
	| {
			changeId: string | null;
			status: "rejected";
			error: { code: string; message: string };
	  };

interface EntityState {
	entityType: EntityType;
	entityId: string;
	deleted: boolean;
	payload: JsonObject | null;
	payloadJson: string | null;
	listId: string | null;
	versionChangedAt: string;
	versionChangeId: string;
	versionOpRank: number;
	serverSeq: number;
}

interface ValidChange {
	changeId: string;
	entityType: EntityType;
	entityId: string;
	operation: Operation;
	changedAt: string;
	payload: JsonObject | null;
	payloadJson: string | null;
	listId: string | null;
}

type ValidationOutcome =
	| { kind: "invalid_id"; changeId: string | null }
	| { kind: "invalid"; changeId: string; error: { code: string; message: string } }
	| { kind: "valid"; change: ValidChange };

type BasicItem =
	| { index: number; validId: false; changeId: string | null }
	| { index: number; validId: true; changeId: string; raw: JsonObject };

interface LogRow {
	seq: number;
	entityType: EntityType;
	entityId: string;
	changeId: string;
	operation: Operation;
	changedAt: string;
}

interface ProcessedWrite {
	changeId: string;
	result: PushResult;
	processedAt: string;
}

interface PushEnvelope {
	deviceId: string;
	changes: Array<JsonValue>;
}

interface PrefetchedRows {
	nextSeq: number;
	stored: Map<string, PushResult>;
	entities: Map<string, EntityState>;
	liveTasksByList: Map<string, Set<string>>;
}

function isEntityType(value: unknown): value is EntityType {
	return value === "ListGroup" || value === "List" || value === "Task";
}

function isOperation(value: unknown): value is Operation {
	return value === "upsert" || value === "delete";
}

export function parsePushEnvelope(body: JsonObject): PushEnvelope {
	const deviceId = body.deviceId;
	if (!isValidHex32(deviceId)) {
		throw invalidRequest("Invalid deviceId.");
	}
	const changes = body.changes;
	if (!Array.isArray(changes)) {
		throw invalidRequest("Missing or invalid changes array.");
	}
	if (changes.length > MAX_CHANGES) {
		throw payloadTooLarge(`Too many changes in one request (maximum ${MAX_CHANGES}).`);
	}
	return { deviceId, changes };
}

function chunk<T>(items: Array<T>, size: number): Array<Array<T>> {
	const out: Array<Array<T>> = [];
	for (let i = 0; i < items.length; i += size) {
		out.push(items.slice(i, i + size));
	}
	return out;
}

function entityKey(entityType: string, entityId: string): string {
	return `${entityType}\u0000${entityId}`;
}

function makeRejected(changeId: string | null, code: string, message: string): PushResult {
	return { changeId, status: "rejected", error: { code, message } };
}

function validateChange(changeId: string, item: JsonObject): ValidationOutcome {
	const entityTypeRaw = item.entityType;
	if (typeof entityTypeRaw !== "string") {
		return {
			kind: "invalid",
			changeId,
			error: { code: "invalid_change", message: "Invalid entityType." },
		};
	}
	if (!isEntityType(entityTypeRaw)) {
		return {
			kind: "invalid",
			changeId,
			error: {
				code: "unsupported_entity_type",
				message: "Unsupported entityType.",
			},
		};
	}
	const entityType = entityTypeRaw;

	const entityIdRaw = item.entityId;
	if (!isValidHex32(entityIdRaw)) {
		return {
			kind: "invalid",
			changeId,
			error: { code: "invalid_change", message: "Invalid entityId." },
		};
	}
	const entityId = entityIdRaw;

	const operationRaw = item.operation;
	if (!isOperation(operationRaw)) {
		return {
			kind: "invalid",
			changeId,
			error: { code: "invalid_change", message: "Invalid operation." },
		};
	}
	const operation = operationRaw;

	const changedAt = normalizeUtcTimestamp(item.changedAtUtc);
	if (changedAt === null) {
		return {
			kind: "invalid",
			changeId,
			error: {
				code: "invalid_change",
				message: "Invalid or out-of-range changedAtUtc.",
			},
		};
	}

	if (operation === "delete") {
		return {
			kind: "valid",
			change: {
				changeId,
				entityType,
				entityId,
				operation,
				changedAt,
				payload: null,
				payloadJson: null,
				listId: null,
			},
		};
	}

	const rawPayload = item.payload;
	if (!isPlainObject(rawPayload)) {
		return {
			kind: "invalid",
			changeId,
			error: {
				code: "invalid_payload",
				message: "Payload must be a JSON object.",
			},
		};
	}
	const payload = rawPayload;
	let payloadJson: string;
	try {
		const serialized: unknown = JSON.stringify(payload);
		if (typeof serialized !== "string") {
			return {
				kind: "invalid",
				changeId,
				error: { code: "invalid_payload", message: "Payload is not serializable." },
			};
		}
		payloadJson = serialized;
	} catch {
		return {
			kind: "invalid",
			changeId,
			error: { code: "invalid_payload", message: "Payload is not serializable." },
		};
	}
	if (new TextEncoder().encode(payloadJson).byteLength > MAX_PAYLOAD_BYTES) {
		return {
			kind: "invalid",
			changeId,
			error: { code: "invalid_payload", message: "Payload is too large." },
		};
	}

	let listId: string | null = null;
	if (entityType === "Task") {
		const listIdRaw = payload.listId;
		if (!isValidHex32(listIdRaw)) {
			return {
				kind: "invalid",
				changeId,
				error: {
					code: "invalid_payload",
					message: "Task payload must include a valid listId.",
				},
			};
		}
		listId = listIdRaw;
	}

	return {
		kind: "valid",
		change: {
			changeId,
			entityType,
			entityId,
			operation,
			changedAt,
			payload,
			payloadJson,
			listId,
		},
	};
}

function compareVersion(
	changedAt: string,
	opRank: number,
	changeId: string,
	existing: { versionChangedAt: string; versionOpRank: number; versionChangeId: string },
): number {
	if (changedAt !== existing.versionChangedAt) {
		return changedAt > existing.versionChangedAt ? 1 : -1;
	}
	if (opRank !== existing.versionOpRank) {
		return opRank > existing.versionOpRank ? 1 : -1;
	}
	if (changeId !== existing.versionChangeId) {
		return changeId > existing.versionChangeId ? 1 : -1;
	}
	return 0;
}

function toAuthoritative(state: EntityState | undefined): Authoritative | null {
	if (!state) {
		return null;
	}
	return {
		entityType: state.entityType,
		entityId: state.entityId,
		operation: state.deleted ? "delete" : "upsert",
		changedAtUtc: state.versionChangedAt,
		payload: state.deleted ? null : state.payload,
	};
}

async function cascadeChangeId(listChangeId: string, taskId: string): Promise<string> {
	return (await sha256Hex(`cascade:${listChangeId}:${taskId}`)).slice(0, 32);
}

function parseStoredPushResult(value: unknown): PushResult {
	if (!isPlainObject(value)) {
		throw new Error("Corrupt stored idempotency result");
	}
	const changeIdValue = value.changeId;
	if (typeof changeIdValue !== "string" && changeIdValue !== null) {
		throw new Error("Corrupt stored idempotency result");
	}
	if (value.status === "applied" && typeof value.serverSeq === "number") {
		return { changeId: changeIdValue, status: "applied", serverSeq: value.serverSeq };
	}
	if (value.status === "ignored") {
		const raw = value.authoritative;
		const serverSeq = typeof value.serverSeq === "number" ? value.serverSeq : undefined;
		if (raw === null || raw === undefined) {
			return serverSeq !== undefined
				? { changeId: changeIdValue, status: "ignored", serverSeq, authoritative: null }
				: { changeId: changeIdValue, status: "ignored", authoritative: null };
		}
		if (
			isPlainObject(raw) &&
			isEntityType(raw.entityType) &&
			typeof raw.entityId === "string" &&
			isOperation(raw.operation) &&
			typeof raw.changedAtUtc === "string" &&
			(raw.payload === null || raw.payload === undefined || isPlainObject(raw.payload))
		) {
			const authoritative: Authoritative = {
				entityType: raw.entityType,
				entityId: raw.entityId,
				operation: raw.operation,
				changedAtUtc: raw.changedAtUtc,
				payload: isPlainObject(raw.payload) ? raw.payload : null,
			};
			return serverSeq !== undefined
				? { changeId: changeIdValue, status: "ignored", serverSeq, authoritative }
				: { changeId: changeIdValue, status: "ignored", authoritative };
		}
		throw new Error("Corrupt stored idempotency result");
	}
	if (value.status === "rejected" && isPlainObject(value.error)) {
		const code = value.error.code;
		const message = value.error.message;
		if (typeof code === "string" && typeof message === "string") {
			return {
				changeId: changeIdValue,
				status: "rejected",
				error: { code, message },
			};
		}
	}
	throw new Error("Corrupt stored idempotency result");
}

function resultRows(result: D1Result | undefined): Array<JsonObject> {
	const rows = result?.results ?? [];
	const out: Array<JsonObject> = [];
	for (const row of rows) {
		if (isPlainObject(row)) {
			out.push(row);
		}
	}
	return out;
}

async function prefetchProcessedAndSeq(
	db: D1Database,
	userId: string,
	changeIds: Array<string>,
): Promise<{ nextSeq: number; stored: Map<string, PushResult> }> {
	const statements: Array<D1PreparedStatement> = [
		db.prepare("SELECT next_seq FROM user_seq WHERE user_id = ?").bind(userId),
	];
	const uniqueIds = Array.from(new Set(changeIds));
	for (const ids of chunk(uniqueIds, 90)) {
		const placeholders = ids.map(() => "?").join(",");
		statements.push(
			db
				.prepare(
					`SELECT change_id, result_json FROM processed_changes
					 WHERE user_id = ? AND change_id IN (${placeholders})`,
				)
				.bind(userId, ...ids),
		);
	}
	const batches = await db.batch(statements);
	const seqResult = resultRows(batches[0])[0];
	const nextSeq = seqResult && typeof seqResult.next_seq === "number" ? seqResult.next_seq : 1;
	const stored = new Map<string, PushResult>();
	for (let i = 1; i < batches.length; i++) {
		for (const row of resultRows(batches[i])) {
			const changeId = row.change_id;
			const resultJson = row.result_json;
			if (typeof changeId !== "string" || typeof resultJson !== "string") {
				throw new Error("Corrupt stored idempotency result");
			}
			let parsed: unknown;
			try {
				parsed = JSON.parse(resultJson);
			} catch {
				// Corrupt stored result should not silently disappear; surface as 500.
				throw new Error("Corrupt stored idempotency result");
			}
			stored.set(changeId, parseStoredPushResult(parsed));
		}
	}
	return { nextSeq, stored };
}

function rowToState(row: JsonObject): EntityState | null {
	const entityType = row.entity_type;
	const entityId = row.entity_id;
	const deleted = row.deleted;
	const payloadJson = row.payload_json;
	const listId = row.list_id;
	const versionChangedAt = row.version_changed_at;
	const versionChangeId = row.version_change_id;
	const versionOpRank = row.version_op_rank;
	const serverSeq = row.server_seq;
	if (
		!isEntityType(entityType) ||
		typeof entityId !== "string" ||
		typeof deleted !== "number" ||
		typeof versionChangedAt !== "string" ||
		typeof versionChangeId !== "string" ||
		typeof versionOpRank !== "number" ||
		typeof serverSeq !== "number"
	) {
		return null;
	}
	let payload: JsonObject | null = null;
	if (deleted === 0 && typeof payloadJson === "string") {
		try {
			const parsed: unknown = JSON.parse(payloadJson);
			payload = isPlainObject(parsed) ? parsed : null;
		} catch {
			payload = null;
		}
	}
	return {
		entityType,
		entityId,
		deleted: deleted !== 0,
		payload,
		payloadJson: deleted === 0 && typeof payloadJson === "string" ? payloadJson : null,
		listId: entityType === "Task" && typeof listId === "string" ? listId : null,
		versionChangedAt,
		versionChangeId,
		versionOpRank,
		serverSeq,
	};
}

async function prefetchEntitiesAndTasks(
	db: D1Database,
	userId: string,
	refs: Array<{ entityType: EntityType; entityId: string }>,
	listDeleteIds: Array<string>,
): Promise<{
	entities: Map<string, EntityState>;
	liveTasksByList: Map<string, Set<string>>;
}> {
	const entities = new Map<string, EntityState>();
	const liveTasksByList = new Map<string, Set<string>>();

	type QueryInfo =
		| { kind: "entities"; entityType: EntityType }
		| { kind: "tasks"; listIds: Array<string> };
	const statements: Array<D1PreparedStatement> = [];
	const infos: Array<QueryInfo> = [];

	const byType = new Map<EntityType, Set<string>>();
	for (const ref of refs) {
		let set = byType.get(ref.entityType);
		if (!set) {
			set = new Set<string>();
			byType.set(ref.entityType, set);
		}
		set.add(ref.entityId);
	}
	for (const [entityType, idSet] of byType) {
		for (const ids of chunk(Array.from(idSet), 90)) {
			const placeholders = ids.map(() => "?").join(",");
			statements.push(
				db
					.prepare(
						`SELECT entity_type, entity_id, deleted, payload_json, list_id,
						        version_changed_at, version_change_id, version_op_rank, server_seq
						 FROM entities
						 WHERE user_id = ? AND entity_type = ? AND entity_id IN (${placeholders})`,
					)
					.bind(userId, entityType, ...ids),
			);
			infos.push({ kind: "entities", entityType });
		}
	}

	const uniqueListIds = Array.from(new Set(listDeleteIds));
	for (const ids of chunk(uniqueListIds, 90)) {
		const placeholders = ids.map(() => "?").join(",");
		statements.push(
			db
				.prepare(
					`SELECT entity_id, list_id FROM entities
					 WHERE user_id = ? AND entity_type = 'Task' AND deleted = 0
					   AND list_id IN (${placeholders})
					 ORDER BY entity_id ASC`,
				)
				.bind(userId, ...ids),
		);
		infos.push({ kind: "tasks", listIds: ids });
	}

	if (statements.length === 0) {
		return { entities, liveTasksByList };
	}
	const batches = await db.batch(statements);
	for (let i = 0; i < batches.length; i++) {
		const info = infos[i];
		const rows = resultRows(batches[i]);
		if (!info) {
			continue;
		}
		if (info.kind === "entities") {
			for (const row of rows) {
				const state = rowToState(row);
				if (state) {
					entities.set(entityKey(state.entityType, state.entityId), state);
				}
			}
		} else {
			for (const row of rows) {
				const entityId = row.entity_id;
				const listId = row.list_id;
				if (typeof entityId !== "string" || typeof listId !== "string") {
					continue;
				}
				let set = liveTasksByList.get(listId);
				if (!set) {
					set = new Set<string>();
					liveTasksByList.set(listId, set);
				}
				set.add(entityId);
			}
		}
	}
	return { entities, liveTasksByList };
}

function isRetryableConcurrencyError(error: unknown): boolean {
	const message = error instanceof Error ? error.message : String(error);
	return /concurrent_push|UNIQUE constraint failed|SQLITE_CONSTRAINT|SQLITE_BUSY|database is locked/i.test(
		message,
	);
}

function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => {
		setTimeout(resolve, ms);
	});
}

export async function handlePush(
	db: D1Database,
	userId: string,
	deviceId: string,
	changes: Array<JsonValue>,
): Promise<Response> {
	if (changes.length === 0) {
		return jsonResponse(200, { results: [] });
	}

	const maxAttempts = 20;
	for (let attempt = 0; attempt < maxAttempts; attempt++) {
		try {
			const results = await runPushAttempt(db, userId, deviceId, changes);
			return jsonResponse(200, { results });
		} catch (error) {
			if (isRetryableConcurrencyError(error) && attempt < maxAttempts - 1) {
				const backoff = Math.min(250, 5 + attempt * 5 + Math.floor(Math.random() * 15));
				await sleep(backoff);
				continue;
			}
			throw error;
		}
	}
	throw new Error("Push failed after retries");
}

async function runPushAttempt(
	db: D1Database,
	userId: string,
	deviceId: string,
	changes: Array<JsonValue>,
): Promise<Array<PushResult>> {
	// 1. Extract ids and prefetch idempotency records + current sequence.
	const basic: Array<BasicItem> = changes.map((item, index) => {
		if (!isPlainObject(item)) {
			return { index, validId: false, changeId: null };
		}
		const rawId = item.changeId;
		if (!isValidHex32(rawId)) {
			return {
				index,
				validId: false,
				changeId: typeof rawId === "string" ? rawId : null,
			};
		}
		return { index, validId: true, changeId: rawId, raw: item };
	});

	const validIds: Array<string> = [];
	for (const item of basic) {
		if (item.validId) {
			validIds.push(item.changeId);
		}
	}
	const prefetched: PrefetchedRows = {
		nextSeq: 1,
		stored: new Map(),
		entities: new Map(),
		liveTasksByList: new Map(),
	};
	if (validIds.length > 0) {
		const { nextSeq, stored } = await prefetchProcessedAndSeq(db, userId, validIds);
		prefetched.nextSeq = nextSeq;
		prefetched.stored = stored;
	}

	// 2. Validate new (not already processed) changes and determine refs.
	const outcomes: Array<ValidationOutcome | { kind: "stored"; result: PushResult }> = [];
	const refs: Array<{ entityType: EntityType; entityId: string }> = [];
	const listDeleteIds: Array<string> = [];
	for (const item of basic) {
		if (!item.validId) {
			outcomes.push({ kind: "invalid_id", changeId: item.changeId });
			continue;
		}
		const stored = prefetched.stored.get(item.changeId);
		if (stored) {
			outcomes.push({ kind: "stored", result: stored });
			continue;
		}
		const outcome = validateChange(item.changeId, item.raw);
		outcomes.push(outcome);
		if (outcome.kind === "valid") {
			const change = outcome.change;
			refs.push({ entityType: change.entityType, entityId: change.entityId });
			if (change.entityType === "Task" && change.operation === "upsert" && change.listId) {
				refs.push({ entityType: "List", entityId: change.listId });
			}
			if (change.entityType === "List" && change.operation === "delete") {
				listDeleteIds.push(change.entityId);
			}
		}
	}

	if (refs.length > 0 || listDeleteIds.length > 0) {
		const statePrefetch = await prefetchEntitiesAndTasks(db, userId, refs, listDeleteIds);
		prefetched.entities = statePrefetch.entities;
		prefetched.liveTasksByList = statePrefetch.liveTasksByList;
	}

	// 3. Process in request order against the in-memory snapshot.
	const stateMap = new Map(prefetched.entities);
	const newProcessed = new Map<string, PushResult>();
	const processedWrites: Array<ProcessedWrite> = [];
	const logRows: Array<LogRow> = [];
	const entityWrites: Array<EntityState> = [];
	const results: Array<PushResult> = [];
	let currentSeq = prefetched.nextSeq;
	const processedAt = nowUtcCanonical();

	const recordProcessed = (changeId: string, result: PushResult) => {
		newProcessed.set(changeId, result);
		processedWrites.push({ changeId, result, processedAt });
	};

	for (let i = 0; i < basic.length; i++) {
		const outcome = outcomes[i];
		const item = basic[i];

		if (!outcome || !item) {
			continue;
		}
		if (outcome.kind === "stored") {
			results.push(outcome.result);
			continue;
		}
		if (outcome.kind === "invalid_id") {
			results.push(makeRejected(outcome.changeId, "invalid_change", "Invalid change."));
			continue;
		}
		if (outcome.kind === "invalid") {
			if (item.validId) {
				const existing = newProcessed.get(item.changeId);
				if (existing) {
					results.push(existing);
					continue;
				}
			}
			const result = makeRejected(outcome.changeId, outcome.error.code, outcome.error.message);
			if (item.validId) {
				recordProcessed(item.changeId, result);
			}
			results.push(result);
			continue;
		}

		// outcome.kind === "valid"
		const change = outcome.change;
		const existingResult = newProcessed.get(change.changeId);
		if (existingResult) {
			results.push(existingResult);
			continue;
		}
		const key = entityKey(change.entityType, change.entityId);

		if (change.entityType === "Task" && change.operation === "upsert") {
			const listId = change.listId;
			if (listId === null) {
				const result = makeRejected(
					change.changeId,
					"invalid_payload",
					"Task payload must include a valid listId.",
				);
				recordProcessed(change.changeId, result);
				results.push(result);
				continue;
			}
			const listState = stateMap.get(entityKey("List", listId));
			if (!listState) {
				const result = makeRejected(
					change.changeId,
					"parent_missing",
					"Referenced list does not exist.",
				);
				recordProcessed(change.changeId, result);
				results.push(result);
				continue;
			}
			if (listState.deleted) {
				const existingTask = stateMap.get(key);
				const result: PushResult = existingTask
					? {
							changeId: change.changeId,
							status: "ignored",
							serverSeq: existingTask.serverSeq,
							authoritative: toAuthoritative(existingTask),
						}
					: {
							changeId: change.changeId,
							status: "ignored",
							authoritative: null,
						};
				recordProcessed(change.changeId, result);
				results.push(result);
				continue;
			}
		}

		const current = stateMap.get(key);
		const opRank = change.operation === "delete" ? 1 : 0;
		const wins = !current || compareVersion(change.changedAt, opRank, change.changeId, current) > 0;

		if (!wins) {
			const result: PushResult = current
				? {
						changeId: change.changeId,
						status: "ignored",
						serverSeq: current.serverSeq,
						authoritative: toAuthoritative(current),
					}
				: {
						changeId: change.changeId,
						status: "ignored",
						authoritative: null,
					};
			recordProcessed(change.changeId, result);
			results.push(result);
			continue;
		}

		// Applied.
		const seq = currentSeq++;
		const newState: EntityState = {
			entityType: change.entityType,
			entityId: change.entityId,
			deleted: change.operation === "delete",
			payload: change.operation === "upsert" ? change.payload : null,
			payloadJson: change.operation === "upsert" ? change.payloadJson : null,
			listId: change.entityType === "Task" && change.operation === "upsert" ? change.listId : null,
			versionChangedAt: change.changedAt,
			versionChangeId: change.changeId,
			versionOpRank: opRank,
			serverSeq: seq,
		};
		stateMap.set(key, newState);
		entityWrites.push(newState);
		logRows.push({
			seq,
			entityType: change.entityType,
			entityId: change.entityId,
			changeId: change.changeId,
			operation: change.operation,
			changedAt: change.changedAt,
		});
		const result: PushResult = {
			changeId: change.changeId,
			status: "applied",
			serverSeq: seq,
		};
		recordProcessed(change.changeId, result);
		results.push(result);

		if (change.entityType === "List" && change.operation === "delete") {
			const listId = change.entityId;
			const candidateIds = new Set<string>(prefetched.liveTasksByList.get(listId) ?? []);
			for (const state of stateMap.values()) {
				if (state.entityType === "Task" && !state.deleted && state.listId === listId) {
					candidateIds.add(state.entityId);
				}
			}
			const sortedTaskIds = Array.from(candidateIds).sort();
			for (const taskId of sortedTaskIds) {
				const taskKey = entityKey("Task", taskId);
				const currentTask = stateMap.get(taskKey);
				if (currentTask) {
					if (currentTask.deleted || currentTask.listId !== listId) {
						continue;
					}
				}
				const cascadeSeq = currentSeq++;
				const cascadeId = await cascadeChangeId(change.changeId, taskId);
				const tombstone: EntityState = {
					entityType: "Task",
					entityId: taskId,
					deleted: true,
					payload: null,
					payloadJson: null,
					listId: null,
					versionChangedAt: change.changedAt,
					versionChangeId: cascadeId,
					versionOpRank: 1,
					serverSeq: cascadeSeq,
				};
				stateMap.set(taskKey, tombstone);
				entityWrites.push(tombstone);
				logRows.push({
					seq: cascadeSeq,
					entityType: "Task",
					entityId: taskId,
					changeId: cascadeId,
					operation: "delete",
					changedAt: change.changedAt,
				});
			}
		}
	}

	// 4. Commit everything in one atomic D1 batch, guarded by sequence OCC.
	const statements: Array<D1PreparedStatement> = [
		db
			.prepare("INSERT INTO push_guard (user_id, expected_seq) VALUES (?, ?)")
			.bind(userId, prefetched.nextSeq),
		db.prepare("DELETE FROM push_guard WHERE user_id = ?").bind(userId),
	];
	const appliedRows = logRows.length;
	if (appliedRows > 0) {
		statements.push(
			db.prepare("INSERT OR IGNORE INTO user_seq (user_id, next_seq) VALUES (?, 1)").bind(userId),
			db.prepare("UPDATE user_seq SET next_seq = ? WHERE user_id = ?").bind(currentSeq, userId),
		);
	}
	for (const row of logRows) {
		statements.push(
			db
				.prepare(
					`INSERT INTO changes
					 (user_id, seq, entity_type, entity_id, change_id, operation, changed_at, origin_device_id)
					 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				)
				.bind(
					userId,
					row.seq,
					row.entityType,
					row.entityId,
					row.changeId,
					row.operation,
					row.changedAt,
					deviceId,
				),
		);
	}
	for (const state of entityWrites) {
		statements.push(
			db
				.prepare(
					`INSERT INTO entities
					 (user_id, entity_type, entity_id, deleted, payload_json, list_id,
					  version_changed_at, version_change_id, version_op_rank, server_seq, received_at)
					 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
					 ON CONFLICT(user_id, entity_type, entity_id) DO UPDATE SET
					   deleted = excluded.deleted,
					   payload_json = excluded.payload_json,
					   list_id = excluded.list_id,
					   version_changed_at = excluded.version_changed_at,
					   version_change_id = excluded.version_change_id,
					   version_op_rank = excluded.version_op_rank,
					   server_seq = excluded.server_seq,
					   received_at = excluded.received_at`,
				)
				.bind(
					userId,
					state.entityType,
					state.entityId,
					state.deleted ? 1 : 0,
					state.deleted ? null : state.payloadJson,
					state.deleted ? null : state.listId,
					state.versionChangedAt,
					state.versionChangeId,
					state.versionOpRank,
					state.serverSeq,
					processedAt,
				),
		);
	}
	for (const write of processedWrites) {
		statements.push(
			db
				.prepare(
					`INSERT INTO processed_changes
					 (user_id, change_id, status, result_json, processed_at)
					 VALUES (?, ?, ?, ?, ?)`,
				)
				.bind(
					userId,
					write.changeId,
					write.result.status,
					JSON.stringify(write.result),
					write.processedAt,
				),
		);
	}

	if (processedWrites.length > 0 || appliedRows > 0) {
		await db.batch(statements);
	}
	return results;
}
