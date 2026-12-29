-- Todoly sync backend schema (D1 / SQLite)

CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	token_version INTEGER NOT NULL DEFAULT 1,
	disabled INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_seq (
	user_id TEXT PRIMARY KEY,
	next_seq INTEGER NOT NULL DEFAULT 1
);

-- Latest state for every entity, including tombstones.
CREATE TABLE IF NOT EXISTS entities (
	user_id TEXT NOT NULL,
	entity_type TEXT NOT NULL,
	entity_id TEXT NOT NULL,
	deleted INTEGER NOT NULL DEFAULT 0,
	payload_json TEXT,
	list_id TEXT,
	version_changed_at TEXT NOT NULL,
	version_change_id TEXT NOT NULL,
	version_op_rank INTEGER NOT NULL,
	server_seq INTEGER NOT NULL,
	received_at TEXT NOT NULL,
	PRIMARY KEY (user_id, entity_type, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_entities_pull
	ON entities (user_id, server_seq);

CREATE INDEX IF NOT EXISTS idx_entities_task_list
	ON entities (user_id, entity_type, deleted, list_id);

-- Append-only per-user change log.
CREATE TABLE IF NOT EXISTS changes (
	user_id TEXT NOT NULL,
	seq INTEGER NOT NULL,
	entity_type TEXT NOT NULL,
	entity_id TEXT NOT NULL,
	change_id TEXT NOT NULL,
	operation TEXT NOT NULL,
	changed_at TEXT NOT NULL,
	origin_device_id TEXT NOT NULL,
	PRIMARY KEY (user_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_changes_entity
	ON changes (user_id, entity_type, entity_id);

-- Idempotency records for client changeIds.
CREATE TABLE IF NOT EXISTS processed_changes (
	user_id TEXT NOT NULL,
	change_id TEXT NOT NULL,
	status TEXT NOT NULL,
	result_json TEXT NOT NULL,
	processed_at TEXT NOT NULL,
	PRIMARY KEY (user_id, change_id)
);

CREATE INDEX IF NOT EXISTS idx_processed_changes_at
	ON processed_changes (processed_at);

CREATE TABLE IF NOT EXISTS login_rate_limits (
	rate_key TEXT PRIMARY KEY,
	window_start INTEGER NOT NULL,
	failures INTEGER NOT NULL,
	blocked_until INTEGER NOT NULL DEFAULT 0
);

-- Optimistic concurrency guard used by push batches. The trigger aborts a
-- transaction if another push advanced the user's sequence after our snapshot.
CREATE TABLE IF NOT EXISTS push_guard (
	user_id TEXT NOT NULL,
	expected_seq INTEGER NOT NULL
);

CREATE TRIGGER IF NOT EXISTS push_guard_assert
BEFORE INSERT ON push_guard
FOR EACH ROW
WHEN COALESCE((SELECT next_seq FROM user_seq WHERE user_id = NEW.user_id), 1) <> NEW.expected_seq
BEGIN
	SELECT RAISE(ABORT, 'concurrent_push');
END;
