# Todoly Sync Backend — Instructions for the Backend Agent

You are building the sync backend for **Todoly**, a cross-platform, **offline-first** to-do app
(Avalonia/.NET desktop, Android, iOS, browser, TUI). The client stores everything locally in SQLite
(`Todoly.Data/Services/SqliteStateRepository.cs`, schema v4) and already has a `SyncOutbox` table and
`SyncMetadata.device_id`. There is no sync client yet; another agent will build it against this
contract.

**Your job:** a small, multi-user HTTP service that stores each user's data and lets clients
push/pull changes so multiple devices converge. This document is the contract. Do not change the
client code or the contract unilaterally — if something is impossible or ambiguous, report back
before deviating.

---

## 1. Hard constraints (non-negotiable)

1. **HTTP methods:** the API uses **only `QUERY`, `POST`, and `DELETE`**.
   - `QUERY` (IETF HTTP QUERY method, safe + idempotent, JSON request body) for **all authenticated reads**.
   - `POST` for **login** and **all writes** (sync push).
   - `DELETE` is allowed for explicit destructive/maintenance operations only; it is **not required**
     for v1 because entity deletions travel inside a `POST` push as tombstones.
   - **Never** expose `GET`, `HEAD`, `PUT`, or `PATCH`. No query-string APIs.
   - **Verify early that `QUERY` actually works on your hosting stack, runtime router, reverse proxy,
     and CDN** (e.g. `curl -X QUERY ...`). Many frameworks/proxies reject unknown methods. If `QUERY`
     is blocked in your deployment target, stop and tell us immediately; do not silently substitute
     `POST` for reads.
2. **One URL only — the root `/`.** There are **no other endpoints or paths** (no `/api/...`,
   `/sync`, `/login`, `/v1`, etc.). The frontend's configured "server URL" is the exact URL every
   request is sent to (it may include a host, port, and optional reverse-proxy path prefix — call it
   exactly as configured, do not append anything). **Requests are dispatched by HTTP method + the
   JSON body's `op` field.** No routing by path or query string. Versioning is via the body field
   `apiVersion` (see §4).
3. **Frontend config is exactly three values: server URL, username, password.** Every credential,
   identity, and routing decision must derive from those three. No API keys, tenant/org slugs, device
   pairing codes, or extra login fields. Tokens are an internal runtime detail (see §3): the client
   obtains a JWT by logging in with the stored username/password and can silently re-login whenever
   needed. No separate config/token fields exist in the app.
4. **Offline-first:** the local SQLite DB is the source of truth for the UI. The server is never
   required for the app to start, display, or edit data. It can be unreachable for days. Assume
   clients retry, go offline mid-request, and come back with large queues of local changes.

---

## 2. Authentication — JWT (no Basic auth, no cookies)

All traffic is HTTPS (plain HTTP allowed only for `localhost` dev). Auth is stateless **JWT Bearer
tokens in the `Authorization: Bearer <jwt>` header** (not cookies, not Basic auth).

### Login
- `POST` to the URL with `{ "op": "login", "username": "...", "password": "..." }` — the **only**
  operation allowed without a token.
- Usernames: normalize to lowercase, 1–64 chars, `[a-z0-9._-]`. Password: 8–256 chars.
- Passwords are stored only as a strong salted hash (Argon2id preferred; bcrypt/scrypt acceptable),
  verified in constant time (use a dummy hash for unknown users to reduce timing leaks).
- On success return `200` with a signed JWT (see §4.1). **No refresh token** is needed: the client
  keeps username/password locally and re-calls `op: "login"` when the token expires or a request
  returns `401`. Token lifetime: configurable, recommended 1–24 hours.
- Wrong username or password → `401` with `{ "error": { "code": "invalid_credentials", "message": "Invalid username or password." } }`.
  Never reveal whether the username exists. Rate-limit failed logins per IP + username.
- **Do not auto-create accounts** on failed/unknown login (a typo would create a ghost account).
  Users are provisioned out of band (CLI/admin command in your service); document how.

### Token requirements
- Sign with HS256 using a secret from the environment (≥ 256-bit random, never hardcoded/committed)
  or an asymmetric algorithm (RS256/EdDSA). Verify signature with an explicit algorithm allow-list
  (reject `alg: none` and unexpected algorithms), verify `exp` (and `iss` if you set one).
- Claims: `sub` = stable internal user ID (string), `username`, `iat`, `exp`, and a token-version
  claim `tv` equal to the user's stored `token_version` (bump it on password reset/change or account
  disable). On every authenticated request, verify signature + expiry + that the user still exists
  and `tv` matches — so password resets invalidate old tokens immediately.
- `401` responses for missing/invalid/expired tokens use error codes the client can distinguish:
  `token_missing`, `invalid_token`, `token_expired` (all HTTP 401). Never process the body on 401.
  The client will re-login once and retry the request on any of these.
- **User identity always comes from the verified JWT (`sub`).** Ignore/reject any `userId`,
  `username`, or account identifier inside `pull`/`push` bodies. A user must never be able to read,
  write, or infer another user's data.
- Never log passwords, Authorization headers, JWTs, or request bodies (task titles/notes are private
  user data). Never put tokens in URLs.

**Browser-build note:** the app also has a WASM browser target. Bearer auth + JSON bodies trigger
the browser's automatic CORS preflight (`OPTIONS` to the same URL). `OPTIONS` is not an app method
and is fine to answer if you support the browser target (allow `Authorization`, `Content-Type`;
allow methods `QUERY, POST, DELETE`). If that is out of scope, say so in your README; native/desktop/
CLI targets are the priority.

---

## 3. Single-URL protocol envelope

Every request is an HTTPS request to **the one configured URL** with `Content-Type: application/json`
and a JSON object body. All bodies contain `"op"` (operation) and may include `"apiVersion": 1`.
If `apiVersion` is missing treat it as `1`; reject unsupported values with `400`
`unsupported_api_version`. Ignore unknown extra envelope fields for forward compatibility.

| HTTP method | `op` | Auth | Purpose |
|---|---|---|---|
| `POST` | `login` | none | Exchange username/password for a JWT |
| `QUERY` | `status` | Bearer | Connection test, user info, current cursor, server time |
| `QUERY` | `pull` | Bearer | Incremental read of changes since a cursor |
| `POST` | `push` | Bearer | Batch upsert/delete changes from the client outbox |
| `DELETE` | (any) | Bearer | Optional admin/maintenance only; not needed for v1 |

- Unknown `op` → `400` `{ "error": { "code": "invalid_request", "message": "Unknown op." } }`.
- Method/op mismatch (e.g. `op: "login"` sent with `QUERY`) → `400` `invalid_request`.
- Any HTTP method other than `POST`, `QUERY`, `DELETE` → `405` with `Allow: QUERY, POST, DELETE`.
- Every response is `Cache-Control: no-store`.

### 3.1 JSON data model on the wire

camelCase, UTF-8. IDs are client-generated 32-char lowercase hex GUIDs
(`Guid.NewGuid().ToString("N")`). **Server must accept client IDs and never reassign them.**

Synced entity types (v1, exact casing):

| `entityType` | `payload` shape |
|---|---|
| `ListGroup` | `{ "id", "name", "sortOrder", "isCollapsed", "createdAt", "updatedAtUtc" }` |
| `List` | `{ "id", "name", "groupId", "sortOrder", "colorKey", "iconKey", "backgroundImagePath", "createdAt", "updatedAtUtc" }` |
| `Task` | `{ "id", "listId", "groupName", "priority", "title", "notes", "isCompleted", "isImportant", "isMyDay", "dueDate", "reminder", "completedAt", "createdAt", "updatedAtUtc", "repeatKey", "steps":[{ "id", "title", "isCompleted" }], "attachments":[{ "id", "fileName", "sizeText" }] }` |

Notes:
- `Task.steps` and `Task.attachments` belong to the Task aggregate. There are no separate step or
  attachment entities. A Task upsert replaces its steps/attachments wholesale; deleting a Task
  deletes them.
- `priority` is integer 0–3 (`None, Low, Medium, High`). `repeatKey` is one of
  `none, daily, weekdays, weekly, monthly, yearly`.
- `backgroundImagePath` is a **device-local file path**: ignore/blank it in sync. No file/binary
  transfer in v1. Attachments are metadata only.
- **Not synced in v1:** `AppSettings` (theme, tray, notifications, last-opened date, profile
  fields), `SmartListAppearances`, and sample/seed data. They are device-local. New users start
  with an empty account on the server — never seed sample lists/tasks.

Timestamps and payload opacity:
- `updatedAtUtc` and the envelope's `changedAtUtc` are **UTC instants**, ISO-8601 with `Z`, up to 7
  fractional digits (e.g. `2026-12-30T14:22:05.1234567Z`). Parse/normalize these to UTC for version
  comparison; emit RFC 3339 UTC.
- All other date fields inside `payload` (`createdAt`, `dueDate`, `reminder`, `completedAt`) are
  the client's opaque local wall-clock strings. **Store and return them byte-for-byte; never parse,
  reformat, or timezone-convert them.**
- Treat `payload` as an **opaque JSON object** once validated (must be a JSON object, bounded size).
  Preserve unknown/extra fields untouched and return them on pull. This lets the client add fields
  without server migrations.
- A `List` whose `groupId` is empty or points to a missing group is valid. Only `Task → List` is a
  strict relationship (see §6).

---

## 4. Operations (all on the single URL)

All examples below go to the **same configured URL**, prefixed with `POST`/`QUERY`/`DELETE` only —
never a path. Authenticated operations carry `Authorization: Bearer <jwt>`.

### 4.1 `POST` — `op: "login"`
Request:
```json
{ "op": "login", "username": "alice", "password": "correct horse battery staple" }
```
Response `200`:
```json
{ "token": "<jwt>", "tokenType": "Bearer", "expiresAtUtc": "2026-12-31T14:22:05Z" }
```
Errors: `401 invalid_credentials`, `429 rate_limited` (with `Retry-After`), `400 invalid_request`.

### 4.2 `QUERY` — `op: "status"` (connection test)
Request:
```json
{ "op": "status", "apiVersion": 1 }
```
Response `200`:
```json
{ "username": "alice", "cursor": 250, "serverTimeUtc": "2026-12-30T14:22:05.1234567Z" }
```
Used by the app's "Test connection" control (login first, then status).

### 4.3 `QUERY` — `op: "pull"` (incremental read)
Request:
```json
{ "op": "pull", "since": 0, "limit": 500 }
```
- `since`: last cursor the client has fully processed (exclusive; `0` = full initial sync).
- `limit`: default 500, max 1000.

Response `200`:
```json
{
  "cursor": 250,
  "hasMore": false,
  "changes": [
    { "seq": 248, "entityType": "List", "entityId": "9f2c...", "operation": "upsert",
      "changedAtUtc": "2026-12-30T14:20:01.0000000Z", "payload": { "...": "..." } },
    { "seq": 249, "entityType": "Task", "entityId": "1a7b...", "operation": "delete",
      "changedAtUtc": "2026-12-30T14:21:00.0000000Z", "payload": null }
  ]
}
```
Rules:
- Return state changes with `seq > since`, ascending `seq`.
- If an entity changed multiple times since `since`, you may return only its **latest** state
  (recommended), but the cursor must still advance past all consumed log rows so nothing is ever
  skipped. After paging until `hasMore == false`, the client must hold the latest state of every
  entity whose state changed after the original `since`.
- `cursor` = highest seq consumed by this page; when there are no changes, echo `since`.
  `hasMore` = true when more changes with seq > `cursor` exist.
- `operation` is `"upsert"` (entity is live, `payload` present) or `"delete"` (entity is deleted,
  `payload: null`).
- Pull includes the caller's own pushed changes; that is fine (client applies idempotently).
- `QUERY` must be read-only/safe and repeatable: the same `since` returns the same page (as long as
  retention holds).

### 4.4 `POST` — `op: "push"` (batch write)
Request:
```json
{
  "op": "push",
  "deviceId": "6c3e...32hex...",
  "changes": [
    { "changeId": "c01d...32hex...", "entityType": "Task", "entityId": "1a7b...",
      "operation": "upsert", "changedAtUtc": "2026-12-30T14:22:05.1234567Z", "payload": { "...": "..." } },
    { "changeId": "c02e...32hex...", "entityType": "Task", "entityId": "1a7b...",
      "operation": "delete", "changedAtUtc": "2026-12-30T14:23:00.0000000Z" }
  ]
}
```
- `changes`: 0–500 items per request; body max 5 MB. Exceeding either → `413` with
  `{ "error": { "code": "payload_too_large", ... } }`.
- `changeId` is the client outbox row's unique ID: a UUID reused on every retry of the same change.
- `changedAtUtc` is the change's version timestamp (for deletes too). `payload` is required for
  upserts, omitted/null for deletes. For upserts the payload's own `updatedAtUtc` may match
  `changedAtUtc`; the envelope `changedAtUtc` is what conflict resolution uses.

Response `200`:
```json
{
  "results": [
    { "changeId": "c01d...", "status": "applied", "serverSeq": 251 },
    { "changeId": "c02e...", "status": "ignored", "serverSeq": 251,
      "authoritative": { "entityType": "Task", "entityId": "1a7b...", "operation": "upsert",
        "changedAtUtc": "2026-12-30T14:24:00.0000000Z", "payload": { "...": "..." } } }
  ]
}
```
- `status`:
  - `"applied"` — change won and is now stored (assigned a new `serverSeq`).
  - `"ignored"` — change lost conflict resolution (or is stale); **no** state change. Include
    `authoritative`: the current winning record (with `operation: "delete"`, `payload: null` if the
    entity is deleted; `authoritative: null` if the entity does not exist on the server).
  - `"rejected"` — invalid/unprocessable change, with `"error": { "code", "message" }` (e.g.
    `invalid_change`, `unsupported_entity_type`, `parent_missing`, `invalid_payload`).
    One rejected change must not fail the rest of the batch.
- Results are returned in request order, exactly one per change. A malformed request envelope
  (not JSON, missing `changes`, invalid `deviceId`, > limits) fails the whole request with `400`
  and applies nothing.
- **Idempotency:** `changeId` is unique per user. Persist processed change results. If the same
  `changeId` arrives again (retry after timeout), return the originally stored result without
  re-applying anything. Retain idempotency records at least 30 days (longer is better).
- Apply the batch in a single DB transaction, serialized per user (lock the user's sequence
  counter). Either a change applies and its change-log row is written, or nothing changes for it.
- Accepted changes are appended to the user's change log with a strictly increasing per-user
  `seq` starting at 1. Ignored/rejected changes consume no `seq` and append no log row.
- Do not mutate `payload`. Do not generate IDs. Do not reject payloads for extra fields.

### 4.5 Allowed `DELETE` usage
Optional and not needed for v1 sync. If you add destructive admin/maintenance ops (e.g.
`{ "op": "purgeTombstones" }` or `{ "op": "deleteAccount" }` sent with HTTP `DELETE` to the same
URL), they must still require a Bearer token, be user-scoped, and never let a delete bypass
version/tombstone semantics for sync. Document any such `op`. No other methods anywhere.

### 4.6 Errors
```json
{ "error": { "code": "invalid_request", "message": "human readable" } }
```
HTTP codes: `400 invalid_request` / `unsupported_api_version`, `401 invalid_credentials` /
`token_missing` / `invalid_token` / `token_expired`, `405 method_not_allowed`, `413
payload_too_large`, `429 rate_limited` (with `Retry-After`), `500 server_error`. Do not leak stack
traces or whether a username exists. All responses `Cache-Control: no-store`.

---

## 5. Conflict resolution (must be deterministic and order-independent)

Each entity `(user, entityType, entityId)` has a current winning version identified by the change
that last won: `(changedAtUtc, operationRank, changeId)` where `operationRank` is `1` for `delete`,
`0` for `upsert`. Compare tuples lexicographically, **higher wins**:

1. Later `changedAtUtc` wins (UTC instant comparison).
2. Exact timestamp tie: **delete beats upsert**; if both are upserts, lexicographically greater
   `changeId` wins.

Consequences:
- Same set of changes pushed in **any order** produces the same final state on the server.
- A stale offline edit pushed after a newer delete is `ignored`, and the tombstone stays.
- An upsert with a **strictly newer** `changedAtUtc` than a tombstone revives the entity (this is
  intended, e.g. user restored an item on another device).
- Duplicate `changeId` is handled by idempotency before comparison.
- An ignored change does not overwrite the stored winning version.

Relationship rules:
- `Task.listId` must reference an existing (non-deleted) `List` at apply time, or a `List` created
  earlier in the same batch. Process changes in request order inside the transaction. If the list
  is missing → per-change `rejected` with `parent_missing`.
- If the referenced list is a **tombstone**: a Task upsert is `ignored` with the task's tombstone
  as `authoritative` (or `authoritative: null` if no task tombstone exists; do not create live
  orphans). Never store a live task under a deleted list.
- When a `List` delete wins, **cascade-tombstone every Task currently in that list** with the same
  `changedAtUtc`, one new change-log row/seq each, and deterministic server-generated change IDs
  (e.g. hash of list changeId + task id) so retries don't duplicate them. Return those cascaded
  tombstones to other devices via pull. (Do not add extra `results` entries for cascaded tasks;
  the client will see them on the next pull.)
- `Task.listId` update (moving a task to another list) is an ordinary Task upsert; validate the
  new list the same way.
- `List.groupId` is a soft reference: do not reject lists for missing groups.

Clock skew: use the client's `changedAtUtc` for ordering as specified (clients use UTC wall clocks).
Sanity-check only absurd values (e.g. reject years outside 2000–2100 as `invalid_change`), and store
`receivedAtUtc` for audit. Keep the winning change's original `changeId` and `changedAtUtc`.

---

## 6. Storage guidance (any durable DB)

Recommended shape (Postgres/SQLite/D1/etc.):

- `users(id, username UNIQUE, password_hash, token_version, created_at)`
- `entities(user_id, entity_type, entity_id, deleted, payload_json, version_changed_at,
  version_change_id, version_op, server_seq, received_at, PRIMARY KEY(user_id, entity_type, entity_id))`
  — latest state for every live entity **and** tombstone.
- `changes(user_id, seq, entity_type, entity_id, change_id, operation, changed_at,
  origin_device_id, PRIMARY KEY(user_id, seq))` — append-only per-user log.
- `processed_changes(user_id, change_id, status, result_json, processed_at,
  PRIMARY KEY(user_id, change_id))` — idempotency.
- `user_seq(user_id, next_seq)` — per-user monotonic counter incremented in the same transaction as
  applying a change (one change row per applied change; also one per cascaded tombstone).

Pull implementation: find entities whose `server_seq > since`, order by `server_seq` ascending,
limit `limit`; `cursor` = last returned `server_seq` (or `since` if empty); `hasMore` = any entity
with `server_seq > cursor`. Because each entity stores only its latest state, multiple changes
since `since` naturally collapse to one row while the cursor still advances past all of them.
Tombstones must remain in `entities` so pulls report deletes. **Do not prune tombstones unless you
add a server epoch/generation mechanism** (status/pull returning an epoch; clients whose stored
epoch differs must reset local sync state and re-pull from `since = 0`); otherwise an old device
can push stale upserts for deleted entities or miss deletions.

All SQL parameterized. Use transactions and per-user serialization for pushes.

---

## 7. Security & robustness checklist

- HTTPS-only in production; Argon2id/bcrypt password hashes; constant-time password verification.
- JWT secret/key from environment, never committed; strong random secret; explicit algorithm
  allow-list; validate signature, expiry, issuer if set, and `token_version`; never accept unsigned
  or `alg: none` tokens.
- Login is the only unauthenticated op; rate-limit login failures. Never log Authorization headers,
  tokens, passwords, or payload contents.
- Per-user isolation on every query/update; test with two accounts.
- Body size limit (5 MB), batch limit (500 changes), string/field type validation for envelopes.
  Entity IDs must be 32-char hex; `entityType` in the supported set (otherwise per-change rejected).
- No GET/HEAD/PUT/PATCH handling. Ensure your web framework's automatic method handling doesn't
  add routes or leak 405s that reveal GET/HEAD support, and that `QUERY` with a JSON body is
  accepted at the single URL without path assumptions.
- Startup fails clearly if DB/config is missing. Provide operator commands/README for: create user,
  reset password (bumps `token_version`), disable/delete user, run locally, configure TLS/JWT
  secret, DB location/migrations.
- A crash mid-push leaves either all applied changes of the transaction or none.

---

## 8. Explicitly out of scope / do not build

- No `GET`/`PUT`/`PATCH`/`HEAD` API methods; no query-string APIs.
- No extra URL paths/endpoints of any kind; no separate `/login`, `/sync`, `/health`, `/api` routes.
  Everything goes through the single configured URL using method + `op`.
- No Basic auth, cookies, sessions, CSRF, OAuth/OIDC flows, API keys, refresh-token endpoints,
  sharing/collaboration, organizations, invitations, or server-driven registration UI.
- No WebSockets/SSE/push notifications; sync is client-driven polling on app launch, foreground,
  network regain, and a manual "Sync now" action.
- No file/blob storage or background image sync; no server-side reminder scheduling/email.
- No sample/seed data for new accounts; no server-side merge that overwrites client data when a
  new device connects — initial sync merges both directions under §5.
- Do not modify client projects unless coordinating contract changes; do not require schema
  migrations on the server when the client adds payload fields.

---

## 9. Acceptance tests (provide automated tests + README with run commands)

1. `POST` `op: "login"` with valid username/password returns a JWT + `expiresAtUtc`; wrong password
   or unknown user → `401 invalid_credentials` (identical generic body); failures are rate-limited.
2. Any authenticated op without a token / with garbage token → `401 token_missing`/`invalid_token`;
   expired token → `401 token_expired`; tampered signature or `alg: none` → `401 invalid_token`.
3. Password reset (bumps `token_version`) invalidates previously issued tokens immediately.
4. `QUERY` `op: "status"` returns username/cursor/serverTimeUtc; wrong HTTP method for the op or
   unknown op → `400`; HTTP `GET`/`PUT`/`PATCH`/`HEAD` → `405` (never data); no path-based routes
   exist (e.g. `/api`, `/login`, `/health` all hit the same single handler or 404).
5. Fresh account, `since=0` pull returns empty set, cursor 0.
6. Push a List + ListGroup + Task (with steps/attachments), pull since 0 returns all three with
   identical payloads; unknown extra payload fields round-trip unchanged.
7. Retry the exact same push (same `changeId`s): identical `results`, no duplicate change rows,
   no bumped seqs.
8. Two devices edit the same task offline with different `changedAtUtc`; push in order B-then-A
   and again in a fresh account in order A-then-B → same final state (newer wins), loser gets
   `ignored` + authoritative. Exact-timestamp tie: delete beats upsert; equal upserts tie-break by
   changeId.
9. Delete offline propagates via pull to another device (tombstone with `operation: "delete"`).
   Older stale edit pushed after delete is ignored; strictly newer edit revives the entity.
10. Deleting a List cascade-tombstones its tasks; a task upsert referencing a deleted list is not
    stored live.
11. Pagination with `limit=1` loops over many changes and yields the full latest state with no
    gaps/duplicates; `hasMore` behaves correctly.
12. Two distinct users cannot see or affect each other's data (including via JWT `sub` scoping);
    same entity ID in two users is safe; a `username`/`userId` property in pull/push body is
    ignored.
13. `QUERY` with a JSON body passes through every proxy/LB/CDN in the deployment path and its
    responses are not cached.
14. Batch over 500 changes or 5 MB → 413; malformed envelope → 400 and nothing applied; one
    rejected change doesn't stop valid siblings.
15. Concurrent pushes for the same user produce contiguous unique seqs with no lost updates.

Deliver: runnable service, README (single-URL usage, run/config/user provisioning/password reset/
backup), tests above, and a short note on where the service is deployed and how the frontend agent
should reach it. If anything in this contract conflicts with your stack (especially `QUERY` support
or single-URL hosting), report it before building.
