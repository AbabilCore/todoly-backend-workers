# Todoly Sync Backend (Cloudflare Workers + Elysia v2 AOT)

Offline-first, multi-user sync service for **Todoly**, built with **Elysia v2** (`elysia`, `@elysia/compress`, `@elysia/cors`) and **Cloudflare Workers** using Elysia's build-time AOT compilation (`build.ts` + `esbuild` + `elysia/plugin/aot/esbuild` with `target: 'workerd'`) and **Wrangler** (`wrangler.jsonc`, D1, Web Crypto, `nodejs_compat`).

## Deployment Status & Reaching the Service

- **Production deployment:** Not yet deployed from this environment because no Cloudflare account is authenticated (`wrangler login` / `CLOUDFLARE_API_TOKEN`).
- **Local development URL:** `http://localhost:8787/` (when running `bun run dev` / `wrangler dev`).
- **Frontend configuration:** Provide exactly three values:
  1. **Server URL:** exact root URL including trailing slash (e.g. `http://localhost:8787/` locally, or your deployed `https://<worker>.<subdomain>.workers.dev/` / custom domain URL). Do not append any path.
  2. **Username:** 1–64 chars `[a-z0-9._-]` (normalized to lowercase).
  3. **Password:** 8–256 chars.

## Single-URL Protocol

Every sync request is sent to `/` with `Content-Type: application/json` and a JSON object containing `"op"` (and optional `"apiVersion": 1`).

| HTTP Method | `op`           | Auth   | Purpose                                                                     |
| ----------- | -------------- | ------ | --------------------------------------------------------------------------- |
| `POST`      | `login`        | none   | Exchange username/password for a JWT (`token`, `tokenType`, `expiresAtUtc`) |
| `QUERY`     | `status`       | Bearer | Connection test (`username`, `cursor`, `serverTimeUtc`)                     |
| `QUERY`     | `pull`         | Bearer | Incremental read since `since` (default `limit: 500`, max `1000`)           |
| `POST`      | `push`         | Bearer | Batch upsert/delete from the client outbox (max `500` changes / `5 MB`)     |
| `DELETE`    | _(none in v1)_ | Bearer | Reserved; currently requires auth and returns `400 invalid_request`         |

- Any method other than `QUERY`, `POST`, `DELETE` (plus CORS `OPTIONS` preflight) returns `405 method_not_allowed` with `Allow: QUERY, POST, DELETE`.
- Any path other than `/` returns `404 not_found` (note: `/teapot` currently returns `418 I'm a teapot!` as requested; remove it before strict single-URL release if desired).
- Every response includes `Cache-Control: no-store`.
- Browser WASM CORS preflight (`OPTIONS /`) is enabled for `QUERY, POST, DELETE` with `Authorization` and `Content-Type`.
- `apiVersion` defaults to `1`; any other value returns `400 unsupported_api_version`.
- Unknown extra envelope and entity `payload` fields are ignored/preserved untouched.

### Examples

```bash
# Login
curl -X POST http://localhost:8787/ \
  -H "Content-Type: application/json" \
  -d '{"op":"login","username":"alice","password":"correct horse battery staple"}'

# Status (connection test)
curl -X QUERY http://localhost:8787/ \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"op":"status","apiVersion":1}'

# Pull (with response compression)
curl --compressed -X QUERY http://localhost:8787/ \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept-Encoding: gzip" \
  -d '{"op":"pull","since":0,"limit":500}'

# Push
curl -X POST http://localhost:8787/ \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"op":"push","deviceId":"0123456789abcdef0123456789abcdef","changes":[]}'
```

### Error Codes

All error bodies use `{ "error": { "code": "...", "message": "..." } }`:

- `400`: `invalid_request`, `unsupported_api_version`
- `401`: `invalid_credentials`, `token_missing`, `invalid_token`, `token_expired`
- `404`: `not_found`
- `405`: `method_not_allowed` (`Allow: QUERY, POST, DELETE`)
- `413`: `payload_too_large` (> 500 changes or > 5 MB body)
- `429`: `rate_limited` (`Retry-After` header)
- `500`: `server_error`

Per-change push rejections return `200` with `"status": "rejected"` (`invalid_change`, `unsupported_entity_type`, `parent_missing`, `invalid_payload`) without failing valid siblings.

## Build-Time AOT & Architecture

- [build.ts](build.ts) compiles [src/index.ts](src/index.ts) to `dist/worker.js` with `esbuild` + `aot("src/index.ts", { target: "workerd" })`.
- [src/index.ts](src/index.ts) exports `app` for AOT compilation and exports `{ fetch: (request: Request) => app.handle(request) }` as the Worker default export.
- `env` is imported dynamically inside request handlers (`const { env } = await import("cloudflare:workers")`) so the build never loads Workers-only modules.
- [wrangler.jsonc](wrangler.jsonc) runs `bun build.ts` as its `build.command`, enables `nodejs_compat`, configures D1 (`DB` / `todoly-sync`), observability (logs + traces), and runtime vars.

## Contract & Implementation Notes

- **Password hashing:** Uses native Cloudflare Web Crypto `PBKDF2-HMAC-SHA256` (`100,000` iterations, 16-byte random salt, 32-byte derived key, constant-time comparison via `crypto.subtle.timingSafeEqual`, dummy hash evaluation for unknown/disabled users). Cloudflare Workers Web Crypto does not expose Argon2id/bcrypt/scrypt natively and caps PBKDF2 at `100,000` iterations in production. If any user row was previously created with an Argon2id hash, run `reset-password` for that user.
- **JWT handling:** Signed and verified using native Web Crypto `HMAC-SHA256` (`JWT_SECRET` ≥ 32 bytes), strictly enforcing `alg === "HS256"` (rejecting `crit`, `alg: none`, wrong keys, tampered expired tokens, and future `nbf`) and distinguishing `token_expired` from `invalid_token`. User existence, `disabled = 0`, and `token_version` (`tv`) are checked against D1 on every authenticated request.
- **Response compression:** `@elysia/compress` runs with default options (`threshold: 1024`). Small responses (including `login`) stay uncompressed.
- **HTTP `QUERY` method:** Verified in Miniflare/`workerd` tests and local dev. After deploying to your Cloudflare zone/domain, re-run acceptance test #13 against the live HTTPS URL to verify every proxy/CDN layer passes `QUERY` + JSON body through with `Cache-Control: no-store`.
- **`QUERY` op/auth ordering:** `QUERY` with `{ op: "login" }` without a token returns `400 invalid_request` (method/op mismatch). For `status` and `pull`, authentication always executes before any database query or operation logic.
- **Payload opacity:** Entity `payload` objects (including `backgroundImagePath` and local wall-clock strings) are stored and returned unmodified per contract §4.4.
- **Tombstones & idempotency:** Tombstones and `processed_changes` records are retained indefinitely in D1 (no automatic pruning).
- **Concurrency:** Pushes execute inside a single atomic `db.batch(...)` guarded by the `push_guard` trigger on `user_seq.next_seq`, retrying on contention so concurrent pushes for the same user produce contiguous unique `seq` values with no lost updates.

## Configuration

Configured in [wrangler.jsonc](wrangler.jsonc):

| Binding / Env Var      | Required | Default          | Purpose                                                                     |
| ---------------------- | -------- | ---------------- | --------------------------------------------------------------------------- |
| `DB`                   | yes      | D1 `todoly-sync` | SQLite D1 database (replace placeholder `database_id` before remote deploy) |
| `JWT_SECRET`           | yes      | —                | Secret ≥ 32 bytes (256-bit random) used for HS256 JWT signing/verification  |
| `TOKEN_TTL_SECONDS`    | no       | `3600`           | JWT lifetime (60–604800 seconds)                                            |
| `LOGIN_MAX_FAILURES`   | no       | `5`              | Failed logins per IP + username before blocking                             |
| `LOGIN_WINDOW_SECONDS` | no       | `900`            | Failure counting window                                                     |
| `LOGIN_BLOCK_SECONDS`  | no       | `900`            | Block duration (`429 rate_limited`)                                         |

Generate a secret:

```bash
openssl rand -base64 48
```

## Local Development

```bash
cp .dev.vars.example .dev.vars
# Edit .dev.vars and set a real random JWT_SECRET (>= 32 bytes).

# Apply schema migrations to local D1
wrangler d1 migrations apply todoly-sync --local

# Provision a local test user
printf '%s\n' 'correct horse battery staple' | bun run admin create-user alice --local --password-stdin

# Build AOT bundle and start local Worker dev server (http://localhost:8787)
bun run dev
```

## Operator CLI (User Provisioning & Password Reset)

Accounts are never auto-created on login. [scripts/admin.ts](scripts/admin.ts) is an out-of-band local operator CLI (never bundled into `dist/worker.js` or run on `workerd`) that wraps `wrangler d1 execute`:

```bash
# Create user (prompts without echo, or pipe via --password-stdin)
bun run admin create-user alice
printf '%s\n' 'a-strong-password' | bun run admin create-user alice --local --password-stdin

# Reset password (immediately bumps token_version, invalidating all existing JWTs)
bun run admin reset-password alice

# Disable / re-enable user (both bump token_version)
bun run admin disable-user alice
bun run admin enable-user alice

# Permanently delete user and all user-scoped sync rows
bun run admin delete-user alice --yes

# List users (never outputs password hashes)
bun run admin list-users --json
```

Pass `--local` (and optionally `--persist-to <dir>`) to target local Wrangler D1 state instead of remote D1. Pass `--database <name>` (or set `TODOLY_D1_DATABASE_NAME`) to override `todoly-sync`.

## Deployment & Backups

```bash
# 1. Authenticate with Cloudflare
wrangler login

# 2. Create D1 database and put its database_id into wrangler.jsonc
wrangler d1 create todoly-sync

# 3. Apply migrations remotely
wrangler d1 migrations apply todoly-sync --remote

# 4. Set JWT_SECRET securely (never commit secrets)
wrangler secret put JWT_SECRET

# 5. Build and deploy
bun run build
bun run deploy
```

**Backups:** Cloudflare D1 provides Time Travel point-in-time recovery:

```bash
wrangler d1 time-travel info todoly-sync
```

## Verification & Tests

```bash
bun run build   # Compile dist/worker.js with esbuild + Elysia AOT (target: workerd)
bun run check   # Run wrangler types + formatting, lint, and type-check
bun run test    # Build dist/worker.js and run Vitest tests inside workerd + D1
```
