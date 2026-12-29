import { hashPassword } from "../src/lib/password";
import {
	isPlainObject,
	isValidPasswordString,
	normalizeUsername,
	nowUtcSeconds,
} from "../src/lib/validation";

interface BunRuntime {
	main: string;
	argv: Array<string>;
	env: Record<string, string | undefined>;
	stdin: { text(): Promise<string> };
	write(target: unknown, data: string): number | Promise<number>;
	stdout: unknown;
	stderr: unknown;
	spawnSync(
		cmd: Array<string>,
		options: { cwd: string; stdout: "pipe"; stderr: "pipe" },
	): { exitCode: number; stdout: Uint8Array; stderr: Uint8Array };
	which(command: string): string | null;
}

declare const Bun: BunRuntime;

interface ProcessExitLike {
	exit(code: number): never;
	stdin?: {
		isTTY?: boolean;
		setRawMode?(mode: boolean): void;
		setEncoding?(enc: string): void;
		resume?(): void;
		pause?(): void;
		on?(event: string, listener: (chunk: string) => void): void;
		off?(event: string, listener: (chunk: string) => void): void;
	};
}

declare const process: ProcessExitLike;

const repoRoot = Bun.main.replace(/[\\/]scripts[\\/][^\\/]+$/, "");
const decoder = new TextDecoder();
const DEFAULT_DATABASE = "todoly-sync";

interface Flags {
	database: string;
	local: boolean;
	passwordStdin: boolean;
	yes: boolean;
	json: boolean;
	persistTo?: string;
}

interface SqlRow {
	[column: string]: string | number | boolean | null;
}

interface QueryResult {
	rows: Array<SqlRow>;
	changes?: number;
}

const HELP = `Todoly operator CLI (Wrangler + D1)

Usage:
  bun scripts/admin.ts <command> [username] [options]

Commands:
  create-user <username>          Create a user (fails if the username exists)
  reset-password <username>       Set a new password and bump token_version
  disable-user <username>         Disable login and invalidate existing tokens
  enable-user <username>          Re-enable login (bumps token_version)
  delete-user <username>          Permanently delete a user and all synced data
  list-users                      List users without password hashes

Options:
  --database <name>               D1 database name or binding (default: todoly-sync)
  --local                         Target local Wrangler D1 state
  --persist-to <dir>              Local persistence directory (with --local)
  --password-stdin                Read the new password from stdin (one line)
  --yes                           Confirm destructive delete-user without a prompt
  --json                          Print list-users output as JSON
  --help                          Show this help

Passwords are read from stdin (--password-stdin) or prompted without echo in a
terminal. They are validated as 8-256 characters and stored as PBKDF2-SHA256 hashes.
`;

function writeOut(text: string): void {
	void Bun.write(Bun.stdout, text);
}

function writeErr(text: string): void {
	void Bun.write(Bun.stderr, text);
}

function parseArgs(argv: Array<string>): {
	command: string | undefined;
	positionals: Array<string>;
	flags: Flags;
} {
	const flags: Flags = {
		database: Bun.env.TODOLY_D1_DATABASE_NAME?.trim() || DEFAULT_DATABASE,
		local: false,
		passwordStdin: false,
		yes: false,
		json: false,
	};
	const positionals: Array<string> = [];
	let command: string | undefined;
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i];
		if (arg === "--local") {
			flags.local = true;
		} else if (arg === "--password-stdin") {
			flags.passwordStdin = true;
		} else if (arg === "--yes" || arg === "-y") {
			flags.yes = true;
		} else if (arg === "--json") {
			flags.json = true;
		} else if (arg === "--database") {
			const value = argv[++i];
			if (!value) {
				throw new Error("--database requires a value.");
			}
			flags.database = value;
		} else if (arg.startsWith("--database=")) {
			flags.database = arg.slice("--database=".length);
		} else if (arg === "--persist-to") {
			const value = argv[++i];
			if (!value) {
				throw new Error("--persist-to requires a value.");
			}
			flags.persistTo = value;
		} else if (arg.startsWith("--persist-to=")) {
			flags.persistTo = arg.slice("--persist-to=".length);
		} else if (arg === "--help" || arg === "-h") {
			writeOut(HELP);
			process.exit(0);
		} else if (arg.startsWith("-")) {
			throw new Error(`Unknown option: ${arg}`);
		} else if (command === undefined) {
			command = arg;
		} else {
			positionals.push(arg);
		}
	}
	return { command, positionals, flags };
}

function sqlString(value: string): string {
	if (value.includes("\u0000")) {
		throw new Error("Unexpected NUL byte in SQL value.");
	}
	return `'${value.replaceAll("'", "''")}'`;
}

function toCell(value: unknown): string | number | boolean | null {
	if (
		value === null ||
		typeof value === "string" ||
		typeof value === "number" ||
		typeof value === "boolean"
	) {
		return value;
	}
	return null;
}

function parseWranglerResults(parsed: unknown): Array<QueryResult> {
	const items = Array.isArray(parsed) ? parsed : isPlainObject(parsed) ? [parsed] : [];
	const out: Array<QueryResult> = [];
	for (const item of items) {
		if (!isPlainObject(item)) {
			continue;
		}
		const rows: Array<SqlRow> = [];
		if (Array.isArray(item.results)) {
			for (const rawRow of item.results) {
				if (!isPlainObject(rawRow)) {
					continue;
				}
				const row: SqlRow = {};
				for (const [key, val] of Object.entries(rawRow)) {
					row[key] = toCell(val);
				}
				rows.push(row);
			}
		}
		const metaObj = isPlainObject(item.meta) ? item.meta : undefined;
		const changesRaw = metaObj?.changes;
		out.push({
			rows,
			changes: typeof changesRaw === "number" ? changesRaw : undefined,
		});
	}
	return out;
}

function resolveWranglerCommand(): Array<string> {
	const bin = Bun.which("wrangler");
	if (bin) {
		return [bin];
	}
	return ["bun", "x", "wrangler"];
}

function runSql(flags: Flags, sql: string): Array<QueryResult> {
	const cmd = [
		...resolveWranglerCommand(),
		"d1",
		"execute",
		flags.database,
		flags.local ? "--local" : "--remote",
		...(flags.local && flags.persistTo ? ["--persist-to", flags.persistTo] : []),
		"--json",
		"--command",
		sql,
	];
	const result = Bun.spawnSync(cmd, {
		cwd: repoRoot,
		stdout: "pipe",
		stderr: "pipe",
	});
	const stdout = decoder.decode(result.stdout).trim();
	const stderr = decoder.decode(result.stderr).trim();
	if (result.exitCode !== 0) {
		throw new Error(
			`D1 command failed: ${stderr || stdout || `exit code ${String(result.exitCode)}`}`,
		);
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(stdout);
	} catch {
		throw new Error(`Unexpected output from Wrangler (expected JSON): ${stdout}`);
	}
	return parseWranglerResults(parsed);
}

async function readPasswordFromStdin(): Promise<string> {
	return (await Bun.stdin.text()).replace(/\r?\n$/, "");
}

function promptHidden(label: string): Promise<string> {
	const stdin = process.stdin;
	if (!stdin?.isTTY || !stdin.setRawMode || !stdin.on || !stdin.off) {
		throw new Error("stdin is not a TTY; pass --password-stdin.");
	}
	return new Promise((resolvePassword, rejectPassword) => {
		let value = "";
		writeOut(label);
		stdin.setRawMode?.(true);
		stdin.setEncoding?.("utf8");
		stdin.resume?.();
		const cleanup = () => {
			stdin.off?.("data", onData);
			stdin.setRawMode?.(false);
			stdin.pause?.();
		};
		const onData = (chunk: string) => {
			for (const ch of chunk) {
				if (ch === "\u0003") {
					cleanup();
					writeOut("\n");
					rejectPassword(new Error("Cancelled."));
					return;
				}
				if (ch === "\r" || ch === "\n") {
					cleanup();
					writeOut("\n");
					resolvePassword(value);
					return;
				}
				if (ch === "\u007f" || ch === "\b") {
					value = value.slice(0, -1);
					continue;
				}
				if (ch >= " ") {
					value += ch;
				}
			}
		};
		stdin.on?.("data", onData);
	});
}

async function getNewPassword(flags: Flags, confirm: boolean): Promise<string> {
	let password: string;
	if (flags.passwordStdin) {
		password = await readPasswordFromStdin();
	} else {
		password = await promptHidden("New password: ");
		if (confirm) {
			const again = await promptHidden("Confirm password: ");
			if (again !== password) {
				throw new Error("Passwords do not match.");
			}
		}
	}
	if (!isValidPasswordString(password)) {
		throw new Error("Password must be 8-256 characters.");
	}
	return password;
}

function requireUsername(positionals: Array<string>): string {
	const raw = positionals[0];
	if (!raw) {
		throw new Error("Missing <username>.");
	}
	const username = normalizeUsername(raw);
	if (!username) {
		throw new Error("Username must be 1-64 characters using only a-z, 0-9, '.', '_' or '-'.");
	}
	return username;
}

function findUser(
	flags: Flags,
	username: string,
): { id: string; disabled: number; token_version: number } | undefined {
	const results = runSql(
		flags,
		`SELECT id, disabled, token_version FROM users WHERE username = ${sqlString(username)};`,
	);
	const row = results[0]?.rows[0];
	if (!row) {
		return undefined;
	}
	return {
		id: String(row.id),
		disabled: Number(row.disabled),
		token_version: Number(row.token_version),
	};
}

async function main(): Promise<void> {
	const { command, positionals, flags } = parseArgs(Bun.argv.slice(2));
	if (!command) {
		writeOut(HELP);
		process.exit(1);
	}
	const target = flags.local ? "local" : "remote";

	switch (command) {
		case "create-user": {
			const username = requireUsername(positionals);
			if (findUser(flags, username)) {
				throw new Error(`User "${username}" already exists.`);
			}
			const password = await getNewPassword(flags, true);
			const passwordHash = await hashPassword(password);
			const id = crypto.randomUUID().replaceAll("-", "");
			runSql(
				flags,
				`INSERT INTO users (id, username, password_hash, token_version, disabled, created_at) VALUES (${sqlString(id)}, ${sqlString(username)}, ${sqlString(passwordHash)}, 1, 0, ${sqlString(nowUtcSeconds())});`,
			);
			writeOut(`Created user "${username}" (${id}) on ${target} D1.\n`);
			return;
		}

		case "reset-password": {
			const username = requireUsername(positionals);
			const user = findUser(flags, username);
			if (!user) {
				throw new Error(`User "${username}" does not exist.`);
			}
			const password = await getNewPassword(flags, true);
			const passwordHash = await hashPassword(password);
			const results = runSql(
				flags,
				`UPDATE users SET password_hash = ${sqlString(passwordHash)}, token_version = token_version + 1 WHERE id = ${sqlString(user.id)};`,
			);
			const changed = results[0]?.changes ?? 1;
			if (changed < 1) {
				throw new Error("Password update failed.");
			}
			writeOut(
				`Password reset for "${username}"; token_version is now ${
					user.token_version + 1
				}. All previously issued tokens are invalid.\n`,
			);
			return;
		}

		case "disable-user": {
			const username = requireUsername(positionals);
			const user = findUser(flags, username);
			if (!user) {
				throw new Error(`User "${username}" does not exist.`);
			}
			runSql(
				flags,
				`UPDATE users SET disabled = 1, token_version = token_version + 1 WHERE id = ${sqlString(user.id)};`,
			);
			writeOut(
				`Disabled "${username}"; token_version is now ${
					user.token_version + 1
				}. Existing tokens are invalid.\n`,
			);
			return;
		}

		case "enable-user": {
			const username = requireUsername(positionals);
			const user = findUser(flags, username);
			if (!user) {
				throw new Error(`User "${username}" does not exist.`);
			}
			runSql(
				flags,
				`UPDATE users SET disabled = 0, token_version = token_version + 1 WHERE id = ${sqlString(user.id)};`,
			);
			writeOut(`Enabled "${username}" (token_version bumped).\n`);
			return;
		}

		case "delete-user": {
			const username = requireUsername(positionals);
			const user = findUser(flags, username);
			if (!user) {
				throw new Error(`User "${username}" does not exist.`);
			}
			if (!flags.yes) {
				throw new Error(`Refusing to delete "${username}" and all synced data without --yes.`);
			}
			const idSql = sqlString(user.id);
			runSql(
				flags,
				[
					`DELETE FROM entities WHERE user_id = ${idSql};`,
					`DELETE FROM changes WHERE user_id = ${idSql};`,
					`DELETE FROM processed_changes WHERE user_id = ${idSql};`,
					`DELETE FROM user_seq WHERE user_id = ${idSql};`,
					`DELETE FROM users WHERE id = ${idSql};`,
				].join(" "),
			);
			writeOut(`Deleted user "${username}" and all user-scoped sync data.\n`);
			return;
		}

		case "list-users": {
			const results = runSql(
				flags,
				"SELECT username, id, disabled, token_version, created_at FROM users ORDER BY username ASC;",
			);
			const users = (results[0]?.rows ?? []).map((row) => ({
				username: String(row.username),
				id: String(row.id),
				disabled: Number(row.disabled) !== 0,
				tokenVersion: Number(row.token_version),
				createdAt: String(row.created_at),
			}));
			if (flags.json) {
				writeOut(`${JSON.stringify(users, null, 2)}\n`);
			} else if (users.length === 0) {
				writeOut("No users.\n");
			} else {
				for (const user of users) {
					writeOut(
						`${user.username}\t${user.id}\tdisabled=${String(user.disabled)}\ttv=${user.tokenVersion}\t${user.createdAt}\n`,
					);
				}
			}
			return;
		}

		default:
			throw new Error(`Unknown command: ${command}`);
	}
}

main().catch((error: unknown) => {
	const message = error instanceof Error ? error.message : String(error);
	writeErr(`Error: ${message}\n`);
	process.exit(1);
});
