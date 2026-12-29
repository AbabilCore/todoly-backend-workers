import { applyD1Migrations, env } from "cloudflare:test";

type D1Migrations = Parameters<typeof applyD1Migrations>[1];

function hasTestMigrations(value: object): value is { TEST_MIGRATIONS: D1Migrations } {
	return "TEST_MIGRATIONS" in value && Array.isArray(value.TEST_MIGRATIONS);
}

if (!hasTestMigrations(env)) {
	throw new Error("Missing TEST_MIGRATIONS binding in test environment.");
}

await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
