import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vite-plus";

const migrations = await readD1Migrations("./migrations");

export default defineConfig({
	plugins: [
		cloudflareTest({
			main: "./dist/worker.js",
			wrangler: { configPath: "./wrangler.jsonc" },
			miniflare: {
				bindings: {
					JWT_SECRET: "test-only-jwt-secret-that-is-at-least-32-bytes-long-0123456789",
					TOKEN_TTL_SECONDS: "3600",
					LOGIN_MAX_FAILURES: "5",
					LOGIN_WINDOW_SECONDS: "900",
					LOGIN_BLOCK_SECONDS: "900",
					TEST_MIGRATIONS: migrations,
				},
			},
		}),
	],
	test: {
		setupFiles: ["./test/setup.ts"],
	},
});
