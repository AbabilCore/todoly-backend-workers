import { bindings, defineConfig } from "cf/config";

export default defineConfig({
	worker: {
		name: "todoly-backend-workers",
		compatibilityDate: "2026-05-22",
		compatibilityFlags: [
			"nodejs_compat",
		],
		entrypoint: "dist/worker.js",
		observability: {
			enabled: true,
			logs: {
				enabled: true,
			},
			traces: {
				enabled: true,
				headSamplingRate: 0.05,
			},
		},
		env: {
			TOKEN_TTL_SECONDS: bindings.text("3600"),
			LOGIN_MAX_FAILURES: bindings.text("5"),
			LOGIN_WINDOW_SECONDS: bindings.text("900"),
			LOGIN_BLOCK_SECONDS: bindings.text("900"),
			DB: bindings.d1({
				name: "todoly-sync",
				id: "00000000-0000-0000-0000-000000000000",
			}),
		},
	},
});
