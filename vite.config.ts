import workersLint from "@cloudflare/oxlint-config/vite-plus";
import { defineConfig } from "vite-plus";

import { cloudflare } from "@cloudflare/vite-plugin";

export default defineConfig({
    fmt: { useTabs: true },

    lint: {
		extends: [workersLint],
		env: workersLint.env,
		ignorePatterns: [...(workersLint.ignorePatterns ?? []), "dist/**", "worker-configuration.d.ts"],
		options: { typeAware: true, typeCheck: true },
		overrides: [
			{
				files: ["src/**"],
				rules: {
					"no-console": ["error", { allow: ["log", "warn", "error"] }],
				},
			},
		],
	},

    plugins: [cloudflare()]
});
