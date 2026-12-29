import { build } from "esbuild";
import { aot } from "elysia/plugin/aot/esbuild";

await build({
	entryPoints: ["src/index.ts"],
	bundle: true,
	format: "esm",
	outfile: "dist/worker.js",
	conditions: ["workerd", "worker", "browser", "import"],
	platform: "browser",
	target: "esnext",
	external: ["node:*", "cloudflare:*"],
	plugins: [aot("src/index.ts", { target: "workerd" })],
});
