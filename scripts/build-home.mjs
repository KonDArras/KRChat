// Bundles the home server into one file with no node_modules beside it. The AWS platform is left out: its lazy
// imports are never reached there. Fails if anything but Node's own modules would load at startup.
import { build } from "esbuild";

const r = await build({
  entryPoints: ["hosting/home/main.ts"],
  bundle: true,
  platform: "node",
  target: "node24",
  format: "esm",
  external: ["@aws-sdk/*", "@smithy/*", "*/dynamo.ts"],
  banner: { js: "import{createRequire}from'node:module';const require=createRequire(import.meta.url);" },
  outfile: "hosting/home/dist/server.mjs",
  metafile: true,
  logLevel: "warning",
});
const { isBuiltin } = await import("node:module");
const bad = Object.values(r.metafile.outputs).flatMap((o) => o.imports.filter((i) => i.kind !== "dynamic-import" && !isBuiltin(i.path)));
const optional = new Set(["bufferutil", "utf-8-validate"]); // ws tries these and carries on without them
const missing = bad.filter((i) => !optional.has(i.path)).map((i) => i.path);
if (missing.length) {
  process.stderr.write(`the home server would need: ${missing.join(", ")}\n`);
  process.exit(1);
}
