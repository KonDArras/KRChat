// Builds the kcore WASM bindings if they are missing (they are gitignored build output).
import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";

if (!existsSync("frontend/src/kcore/wasm/kcore.js")) {
  const r = spawnSync("npm", ["run", "build:wasm"], { stdio: "inherit", shell: true });
  process.exit(r.status ?? 1);
}
