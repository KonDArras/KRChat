// Writes infra/generated/csp.txt from frontend/csp.ts, the one CSP source.
// No trailing newline: Terraform puts the file's bytes into the CloudFront header, and smoke.sh compares them.
import { mkdirSync, writeFileSync } from "node:fs";
import { csp } from "../frontend/csp.ts";

const out = new URL("../infra/generated/csp.txt", import.meta.url);
mkdirSync(new URL("./", out), { recursive: true });
writeFileSync(out, csp({ dev: false }));
