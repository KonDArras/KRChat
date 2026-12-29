// The home server's commands, run inside its container by setup.sh:
//   serve            the app (default)
//   configure        reads the mail settings as JSON on stdin and saves them
//   test-mail <to>   sends a fixed test message
//   restore          reads a backup code (first line) and a backup file on stdin, fills an empty data folder and prints the domain
//   invite           prints a new admin invite (whoever can run this owns the server)
import { buffer, text } from "node:stream/consumers";
import { join } from "node:path";
import { restoreBackup } from "./backup.ts";
import { Domain, saveConfig } from "./config.ts";
import { adminInvite, mailer, start } from "./server.ts";
import { SqliteStore } from "./sqlite.ts";

const dir = process.env.KC_DATA ?? "/data";
const say = (s: string) => process.stdout.write(`${s}\n`);
const [cmd = "serve", arg] = process.argv.slice(2);
const domain = () => Domain.parse(process.env.KC_DOMAIN);

try {
  if (cmd === "serve") {
    const s = await start({ dir, site: process.env.KC_SITE ?? "/app/site", domain: domain(), turnSecret: process.env.KC_TURN_SECRET }, 8080);
    for (const sig of ["SIGTERM", "SIGINT"] as const) process.once(sig, () => void s.stop().then(() => process.exit(0)));
  } else if (cmd === "configure") {
    saveConfig(dir, JSON.parse(await text(process.stdin)));
  } else if (cmd === "test-mail" && arg) {
    const m = "This is a test from your KaraChat server. Email works.";
    await mailer(dir)({ to: arg, subject: "KaraChat test", text: m, html: `<p>${m}</p>` });
  } else if (cmd === "restore") {
    const all = await buffer(process.stdin);
    const n = all.indexOf(10);
    say(`domain=${await restoreBackup(all.subarray(n + 1), all.subarray(0, Math.max(n, 0)).toString("utf8"), dir)}`);
  } else if (cmd === "invite") {
    const store = new SqliteStore(join(dir, "karachat.db"));
    say(await adminInvite(store, domain()));
    store.close();
  } else throw new Error("unknown command");
} catch (e) {
  // Never the settings themselves: a mail or parse error's code only.
  const code = (e as { code?: unknown }).code;
  process.stderr.write(`${cmd} failed${typeof code === "string" ? ` (${code})` : ""}\n`);
  process.exit(1);
}
