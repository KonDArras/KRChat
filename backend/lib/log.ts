// I7: the only way to log. Copies exactly these four keys, so nothing else can leak.
export type LogEntry = { route: string; status: number; code?: string; ms: number };

export function log(e: LogEntry): void {
  const line: LogEntry = { route: e.route, status: e.status, ms: e.ms };
  // Only short snake_case codes; anything else (free text, emails, URLs) is dropped.
  if (typeof e.code === "string" && /^[a-z_]{1,32}$/.test(e.code)) line.code = e.code;
  process.stdout.write(JSON.stringify(line) + "\n");
}
