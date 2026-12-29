// The one fetch wrapper. Every response body is parsed with its shared/auth.ts schema; anything else is an error.
import type { z, ZodType } from 'zod';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
  ) {
    super(code);
  }
}

let skew = 0;
/** The server's clock (call messages older than 60 s are dropped), from the last API response's Date header. */
export const serverNow = () => Date.now() + skew;

let onUnauthorized: () => void = () => {};
export const setUnauthorizedHandler = (f: () => void) => {
  onUnauthorized = f;
};

export async function post<S extends ZodType>(path: string, body: unknown, schema: S, session?: string): Promise<z.infer<S>> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (session) headers['X-KC-Session'] = session;
  let r: Response;
  try {
    r = await fetch(path, { method: 'POST', headers, body: JSON.stringify(body), credentials: 'omit', cache: 'no-store' });
  } catch {
    throw new ApiError(0, 'network');
  }
  const d = Date.parse(r.headers.get('Date') ?? '');
  if (Number.isFinite(d)) skew = d - Date.now();
  const json: unknown = await r.json().catch(() => null);
  if (!r.ok) {
    const code = (json as { code?: unknown } | null)?.code;
    if (r.status === 401 && session) onUnauthorized();
    throw new ApiError(r.status, typeof code === 'string' && code.length <= 32 ? code : 'internal');
  }
  const p = schema.safeParse(json);
  if (!p.success) throw new ApiError(r.status, 'bad_response');
  return p.data;
}
