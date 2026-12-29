// SSM SecureString parameters, named by env vars (never the values): the origin secret, the session key and
// the two peppers. Cached 5 min per container.
const TTL = 5 * 60 * 1000;
const cache = new Map<string, { v: string; exp: number }>();
let client: unknown;

export async function getParam(envName: string, now: () => number = Date.now): Promise<string> {
  const hit = cache.get(envName);
  if (hit && now() < hit.exp) return hit.v;
  const name = process.env[envName];
  if (!name) throw new Error("no_param");
  const { SSMClient, GetParameterCommand } = await import("@aws-sdk/client-ssm");
  client ??= new SSMClient({});
  const r = await (client as InstanceType<typeof SSMClient>).send(
    new GetParameterCommand({ Name: name, WithDecryption: true }),
  );
  const v = r.Parameter?.Value;
  if (!v) throw new Error("empty");
  cache.set(envName, { v, exp: now() + TTL });
  return v;
}

export const getOriginSecret = (now: () => number = Date.now) => getParam("ORIGIN_SECRET_PARAM", now);

export function resetOriginSecretCache(): void {
  cache.clear();
  client = undefined;
}
