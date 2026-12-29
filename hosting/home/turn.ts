// Logins for the home server's own call relay: coturn's shared-secret scheme, valid 1 h, so the secret itself never
// leaves the server. The relay is the `turn` container; it carries encrypted media only.
import { createHmac } from "node:crypto";

export function turnServers(secret: string, domain: string, now = Math.floor(Date.now() / 1000)) {
  const username = `${now + 3600}:kc`;
  const credential = createHmac("sha1", secret).update(username).digest("base64");
  return { iceServers: [{ urls: [`turn:${domain}:3478?transport=udp`, `turn:${domain}:3478?transport=tcp`], username, credential }] };
}
