// Passkeys through navigator.credentials directly (no @simplewebauthn/browser). Converts the server's
// JSON options to the binary WebAuthn API and the result back to exactly the RegResp / AuthResp wire shapes.
import { fromB64, toB64 } from '../b64.ts';

type CredDesc = { id: string; type: 'public-key'; transports?: string[] };
export type RegOptionsJSON = {
  challenge: string;
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: { type: 'public-key'; alg: number }[];
  timeout?: number;
  excludeCredentials?: CredDesc[];
  authenticatorSelection?: AuthenticatorSelectionCriteria;
  attestation?: string;
};
export type AuthOptionsJSON = {
  challenge: string;
  rpId?: string;
  timeout?: number;
  allowCredentials?: CredDesc[];
  userVerification?: string;
};

const TRANSPORTS = ['ble', 'cable', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb'] as const;
type Transport = (typeof TRANSPORTS)[number];

const desc = (c: CredDesc): PublicKeyCredentialDescriptor => ({
  id: fromB64(c.id),
  type: 'public-key',
  ...(c.transports ? { transports: c.transports as AuthenticatorTransport[] } : {}),
});
const authAttachment = (c: PublicKeyCredential) =>
  c.authenticatorAttachment === 'platform' || c.authenticatorAttachment === 'cross-platform'
    ? { authenticatorAttachment: c.authenticatorAttachment }
    : {};

export async function register(o: RegOptionsJSON) {
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: fromB64(o.challenge),
      rp: o.rp,
      user: { id: fromB64(o.user.id), name: o.user.name, displayName: o.user.displayName },
      pubKeyCredParams: o.pubKeyCredParams,
      timeout: o.timeout,
      excludeCredentials: o.excludeCredentials?.map(desc),
      authenticatorSelection: o.authenticatorSelection,
      attestation: (o.attestation ?? 'none') as AttestationConveyancePreference,
      extensions: { credProps: true },
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error('webauthn_cancelled');
  const r = cred.response as AuthenticatorAttestationResponse;
  const transports = (r.getTransports?.() ?? []).filter((t): t is Transport => (TRANSPORTS as readonly string[]).includes(t)).slice(0, 8);
  const pk = r.getPublicKey?.();
  const alg = r.getPublicKeyAlgorithm?.();
  const authData = r.getAuthenticatorData?.();
  const rk = (cred.getClientExtensionResults() as { credProps?: { rk?: unknown } }).credProps?.rk;
  return {
    id: cred.id,
    rawId: toB64(cred.rawId),
    type: 'public-key' as const,
    response: {
      clientDataJSON: toB64(r.clientDataJSON),
      attestationObject: toB64(r.attestationObject),
      ...(transports.length ? { transports } : {}),
      ...(pk ? { publicKey: toB64(pk) } : {}),
      ...(typeof alg === 'number' ? { publicKeyAlgorithm: alg } : {}),
      ...(authData ? { authenticatorData: toB64(authData) } : {}),
    },
    clientExtensionResults: typeof rk === 'boolean' ? { credProps: { rk } } : {},
    ...authAttachment(cred),
  };
}

export async function authenticate(o: AuthOptionsJSON) {
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: fromB64(o.challenge),
      rpId: o.rpId,
      timeout: o.timeout,
      allowCredentials: o.allowCredentials?.map(desc),
      userVerification: (o.userVerification ?? 'required') as UserVerificationRequirement,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error('webauthn_cancelled');
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: toB64(cred.rawId),
    type: 'public-key' as const,
    response: {
      clientDataJSON: toB64(r.clientDataJSON),
      authenticatorData: toB64(r.authenticatorData),
      signature: toB64(r.signature),
      ...(r.userHandle ? { userHandle: toB64(r.userHandle) } : {}),
    },
    clientExtensionResults: {},
    ...authAttachment(cred),
  };
}
