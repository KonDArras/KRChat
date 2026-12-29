// Named Trusted Types policy that accepts exactly one script URL. No default policy anywhere.
type TT = { createPolicy(name: string, o: { createScriptURL(s: string): string }): { createScriptURL(s: string): unknown } };

export function scriptUrl(policyName: string, allowed: string): string {
  const tt = (window as unknown as { trustedTypes?: TT }).trustedTypes;
  if (!tt) return allowed;
  const policy = tt.createPolicy(policyName, {
    createScriptURL: (s) => {
      if (s !== allowed) throw new Error('bad_script_url');
      return s;
    },
  });
  return policy.createScriptURL(allowed) as string;
}
