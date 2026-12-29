import { afterEach, describe, expect, it, vi } from 'vitest';
import { scriptUrl } from './trustedTypes.ts';

type Opts = { createScriptURL(s: string): string };

// Stub window.trustedTypes: createPolicy hands back the callback as the policy.
function stub() {
  const policies: Record<string, Opts> = {};
  vi.stubGlobal('window', {
    trustedTypes: { createPolicy: (name: string, o: Opts) => ((policies[name] = o), { createScriptURL: o.createScriptURL }) },
  });
  return policies;
}

afterEach(() => vi.unstubAllGlobals());

describe('scriptUrl (kc-worker, kc-sw)', () => {
  it.each([
    ['kc-worker', '/assets/worker-abc.js'],
    ['kc-sw', '/sw.js'],
  ])('%s accepts only its exact URL', (name, allowed) => {
    const policies = stub();
    expect(scriptUrl(name, allowed)).toBe(allowed);
    const p = policies[name];
    expect(p.createScriptURL(allowed)).toBe(allowed);
    for (const bad of ['/evil.js', allowed + '?x', allowed + '/', 'https://evil.example' + allowed, '']) expect(() => p.createScriptURL(bad)).toThrow();
  });

  it('falls back to the plain URL without Trusted Types', () => {
    vi.stubGlobal('window', {});
    expect(scriptUrl('kc-sw', '/sw.js')).toBe('/sw.js');
  });
});
