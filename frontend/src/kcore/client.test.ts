import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('./worker.ts?worker&url', () => ({ default: '/w.js' }));

afterEach(() => vi.unstubAllGlobals());

describe('client', () => {
  it('a worker error rejects pending calls, terminates the worker, and the next call spawns a fresh one', async () => {
    const made: { terminate: ReturnType<typeof vi.fn>; onerror?: () => void; postMessage: ReturnType<typeof vi.fn> }[] = [];
    vi.stubGlobal('window', {});
    vi.stubGlobal(
      'Worker',
      class {
        terminate = vi.fn();
        postMessage = vi.fn();
        onerror?: () => void;
        constructor() {
          made.push(this);
        }
      },
    );
    const { boot } = await import('./client.ts');
    const p = boot();
    expect(made).toHaveLength(1);
    made[0].onerror!();
    await expect(p).rejects.toBe('internal');
    expect(made[0].terminate).toHaveBeenCalled();
    void boot().catch(() => {});
    expect(made).toHaveLength(2);
  });
});
