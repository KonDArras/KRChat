import { describe, expect, it, vi } from 'vitest';

vi.mock('../kcore/client.ts', () => ({}));
vi.mock('../call/rtc.ts', () => ({}));
vi.mock('./sync.ts', () => ({}));
vi.mock('./files.ts', () => ({}));
const { serveBudget, spent } = await import('./p2p.ts');

describe('serving limits (I49)', () => {
  const S = 100 * 1024 * 1024;
  it('a device gets a file at most once per 10 minutes; a file goes out at most 3 × its size a day', () => {
    const t = Date.UTC(2026, 11, 18, 9);
    expect(serveBudget('f', 'd1', S, t)).toBe(2 * S);
    expect(serveBudget('f', 'd1', S, t + 60_000)).toBe(0); // asked again too soon
    expect(serveBudget('f', 'd1', S, t + 600_000)).toBe(2 * S);
    expect(serveBudget('g', 'd1', S, t + 60_000)).toBe(2 * S); // another file
    spent('h', 2.5 * S, t);
    expect(serveBudget('h', 'd2', S, t)).toBe(0.5 * S); // what is left today
    spent('h', 0.5 * S, t);
    expect(serveBudget('h', 'd3', S, t)).toBe(0);
    expect(serveBudget('h', 'd3', S, t + 86_400_000)).toBe(2 * S); // the next day
  });
});
