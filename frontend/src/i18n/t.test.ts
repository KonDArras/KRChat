import { expect, it } from 'vitest';
import en from '../locales/en.json';
import { tOr } from './t.ts';

it('no text is empty, and an unknown key falls back', () => {
  for (const v of Object.values(en)) expect(v.trim()).not.toBe('');
  expect(tOr('constructor', 'admin.title')).toBe(en['admin.title']);
});
