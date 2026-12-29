import { describe, expect, it } from 'vitest';
import { wordsFromFile } from './ui.tsx';

const w = Array.from({ length: 24 }, (_, i) => ['abandon', 'ability', 'zoo'][i % 3]);

describe('wordsFromFile', () => {
  it('reads the downloaded file', () => {
    const text = `KaraChat recovery code for @bob\n\n${w.map((x, i) => `${i + 1}. ${x}`).join('\n')}\n\n${w.join(' ')}\n`;
    expect(wordsFromFile(text)).toBe(w.join(' '));
  });
  it('reads a bare line, any case, CRLF', () => {
    expect(wordsFromFile(`  ${w.join('  ').toUpperCase()} \r\n`)).toBe(w.join(' '));
  });
  it('refuses anything else', () => {
    expect(wordsFromFile(w.slice(1).join(' '))).toBeNull();
    expect(wordsFromFile(`${w.join(' ')} extra`)).toBeNull();
    expect(wordsFromFile('')).toBeNull();
  });
});
