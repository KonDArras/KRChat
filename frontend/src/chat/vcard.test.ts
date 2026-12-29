import { expect, it } from 'vitest';
import { vcardEmails } from './vcard.ts';

it('reads EMAIL lines only, with types, groups and folded lines', () => {
  const v = [
    'BEGIN:VCARD',
    'VERSION:3.0',
    'FN:Maria',
    'TEL;TYPE=CELL:+30 690 000 0000',
    'EMAIL;TYPE=INTERNET;TYPE=HOME:maria@example.com',
    'item1.EMAIL;type=INTERNET:Work@Example.org',
    'EMAIL:long.addr',
    ' ess@example.net',
    'NOTE:EMAIL:not-this@example.com',
    'END:VCARD',
  ].join('\r\n');
  expect(vcardEmails(v)).toEqual(['maria@example.com', 'Work@Example.org', 'long.address@example.net']);
});
