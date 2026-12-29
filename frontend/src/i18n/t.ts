import en from '../locales/en.json';

export type Key = keyof typeof en;

export const t = (key: Key): string => en[key];
/** Keys built at runtime (error codes): falls back to the given key when unknown. */
export const tOr = (key: string, fallback: Key): string => t(Object.hasOwn(en, key) ? (key as Key) : fallback);
