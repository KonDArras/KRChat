// Which hosting this build is for: `VITE_KC_HOST=home` for a home server, AWS otherwise. The app is the same; only
// where the mail-ping socket lives and whether this site offers its own Android APK differ.
export const HOME = import.meta.env.VITE_KC_HOST === 'home';
const { protocol, host, hostname } = location;
/** Null where there is no socket (the local fake backend): the app polls every 10 s. */
export const WS_URL = protocol !== 'https:' ? null : HOME ? `wss://${host}/ws` : `wss://ws.${hostname}`;
