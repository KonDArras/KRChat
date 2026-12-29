import { createRoot } from 'react-dom/client';
import { App } from './App.tsx';
import { initTheme } from './theme.ts';
import { initInstall } from './install.ts';

initTheme(); // light/dark class on <html> before the first paint
initInstall(); // catch beforeinstallprompt, which fires early
// Ask the browser not to evict our storage. Fire-and-forget, result ignored.
void navigator.storage?.persist?.().catch(() => {});
// No StrictMode: the dev double-effect would boot kcore twice and blur the booted/restored status.
createRoot(document.getElementById('root')!).render(<App />);
