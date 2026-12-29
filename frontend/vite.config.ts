import { defineConfig } from 'vite';
import { csp } from './csp.ts';

// No React plugin: esbuild compiles TSX; a code change reloads the page.
export default defineConfig(({ command }) => {
  const headers = { 'Content-Security-Policy': csp({ dev: command === 'serve' }) };
  // Same-origin /api in dev and preview: the e2e fake backend (e2e/fake-api.ts) listens on 8787.
  const proxy = { '/api': 'http://localhost:8787', '/__blob': 'http://localhost:8787' }; // /__blob: the e2e fake's S3
  return {
    root: import.meta.dirname,
    esbuild: { jsx: 'automatic' },
    server: { headers, proxy, hmr: { overlay: false } },
    preview: { headers, proxy },
    worker: { format: 'es' },
    build: { assetsInlineLimit: 0 }, // CSP has no data: URLs
  };
});
