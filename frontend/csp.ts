// The one CSP source. vite.config.ts sends it as an HTTP header; Terraform reuses it for CloudFront.
export const BLOBS = 'https://karachat-blobs-000000000000.s3.eu-central-1.amazonaws.com';

/** `home`: the domain of a self-hosted server, where the socket and uploads are on the app's own host. */
export function csp({ dev, hmrPort = 5173, home }: { dev: boolean; hmrPort?: number; home?: string }): string {
  const connect = home ? `wss://${home}` : `wss://ws.chat.example.org ${BLOBS}`;
  return [
    "default-src 'self'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "worker-src 'self'",
    // wss://ws.<domain>: the mail ping. The blobs bucket's exact virtual-hosted regional host: attachment
    // uploads by presigned PUT (I44); a path-style S3 host would reach any bucket. Listed in dev too, so the
    // policy is the same everywhere but HMR.
    `connect-src 'self' ${connect}${dev ? ` ws://localhost:${hmrPort}` : ''}`,
    "style-src 'self'",
    // blob: decrypted attachments and preview images, made in memory by the app. Never data:.
    "img-src 'self' blob:",
    // The players of YouTube, Instagram and TikTok, loaded only on a tap (I57). Another origin: they can't read the app.
    'frame-src https://www.youtube-nocookie.com https://www.instagram.com https://www.tiktok.com',
    "manifest-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
    "require-trusted-types-for 'script'",
    'trusted-types kc-sw kc-worker',
  ].join('; ');
}
