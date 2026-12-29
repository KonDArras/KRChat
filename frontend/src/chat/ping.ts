/**
 * The only message listeners outside frontend/src/kcore/ (checks.sh S1). Both are content-free wake-ups:
 * the data is never read beyond the fixed 'kc-poll' check and never passed on. The callback only polls the inbox.
 */

/** Any frame on the mail socket means "poll now"; the server sends only {"t":"mail"}. */
export function onSocketPing(s: WebSocket, poll: () => void): void {
  s.onmessage = () => poll();
}

/** The service worker posts the fixed string 'kc-poll' after a push. Returns the unsubscribe. */
export function onSwPoll(poll: () => void): () => void {
  const sw = navigator.serviceWorker;
  const on = (e: MessageEvent) => e.data === 'kc-poll' && poll();
  sw?.addEventListener('message', on);
  return () => sw?.removeEventListener('message', on);
}
