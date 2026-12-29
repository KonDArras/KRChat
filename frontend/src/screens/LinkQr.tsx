// The link QR (I37a): plain text `kara:w1 w2 w3 w4`, never a URL, so a camera app can't send the words
// anywhere. Drawn as one SVG path built by React (no data: image) and read in the app from camera frames with `qr`.
import { useEffect, useMemo, useRef, useState } from 'react';
import { encodeQR } from 'qr';
import decodeQR from 'qr/decode.js';
import { rearCamera } from '../call/rtc.ts';
import { t } from '../i18n/t.ts';
import { Button, Note } from './ui.tsx';

const PREFIX = 'kara:';
export const qrPayload = (words: string) => PREFIX + words;
/** The words in a scanned QR, or null for anything that isn't ours (kcore then checks them against the list). */
export const wordsFromQr = (text: string): string | null =>
  text.startsWith(PREFIX) && /^[a-z]{3,8}( [a-z]{3,8}){3}$/.test(text.slice(PREFIX.length)) ? text.slice(PREFIX.length) : null;

export function QrCode({ words }: { words: string }) {
  const { d, n } = useMemo(() => {
    const m = encodeQR(qrPayload(words), 'raw', { ecc: 'medium', border: 2 });
    return { d: m.flatMap((row, y) => row.flatMap((on, x) => (on ? [`M${x} ${y}h1v1h-1z`] : []))).join(''), n: m.length };
  }, [words]);
  return (
    <svg data-testid="link-qr" role="img" aria-label={t('link.qr')} viewBox={`0 0 ${n} ${n}`} shapeRendering="crispEdges" className="mx-auto block w-56 max-w-full rounded-lg bg-white">
      <path d={d} fill="#000" />
    </svg>
  );
}

const SCAN_MS = 250;

/** Rear camera → canvas → decoder, a few times a second, until our QR shows up. Frames never leave the device. */
export function QrScanner({ onWords, onClose }: { onWords: (w: string) => void; onClose: () => void }) {
  const video = useRef<HTMLVideoElement>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let stream: MediaStream | null = null;
    let timer = 0;
    let stopped = false;
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    const tick = () => {
      const v = video.current;
      if (stopped || !v || !ctx) return;
      if (v.videoWidth) {
        canvas.width = v.videoWidth;
        canvas.height = v.videoHeight;
        ctx.drawImage(v, 0, 0);
        let w: string | null = null;
        try {
          w = wordsFromQr(decodeQR(ctx.getImageData(0, 0, canvas.width, canvas.height)));
        } catch {
          // no QR in this frame
        }
        if (w) return onWords(w);
      }
      timer = window.setTimeout(tick, SCAN_MS);
    };
    if (!navigator.mediaDevices) setFailed(true);
    else
      rearCamera()
        .then((s) => {
          if (stopped) return s.getTracks().forEach((x) => x.stop());
          stream = s;
          if (video.current) video.current.srcObject = s;
          tick();
        })
        .catch(() => setFailed(true));
    return () => {
      stopped = true;
      clearTimeout(timer);
      stream?.getTracks().forEach((x) => x.stop());
    };
  }, [onWords]);

  return (
    <div className="space-y-2" data-testid="link-scanner">
      {failed ? <Note>{t('link.noCamera')}</Note> : <Note>{t('link.scanHint')}</Note>}
      {!failed && <video ref={video} autoPlay playsInline muted className="w-full rounded-xl border-2 border-ink" />}
      <Button testid="link-scan-stop" variant="secondary" onClick={onClose}>
        {t('link.scanStop')}
      </Button>
    </div>
  );
}
