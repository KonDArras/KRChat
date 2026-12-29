// Videos played inside a chat: YouTube, Instagram and TikTok only. The player's address is built from a fixed
// host and an id checked here, never from the link itself, and nothing is requested before a tap.
export type Embed = { site: 'YouTube' | 'Instagram' | 'TikTok'; src: string };

export function embedOf(link: string): Embed | null {
  let u: URL;
  try {
    u = new URL(link);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  const host = u.hostname.replace(/^(www|m|music)\./, '');
  let id: string | undefined;
  if (host === 'youtube.com' || host === 'youtu.be') {
    id = host === 'youtu.be' ? u.pathname.slice(1) : u.pathname === '/watch' ? (u.searchParams.get('v') ?? '') : /^\/(?:shorts|live|embed)\/([^/]+)\/?$/.exec(u.pathname)?.[1];
    return id && /^[\w-]{11}$/.test(id) ? { site: 'YouTube', src: `https://www.youtube-nocookie.com/embed/${id}?autoplay=1&playsinline=1&rel=0` } : null;
  }
  if (host === 'instagram.com') {
    const m = /^\/(?:[\w.]{1,30}\/)?(p|reel|reels|tv)\/([\w-]{5,40})\/?$/.exec(u.pathname);
    return m ? { site: 'Instagram', src: `https://www.instagram.com/${m[1] === 'reels' ? 'reel' : m[1]}/${m[2]}/embed/` } : null;
  }
  if (host === 'tiktok.com') {
    id = /^\/@[\w.-]{1,40}\/video\/(\d{8,25})\/?$/.exec(u.pathname)?.[1];
    return id ? { site: 'TikTok', src: `https://www.tiktok.com/player/v1/${id}?autoplay=1&rel=0` } : null;
  }
  return null;
}
