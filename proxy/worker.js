// CORS proxy for Hear: fetches an audio file the page itself is not allowed to read.
// Locked to the site's origin and to audio/video responses so it cannot serve as an open proxy.
const ALLOWED_ORIGINS = ['https://idk123guy5-arch.github.io', 'http://localhost:8000', 'http://127.0.0.1:8000'];
const MAX_BYTES = 100 * 1024 * 1024;

export default {
  async fetch(request) {
    const origin = request.headers.get('Origin');
    if (!ALLOWED_ORIGINS.includes(origin)) return new Response('Forbidden', { status: 403 });
    const cors = { 'Access-Control-Allow-Origin': origin, 'Vary': 'Origin' };
    if (request.method === 'OPTIONS') return new Response(null, { headers: { ...cors, 'Access-Control-Allow-Methods': 'GET' } });
    if (request.method !== 'GET') return new Response('Method not allowed', { status: 405, headers: cors });

    let target;
    try { target = new URL(new URL(request.url).searchParams.get('url')); } catch {}
    if (!target || !/^https?:$/.test(target.protocol)) return new Response('Bad url', { status: 400, headers: cors });

    let res;
    try { res = await fetch(target, { redirect: 'follow', headers: { 'User-Agent': 'Mozilla/5.0 (Hear audio proxy)' } }); }
    catch { return new Response('Could not reach that host', { status: 502, headers: cors }); }
    if (!res.ok) return new Response('Host answered ' + res.status, { status: 502, headers: cors });

    const type = (res.headers.get('Content-Type') || '').toLowerCase();
    if (!/^(audio|video)\/|^application\/octet-stream/.test(type)) {
      return new Response('Not an audio file (' + (type || 'unknown type') + ')', { status: 415, headers: cors });
    }
    if (Number(res.headers.get('Content-Length') || 0) > MAX_BYTES) {
      return new Response('File larger than 100 MB', { status: 413, headers: cors });
    }
    return new Response(res.body, { headers: { ...cors, 'Content-Type': type, 'Cache-Control': 'no-store' } });
  },
};
