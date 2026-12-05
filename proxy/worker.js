// Proxy for Hear.
//  GET  /?url=<audio>     fetch an audio file the page itself is not allowed to read.
//  POST /pl               { account, url }  sign in to PL Group with the user's own account, find the audio
//                         on the book code's page and stream it back.
//  POST /pl/check         { account }  test the sign-in only.
// Locked to the site's origin. Account details are only sent on to elearning.plgroup.hk and never logged or stored.
const ALLOWED_ORIGINS = ['https://idk123guy5-arch.github.io', 'http://localhost:8000', 'http://127.0.0.1:8000'];
const MAX_BYTES = 100 * 1024 * 1024;
const PL = 'https://elearning.plgroup.hk';
const UA = 'Mozilla/5.0 (iPad; CPU OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1';
const AUDIO_EXT = /\.(mp3|m4a|aac|wav|ogg|oga|opus|mp4|m4v|webm)(\?|#|$)/i;
// Google OAuth Web client ID (…apps.googleusercontent.com). Google sign-in is refused until this is set.
const GOOGLE_CLIENT_ID = '626261462068-hvl0sug8g4fio6ebk9o2h2uthi55n8n6.apps.googleusercontent.com';

export default {
  async fetch(request) {
    const origin = request.headers.get('Origin');
    if (!ALLOWED_ORIGINS.includes(origin)) return new Response('Forbidden', { status: 403 });
    const cors = { 'Access-Control-Allow-Origin': origin, 'Vary': 'Origin' };
    if (request.method === 'OPTIONS') {
      return new Response(null, { headers: { ...cors, 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' } });
    }
    const path = new URL(request.url).pathname;
    try {
      if (request.method === 'POST' && (path === '/pl' || path === '/pl/check')) return await plGroup(request, path, cors);
      if (request.method === 'GET') return await plain(request, cors);
      return text('Method not allowed', 405, cors);
    } catch (e) {
      return json({ error: e.message || String(e) }, e.status || 502, cors);
    }
  },
};

// ---------- plain audio proxy ----------
async function plain(request, cors) {
  let target;
  try { target = new URL(new URL(request.url).searchParams.get('url')); } catch {}
  if (!target || !/^https?:$/.test(target.protocol)) return text('Bad url', 400, cors);
  let res;
  try { res = await fetch(target, { redirect: 'follow', headers: { 'User-Agent': UA } }); }
  catch { return text('Could not reach that host', 502, cors); }
  if (!res.ok) return text('Host answered ' + res.status, 502, cors);
  return streamAudio(res, cors);
}

function streamAudio(res, cors, nameHint = '') {
  const type = (res.headers.get('Content-Type') || '').toLowerCase();
  const isAudio = /^(audio|video)\//.test(type) || (/^application\/octet-stream|^binary\//.test(type) || !type) && AUDIO_EXT.test(nameHint || res.url);
  if (!isAudio) return text('Not an audio file (' + (type || 'unknown type') + ')', 415, cors);
  if (Number(res.headers.get('Content-Length') || 0) > MAX_BYTES) return text('File larger than 100 MB', 413, cors);
  return new Response(res.body, { headers: { ...cors, 'Content-Type': type || 'audio/mpeg', 'Cache-Control': 'no-store' } });
}

// ---------- PL Group ----------
// Verify a Google ID token against Google's keys, so the proxy cannot be used to log in as an email
// the caller has not actually signed into. Returns the verified email.
const b64urlToBytes = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), c => c.charCodeAt(0));
async function verifyGoogle(token) {
  if (GOOGLE_CLIENT_ID === 'REPLACE_WITH_GOOGLE_CLIENT_ID') throw fail('Google sign-in is not set up on the server yet.', 500);
  if (typeof token !== 'string' || token.split('.').length !== 3) throw fail('Bad Google sign-in.', 400);
  const [h, p, sig] = token.split('.');
  let header, c, sigBytes;
  try { header = JSON.parse(new TextDecoder().decode(b64urlToBytes(h))); c = JSON.parse(new TextDecoder().decode(b64urlToBytes(p))); sigBytes = b64urlToBytes(sig); }
  catch { throw fail('Bad Google sign-in.', 400); }
  const certs = await (await fetch('https://www.googleapis.com/oauth2/v3/certs')).json();
  const jwk = certs.keys.find(k => k.kid === header.kid);
  if (!jwk) throw fail('Google sign-in could not be verified.');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sigBytes, new TextEncoder().encode(h + '.' + p));
  if (!ok) throw fail('Google sign-in signature is invalid.');
  if (!['accounts.google.com', 'https://accounts.google.com'].includes(c.iss)) throw fail('Google sign-in has a wrong issuer.');
  if (c.aud !== GOOGLE_CLIENT_ID) throw fail('Google sign-in was issued for another app.');
  if (!c.exp || c.exp * 1000 < Date.now()) throw fail('Google sign-in has expired. Tap Sign in with Google again.');
  if (!c.email || c.email_verified === false) throw fail('That Google account has no verified email.');
  return { email: c.email, name: c.name || c.email };
}

class Jar {
  constructor(header) { this.c = new Map(); if (header) for (const kv of header.split('; ')) { const i = kv.indexOf('='); if (i > 0) this.c.set(kv.slice(0, i), kv.slice(i + 1)); } }
  take(res) {
    for (const sc of res.headers.getSetCookie?.() || []) {
      const kv = sc.split(';')[0], i = kv.indexOf('=');
      if (i > 0) this.c.set(kv.slice(0, i).trim(), kv.slice(i + 1).trim());
    }
  }
  get header() { return [...this.c].map(([k, v]) => k + '=' + v).join('; '); }
}

// Follow redirects by hand so cookies set along the way are kept.
async function go(jar, url, init = {}) {
  for (let hop = 0; hop < 10; hop++) {
    const res = await fetch(url, { ...init, redirect: 'manual', headers: { ...(init.headers || {}), 'User-Agent': UA, 'Cookie': jar.header, 'Referer': PL + '/index.php/login' } });
    jar.take(res);
    const loc = res.headers.get('Location');
    if (res.status >= 300 && res.status < 400 && loc) { url = new URL(loc, url).href; init = {}; continue; }
    return { res, url };
  }
  throw Object.assign(new Error('PL Group redirected too many times'), { status: 502 });
}

const form = o => ({
  method: 'POST', body: new URLSearchParams(o),
  headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8', 'X-Requested-With': 'XMLHttpRequest' },
});
// PL Group answers JSON, sometimes JSON inside a JSON string.
function parse(t) { try { let d = JSON.parse(t); if (typeof d === 'string') d = JSON.parse(d); return d; } catch { return null; } }
const fail = (msg, status = 401) => Object.assign(new Error(msg), { status });

async function login(jar, a) {
  await go(jar, PL + '/index.php/login');
  if (a.type === 'google') {
    const g = await verifyGoogle(a.token);
    const { res } = await go(jar, PL + '/index.php/LoginDone', form({ party: 'google', id: g.email }));
    const d = parse(await res.text());
    if (d?.code != 200 || !d.data) {
      throw fail(d?.code == 201 || d?.code == 404
        ? 'This Google account (' + g.email + ') has no PL Group account. Sign up at PL Group first, or use your PL Group ID.'
        : (d?.error_msg || 'PL Group did not accept this Google account.'));
    }
    await go(jar, PL + '/index.php/Api/setsession', form({ data: JSON.stringify({ user_id: d.data.user_id, user_type: d.data.user_type, user_nickname: d.data.user_nickname }) }));
    return { name: d.data.user_nickname || g.name };
  }
  if (a.type === 'school') {
    if (!a.user || !a.password) throw fail('Enter your school account and password.', 400);
    const { res } = await go(jar, PL + '/index.php/login/ajaxschoollogin', form({ loginname: a.user, loginpw: a.password }));
    const d = parse(await res.text());
    if (!d || d.success == 0) throw fail(d?.msg || 'School account or password is wrong.');
    return { name: d.data?.user_nickname || a.user };
  }
  if (!a.mobile || !a.nickname || !a.password) throw fail('Enter your mobile number, nickname and password.', 400);
  const area = ['852', '853', '86'].includes(String(a.area)) ? String(a.area) : '852';
  const { res } = await go(jar, PL + '/index.php/user/login', form({ lang: 'ch', user_id: area + a.mobile + a.nickname, password: a.password }));
  const d = parse(await res.text());
  if (d?.code != 200 || !d.data) {
    throw fail({ 400: 'PL Group ID or password is wrong.', 501: 'PL Group ID or password is wrong.', 503: 'The password is wrong.',
      505: 'This PL Group ID is not activated yet. Open the link in the SMS PL Group sent you first.' }[d?.code] || 'PL Group sign-in failed.');
  }
  // The site's own login page makes this same call with the login response.
  await go(jar, PL + '/index.php/Api/setsession', form({ data: JSON.stringify({ user_id: d.data.user_id, user_type: d.data.user_type, user_nickname: d.data.user_nickname }) }));
  return { name: d.data.user_nickname || a.nickname };
}

function findAudio(html, base) {
  const found = new Set();
  const add = u => { try { const x = new URL(u.replace(/\\\//g, '/').replace(/&amp;/g, '&'), base); if (/^https?:$/.test(x.protocol)) found.add(x.href); } catch {} };
  for (const m of html.matchAll(/<(?:audio|source|video)\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']/gi)) add(m[1]);
  for (const m of html.matchAll(/["'(]([^"'()\s<>]+?\.(?:mp3|m4a|aac|wav|ogg|oga|opus|mp4|m4v|webm)(?:\?[^"'()\s<>]*)?)["')]/gi)) add(m[1]);
  return [...found];
}

async function plGroup(request, path, cors) {
  let body;
  try { body = await request.json(); } catch { throw fail('Bad request', 400); }
  const acct = body.account || {};
  let jar, who;
  // Google tokens are one-time, so after sign-in we reuse the PL Group session for later book codes.
  if (acct.type === 'google' && acct.session && path === '/pl') {
    jar = new Jar(acct.session);
  } else {
    jar = new Jar();
    who = await login(jar, acct);
  }
  if (path === '/pl/check') return json({ ok: true, name: who.name, session: acct.type === 'google' ? jar.header : undefined }, 200, cors);

  let target;
  try { target = new URL(body.url); } catch {}
  // Only PL Group pages: the signed-in session must never be taken to another site.
  if (!target || target.protocol !== 'https:' || target.hostname !== 'elearning.plgroup.hk') throw fail('Not a PL Group link', 400);

  const { res, url } = await go(jar, target.href);
  if (/\/login\b/i.test(url)) {
    // A reused Google session has expired: ask the client to sign in with Google again.
    if (acct.type === 'google' && acct.session) throw fail('Your Google sign-in has expired. Tap Sign in with Google again.', 401);
    throw fail('Signed in, but PL Group still asks to sign in. This account may not have this book.', 403);
  }
  const ctype = res.headers.get('Content-Type') || '';
  if (/^(audio|video)\//i.test(ctype)) return streamAudio(res, cors);
  const html = await res.text();
  const list = findAudio(html, url);
  if (!list.length) {
    // Nothing found: send back what the page links to, so the page can be studied and this route fixed.
    const links = [...new Set([...html.matchAll(/(?:href|src)\s*=\s*["']([^"'#]+)["']/gi)].map(m => m[1]))]
      .filter(l => !/\.(css|png|jpe?g|gif|ico|svg)(\?|$)/i.test(l) && !/^javascript:/i.test(l)).slice(0, 40);
    return json({ error: 'Signed in, but no audio was found on that page.', page: url, title: (html.match(/<title>([^<]*)/i) || [])[1] || '', links }, 422, cors);
  }
  const audioUrl = list[0];
  const a = await go(jar, audioUrl);
  if (!a.res.ok) throw fail('PL Group audio answered ' + a.res.status, 502);
  return streamAudio(a.res, { ...cors, 'Access-Control-Expose-Headers': 'X-Audio-Url', 'X-Audio-Url': encodeURI(audioUrl) }, audioUrl);
}

function text(t, status, cors) { return new Response(t, { status, headers: { ...cors, 'Content-Type': 'text/plain; charset=utf-8' } }); }
function json(o, status, cors) { return new Response(JSON.stringify(o), { status, headers: { ...cors, 'Content-Type': 'application/json; charset=utf-8' } }); }
