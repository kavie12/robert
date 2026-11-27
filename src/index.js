// Zero-knowledge vault API. The server only ever sees ciphertext and a hashed auth token.
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s,
  headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
const hex = u => [...new Uint8Array(u)].map(x => x.toString(16).padStart(2, '0')).join('');
const sha = async s => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
const eq = (a, b) => { if (a.length !== b.length) return false; let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
const MAX = 1_000_000, MAX_FAILS = 10;

async function authorize(req, env, rec) {
  const fails = parseInt((await env.VAULT.get('fails')) || '0');
  if (fails >= MAX_FAILS) return 429;
  const t = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
  if (/^[0-9a-f]{64}$/.test(t) && eq(await sha(t), rec.authHash)) {
    if (fails) await env.VAULT.delete('fails');
    return 0;
  }
  await env.VAULT.put('fails', String(fails + 1), { expirationTtl: 900 }); // 15 min lockout window
  return 401;
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (req.method !== 'GET' && req.headers.get('origin') !== u.origin) return J({ error: 'bad origin' }, 403);
    const rec = JSON.parse((await env.VAULT.get('vault')) || 'null');

    if (u.pathname === '/api/status' && req.method === 'GET')
      return J(rec ? { initialized: true, salt: rec.salt, iter: rec.iter } : { initialized: false });

    if (u.pathname === '/api/setup' && req.method === 'POST') {
      if (rec) return J({ error: 'already initialized' }, 409);
      const tok = req.headers.get('x-setup-token') || '';
      if (!env.SETUP_TOKEN || !eq(await sha(tok), await sha(env.SETUP_TOKEN))) return J({ error: 'forbidden' }, 403);
      const b = await req.json().catch(() => null);
      if (!b || !/^[0-9a-f]{64}$/.test(b.authKey) || typeof b.blob !== 'string' || b.blob.length > MAX ||
          typeof b.salt !== 'string' || !Number.isInteger(b.iter) || b.iter < 600000) return J({ error: 'invalid' }, 400);
      await env.VAULT.put('vault', JSON.stringify({ salt: b.salt, iter: b.iter, authHash: await sha(b.authKey), rev: 1, blob: b.blob }));
      return J({ ok: true });
    }

    if (u.pathname === '/api/vault') {
      if (!rec) return J({ error: 'not initialized' }, 404);
      const a = await authorize(req, env, rec);
      if (a) return J({ error: a === 429 ? 'locked, try later' : 'unauthorized' }, a);
      if (req.method === 'GET') return J({ blob: rec.blob, rev: rec.rev });
      if (req.method === 'PUT') {
        const b = await req.json().catch(() => null);
        if (!b || typeof b.blob !== 'string' || b.blob.length > MAX) return J({ error: 'invalid' }, 400);
        if (b.rev !== rec.rev) return J({ error: 'conflict' }, 409);
        rec.blob = b.blob; rec.rev++;
        await env.VAULT.put('vault', JSON.stringify(rec));
        return J({ rev: rec.rev });
      }
    }
    return J({ error: 'not found' }, 404);
  },
};
