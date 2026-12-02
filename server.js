'use strict';
/**
 * Backend da "Matemática do Zero" — zero dependências (apenas módulos nativos do Node).
 * Nenhuma credencial fica no código: tudo vem de variáveis de ambiente.
 */
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

// ---------- .env local (opcional; em produção use as variáveis do provedor) ----------
function loadDotEnv(file) {
  let txt;
  try { txt = fs.readFileSync(file, 'utf8'); } catch { return; }
  for (const line of txt.split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (!m || line.trim().startsWith('#')) continue;
    let v = m[2];
    if (/^(['"]).*\1$/.test(v)) v = v.slice(1, -1);
    if (process.env[m[1]] === undefined) process.env[m[1]] = v;
  }
}

// ---------- senha: scrypt$N$r$p$salt$hash (base64url) ----------
function verifyPassword(password, stored) {
  const parts = String(stored).split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, N, r, p, saltB64, hashB64] = parts;
  const salt = Buffer.from(saltB64, 'base64url');
  const expected = Buffer.from(hashB64, 'base64url');
  const got = crypto.scryptSync(password, salt, expected.length, {
    N: +N, r: +r, p: +p, maxmem: 128 * 1024 * 1024,
  });
  return crypto.timingSafeEqual(got, expected);
}

// ---------- token assinado (HS256, expira) ----------
const b64u = (b) => Buffer.from(b).toString('base64url');
function signToken(payload, secret, ttlSec) {
  const now = Math.floor(Date.now() / 1000);
  const head = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64u(JSON.stringify({ ...payload, iat: now, exp: now + ttlSec }));
  const sig = crypto.createHmac('sha256', secret).update(`${head}.${body}`).digest('base64url');
  return `${head}.${body}.${sig}`;
}
function verifyToken(token, secret) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [head, body, sig] = parts;
  try {
    if (JSON.parse(Buffer.from(head, 'base64url')).alg !== 'HS256') return null;
    const exp = crypto.createHmac('sha256', secret).update(`${head}.${body}`).digest();
    const got = Buffer.from(sig, 'base64url');
    if (got.length !== exp.length || !crypto.timingSafeEqual(got, exp)) return null;
    const data = JSON.parse(Buffer.from(body, 'base64url'));
    if (typeof data.exp !== 'number' || data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch { return null; }
}

// ---------- rate limit em memória ----------
function makeLimiter(max, windowMs) {
  const hits = new Map();
  setInterval(() => {
    const t = Date.now();
    for (const [k, v] of hits) if (v.reset <= t) hits.delete(k);
  }, 60_000).unref();
  return {
    blocked(key) { const v = hits.get(key); return !!v && v.reset > Date.now() && v.n >= max; },
    hit(key) {
      const t = Date.now(); let v = hits.get(key);
      if (!v || v.reset <= t) { v = { n: 0, reset: t + windowMs }; hits.set(key, v); }
      v.n++; return v.n > max;
    },
    clear(key) { hits.delete(key); },
  };
}

function createServer(env = process.env) {
  const need = ['ADMIN_USER', 'ADMIN_PASSWORD_HASH', 'JWT_SECRET', 'ALLOWED_ORIGIN'];
  const miss = need.filter((k) => !env[k]);
  if (miss.length) throw new Error(`Variáveis de ambiente ausentes: ${miss.join(', ')}`);
  if (env.JWT_SECRET.length < 32) throw new Error('JWT_SECRET precisa ter pelo menos 32 caracteres.');
  if (!/^scrypt\$/.test(env.ADMIN_PASSWORD_HASH)) throw new Error('ADMIN_PASSWORD_HASH inválido. Rode: npm run setup');

  const ALLOWED = env.ALLOWED_ORIGIN.replace(/\/+$/, '');
  const TTL = Math.min(Math.max(parseInt(env.TOKEN_TTL_SECONDS || '14400', 10) || 14400, 300), 86400);
  const TRUST_PROXY = env.TRUST_PROXY === 'true';
  const content = fs.readFileSync(path.join(__dirname, 'protected', 'app.html'), 'utf8');
  const loginLimiter = makeLimiter(5, 15 * 60_000);
  const globalLimiter = makeLimiter(120, 60_000);
  // Hash de "isca": evita revelar se o usuário existe pelo tempo de resposta.
  const DUMMY = 'scrypt$16384$8$1$' + b64u(crypto.randomBytes(16)) + '$' + b64u(crypto.randomBytes(32));

  const clientIp = (req) => {
    if (TRUST_PROXY) {
      const xf = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
      if (xf.length) return xf[xf.length - 1];
    }
    return req.socket.remoteAddress || 'unknown';
  };

  function send(res, status, body, type = 'application/json; charset=utf-8') {
    res.writeHead(status, { 'Content-Type': type });
    res.end(typeof body === 'string' ? body : JSON.stringify(body));
  }
  const json = (res, status, obj) => send(res, status, obj);

  function readJson(req, limit = 2048) {
    return new Promise((resolve, reject) => {
      let size = 0, over = false; const chunks = [];
      req.on('data', (c) => {
        if (over) return; // descarta o excesso
        size += c.length;
        if (size > limit) { over = true; chunks.length = 0; reject(Object.assign(new Error('big'), { status: 413 })); return; }
        chunks.push(c);
      });
      req.on('end', () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); }
        catch { reject(Object.assign(new Error('bad'), { status: 400 })); }
      });
      req.on('error', reject);
    });
  }

  function auth(req) {
    const h = String(req.headers.authorization || '');
    const m = h.match(/^Bearer ([A-Za-z0-9_\-.]+)$/);
    return m ? verifyToken(m[1], env.JWT_SECRET) : null;
  }

  return http.createServer(async (req, res) => {
    // Cabeçalhos de segurança em todas as respostas
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
    res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=()');

    // CORS restrito a UMA origem
    const origin = req.headers.origin;
    if (origin) {
      res.setHeader('Vary', 'Origin');
      if (origin === ALLOWED) {
        res.setHeader('Access-Control-Allow-Origin', ALLOWED);
        res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
        res.setHeader('Access-Control-Max-Age', '600');
      } else if (req.method === 'OPTIONS' || req.method === 'POST') {
        return json(res, 403, { error: 'Origem não permitida.' });
      }
    }
    if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

    const ip = clientIp(req);
    if (globalLimiter.hit(ip)) return json(res, 429, { error: 'Muitas requisições. Aguarde um pouco.' });

    const url = new URL(req.url, 'http://localhost');
    try {
      if (req.method === 'GET' && url.pathname === '/health') return json(res, 200, { ok: true });

      if (req.method === 'POST' && url.pathname === '/api/login') {
        if (loginLimiter.blocked(ip)) return json(res, 429, { error: 'Muitas tentativas. Tente novamente em 15 minutos.' });
        if (!/^application\/json/i.test(req.headers['content-type'] || '')) return json(res, 415, { error: 'Use application/json.' });
        const b = await readJson(req);
        const u = typeof b.username === 'string' ? b.username.slice(0, 200) : '';
        const p = typeof b.password === 'string' ? b.password.slice(0, 200) : '';
        const userOk = u.length === env.ADMIN_USER.length &&
          crypto.timingSafeEqual(Buffer.from(u), Buffer.from(env.ADMIN_USER));
        const passOk = verifyPassword(p, userOk ? env.ADMIN_PASSWORD_HASH : DUMMY);
        if (userOk && passOk) {
          loginLimiter.clear(ip);
          return json(res, 200, { token: signToken({ sub: 'admin' }, env.JWT_SECRET, TTL), expiresIn: TTL });
        }
        loginLimiter.hit(ip);
        return json(res, 401, { error: 'Login ou senha incorretos.' });
      }

      if (req.method === 'GET' && url.pathname === '/api/me') {
        const t = auth(req); if (!t) return json(res, 401, { error: 'Não autorizado.' });
        return json(res, 200, { user: t.sub, exp: t.exp });
      }

      if (req.method === 'GET' && url.pathname === '/api/content') {
        if (!auth(req)) return json(res, 401, { error: 'Não autorizado.' });
        return send(res, 200, content, 'text/html; charset=utf-8');
      }

      return json(res, 404, { error: 'Não encontrado.' });
    } catch (e) {
      const s = e && e.status;
      if (s === 413) { res.setHeader('Connection', 'close'); return json(res, 413, { error: 'Requisição grande demais.' }); }
      if (s === 400) return json(res, 400, { error: 'JSON inválido.' });
      console.error('Erro interno:', e && e.message); // nunca loga senha/token
      return json(res, 500, { error: 'Erro interno.' });
    }
  });
}

module.exports = { createServer, verifyPassword, signToken, verifyToken };

if (require.main === module) {
  loadDotEnv(path.join(__dirname, '.env'));
  const port = parseInt(process.env.PORT || '3000', 10);
  try {
    createServer().listen(port, () => console.log(`API rodando na porta ${port}`));
  } catch (e) { console.error(e.message); process.exit(1); }
}
