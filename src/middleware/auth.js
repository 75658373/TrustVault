import { sha256Hex } from '../crypto.js';

export function parseCookies(cookieHeader) {
  const cookies = Object.create(null);
  if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;

  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      cookies[key] = decodeURIComponent(val);
    } catch {
      cookies[key] = val;
    }
  }
  return cookies;
}

export function getClientIp(req) {
  return req.ip || req.socket?.remoteAddress || 'unknown';
}

export function setSessionCookie(res, req, config, rawToken, maxAgeMs) {
  const isHttps =
    req.secure ||
    (config.trustProxy && String(req.headers['x-forwarded-proto'] || '').toLowerCase() === 'https');

  const parts = [
    `${config.cookieName}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.floor(maxAgeMs / 1000)}`,
  ];
  if (config.nodeEnv === 'production' && isHttps) {
    parts.push('Secure');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(res, config) {
  res.setHeader(
    'Set-Cookie',
    `${config.cookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`
  );
}

export function attachSession(db, config) {
  const findSessionStmt = db.prepare(`
    SELECT s.id AS session_id, s.expires_at, u.id, u.name, u.email, u.role
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `);
  const deleteSessionStmt = db.prepare('DELETE FROM sessions WHERE id = ?');

  return (req, _res, next) => {
    req.user = null;
    req.sessionId = null;

    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies[config.cookieName];
    if (!rawToken) return next();

    const row = findSessionStmt.get(sha256Hex(rawToken));
    if (!row) return next();

    if (Date.parse(row.expires_at) <= Date.now()) {
      deleteSessionStmt.run(row.session_id);
      return next();
    }

    req.sessionId = row.session_id;
    req.user = {
      id: row.id,
      name: row.name,
      email: row.email,
      role: row.role,
    };
    return next();
  };
}

export function requireAuth(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  return next();
}
