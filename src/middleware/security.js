import { getClientIp } from './auth.js';

export function securityHeaders(_req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
}

export function csrfOriginCheck(req, res, next) {
  if (!req.path.startsWith('/api/')) return next();
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    return next();
  }

  const origin = req.headers.origin;
  if (!origin) return next();

  const host = req.headers.host;
  if (!host) {
    return res.status(403).json({ error: 'Missing Host header' });
  }

  try {
    const parsedOrigin = new URL(origin);
    if (parsedOrigin.host !== host) {
      return res.status(403).json({ error: 'Cross-origin state-changing request rejected' });
    }
  } catch {
    return res.status(403).json({ error: 'Invalid Origin header' });
  }

  return next();
}

export function createRateLimiter({ windowMs = 5 * 60 * 1000, maxAttempts = 30 } = {}) {
  const buckets = new Map();

  return function rateLimit(req, res, next) {
    const key = `${getClientIp(req)}:${req.path}`;
    const now = Date.now();
    const entry = buckets.get(key);

    if (!entry || now - entry.windowStart >= windowMs) {
      buckets.set(key, { windowStart: now, count: 1 });
      return next();
    }

    entry.count += 1;
    if (entry.count > maxAttempts) {
      return res.status(429).json({
        error: 'Too many authentication attempts. Please wait a few minutes and try again.',
      });
    }
    return next();
  };
}
