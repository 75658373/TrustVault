import crypto from 'node:crypto';
import express from 'express';
import { recordAudit } from '../audit.js';
import { generateOpaqueToken, hashPassword, sha256Hex, verifyPassword } from '../crypto.js';
import {
  clearSessionCookie,
  getClientIp,
  requireAuth,
  setSessionCookie,
} from '../middleware/auth.js';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// Precomputed scrypt hash used for constant-time rejection when email does not exist.
const DUMMY_HASH = hashPassword('trustvault-constant-time-dummy-password');

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function createSession(db, config, req, res, userId) {
  const rawToken = generateOpaqueToken(32);
  const sessionId = crypto.randomUUID();
  const now = new Date();
  const expiresAt = new Date(now.getTime() + config.sessionTtlMs);

  db.prepare(`
    INSERT INTO sessions (id, token_hash, user_id, ip, user_agent, expires_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(
    sessionId,
    sha256Hex(rawToken),
    userId,
    getClientIp(req),
    String(req.headers['user-agent'] || '').slice(0, 200),
    expiresAt.toISOString(),
    now.toISOString()
  );

  setSessionCookie(res, req, config, rawToken, config.sessionTtlMs);
}

export function createAuthRouter(db, config, authRateLimiter) {
  const router = express.Router();

  router.get('/me', requireAuth, (req, res) => {
    res.json(req.user);
  });

  router.post('/register', authRateLimiter, (req, res) => {
    const name = String(req.body?.name || '').trim();
    const email = normalizeEmail(req.body?.email);
    const password = String(req.body?.password || '');
    const ip = getClientIp(req);

    if (!name || name.length > 80) {
      return res.status(400).json({ error: 'Name is required (max 80 characters).' });
    }
    if (!EMAIL_RE.test(email) || email.length > 160) {
      return res.status(400).json({ error: 'A valid email address is required.' });
    }
    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({ error: 'Password must be 8 to 128 characters.' });
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      recordAudit(db, {
        actorId: null,
        actorEmail: email,
        action: 'REGISTER',
        status: 'DENIED',
        detail: 'Duplicate email registration rejected',
        ip,
      });
      return res.status(409).json({ error: 'An account with that email already exists.' });
    }

    // Security: self-registration always assigns USER role regardless of request payload.
    const user = {
      id: crypto.randomUUID(),
      name,
      email,
      role: 'USER',
    };

    const passwordHash = hashPassword(password);
    db.prepare(`
      INSERT INTO users (id, name, email, password_hash, role, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(user.id, user.name, user.email, passwordHash, user.role, new Date().toISOString());

    createSession(db, config, req, res, user.id);

    recordAudit(db, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'REGISTER',
      status: 'ALLOWED',
      detail: 'Account registered with server-side scrypt hash',
      ip,
    });

    return res.status(201).json(user);
  });

  router.post('/login', authRateLimiter, (req, res) => {
    const email = normalizeEmail(req.body?.email);
    const password = String(req.body?.password || '');
    const ip = getClientIp(req);

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const userRow = db
      .prepare('SELECT id, name, email, password_hash, role FROM users WHERE email = ?')
      .get(email);

    const passwordOk = userRow
      ? verifyPassword(password, userRow.password_hash)
      : verifyPassword(password, DUMMY_HASH) && false;

    if (!userRow || !passwordOk) {
      recordAudit(db, {
        actorId: userRow ? userRow.id : null,
        actorEmail: email,
        action: 'LOGIN',
        status: 'DENIED',
        detail: 'Invalid email or password',
        ip,
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    createSession(db, config, req, res, userRow.id);

    recordAudit(db, {
      actorId: userRow.id,
      actorEmail: userRow.email,
      action: 'LOGIN',
      status: 'ALLOWED',
      detail: `Session issued (${userRow.role})`,
      ip,
    });

    return res.json({
      id: userRow.id,
      name: userRow.name,
      email: userRow.email,
      role: userRow.role,
    });
  });

  router.post('/logout', (req, res) => {
    const ip = getClientIp(req);
    if (req.sessionId) {
      db.prepare('DELETE FROM sessions WHERE id = ?').run(req.sessionId);
    }
    if (req.user) {
      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'LOGOUT',
        status: 'ALLOWED',
        detail: 'Session terminated server-side',
        ip,
      });
    }
    clearSessionCookie(res, config);
    res.json({ ok: true });
  });

  return router;
}
