import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { verifyAuditChain } from './audit.js';
import { loadConfig } from './config.js';
import { openDatabase, runMigrations } from './db/database.js';
import { attachSession } from './middleware/auth.js';
import { createRateLimiter, csrfOriginCheck, securityHeaders } from './middleware/security.js';
import { createAuditRouter } from './routes/audit.js';
import { createAuthRouter } from './routes/auth.js';
import { createDocumentsRouter } from './routes/documents.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

export function createApp(configOverrides = {}) {
  const config = loadConfig(configOverrides);
  const db = openDatabase(config.dbPath);
  runMigrations(db);

  const app = express();
  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }
  app.disable('x-powered-by');

  app.use(securityHeaders);
  app.use(csrfOriginCheck);

  // Skip JSON body parsing for raw binary document uploads (e.g. .json files).
  const jsonParser = express.json({ limit: '64kb' });
  app.use((req, res, next) => {
    if (req.path === '/api/documents' && req.method === 'POST') {
      return next();
    }
    return jsonParser(req, res, next);
  });

  app.use(attachSession(db, config));

  const authRateLimiter =
    configOverrides.authRateLimiter ||
    createRateLimiter({
      windowMs: 5 * 60 * 1000,
      maxAttempts: 40,
    });

  app.get('/api/health', (_req, res) => {
    const chain = verifyAuditChain(db);
    res.json({
      ok: true,
      chainValid: chain.valid,
      entryCount: chain.count,
      encryption: 'AES-256-GCM',
      hashAlgorithm: 'SHA-256',
    });
  });

  app.use('/api', createAuthRouter(db, config, authRateLimiter));
  app.use('/api', createDocumentsRouter(db, config));
  app.use('/api', createAuditRouter(db));

  app.use(
    express.static(PUBLIC_DIR, {
      index: 'index.html',
      setHeaders: (res, filePath) => {
        if (filePath.endsWith('.html')) {
          res.setHeader(
            'Content-Security-Policy',
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data: blob:; frame-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"
          );
        }
      },
    })
  );

  // Catch-all for unknown /api routes so they always return JSON 404
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  // Error handler
  app.use((err, _req, res, _next) => {
    if (err?.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Payload exceeds allowed size limit.' });
    }
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
      return res.status(400).json({ error: 'Malformed JSON body.' });
    }
    console.error('[TrustVault Error]', err);
    return res.status(500).json({ error: 'Internal server error' });
  });

  return { app, db, config };
}
