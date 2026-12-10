import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

function resolveMasterKey(dataDir) {
  const envKey = process.env.VAULT_MASTER_KEY;
  if (envKey) {
    const trimmed = envKey.trim();
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      return Buffer.from(trimmed, 'hex');
    }
    const b64 = Buffer.from(trimmed, 'base64');
    if (b64.length === 32) {
      return b64;
    }
    throw new Error('VAULT_MASTER_KEY must be 64 hex chars or 32-byte base64');
  }

  fs.mkdirSync(dataDir, { recursive: true });
  const keyFile = path.join(dataDir, '.master.key');
  if (fs.existsSync(keyFile)) {
    const hex = fs.readFileSync(keyFile, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
  }

  const generated = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, generated.toString('hex') + '\n', { mode: 0o600 });
  return generated;
}

export function loadConfig(overrides = {}) {
  const dataDir = path.resolve(overrides.dataDir || process.env.DATA_DIR || path.join(ROOT_DIR, 'data'));
  const dbPath = path.resolve(overrides.dbPath || process.env.DB_PATH || path.join(dataDir, 'trustvault.db'));
  const storageDir = path.resolve(overrides.storageDir || process.env.STORAGE_DIR || path.join(dataDir, 'vault'));

  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  fs.mkdirSync(storageDir, { recursive: true });

  const masterKey = overrides.masterKey || resolveMasterKey(dataDir);

  return {
    port: Number(overrides.port ?? process.env.PORT ?? 3000),
    host: overrides.host || process.env.HOST || '0.0.0.0',
    nodeEnv: overrides.nodeEnv || process.env.NODE_ENV || 'development',
    trustProxy: (overrides.trustProxy ?? process.env.TRUST_PROXY) === 'true' || overrides.trustProxy === true,
    dataDir,
    dbPath,
    storageDir,
    masterKey,
    sessionTtlMs: Number(overrides.sessionTtlMs ?? process.env.SESSION_TTL_MS ?? 24 * 60 * 60 * 1000),
    maxFileBytes: Number(overrides.maxFileBytes ?? process.env.MAX_FILE_BYTES ?? 10 * 1024 * 1024),
    cookieName: 'tv_session',
  };
}
