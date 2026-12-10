import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = path.join(__dirname, 'migrations');

export function openDatabase(dbPath) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);

  let txDepth = 0;
  db.pragma = (statement) => {
    db.exec(`PRAGMA ${statement}`);
  };

  db.transaction = (fn) => {
    const runWithMode = (mode) => (...args) => {
      if (txDepth > 0) {
        return fn(...args);
      }
      txDepth += 1;
      db.exec(`BEGIN ${mode}`);
      try {
        const result = fn(...args);
        db.exec('COMMIT');
        return result;
      } catch (err) {
        try {
          db.exec('ROLLBACK');
        } catch {
          // Ignore rollback error if transaction already aborted
        }
        throw err;
      } finally {
        txDepth -= 1;
      }
    };

    const wrapped = runWithMode('DEFERRED');
    wrapped.deferred = wrapped;
    wrapped.immediate = runWithMode('IMMEDIATE');
    wrapped.exclusive = runWithMode('EXCLUSIVE');
    return wrapped;
  };

  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');
  return db;
}

export function runMigrations(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  const files = fs
    .readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  const appliedRows = db.prepare('SELECT version FROM schema_migrations').all();
  const applied = new Set(appliedRows.map((r) => r.version));

  const newlyApplied = [];
  for (const file of files) {
    if (applied.has(file)) continue;
    const sql = fs.readFileSync(path.join(MIGRATIONS_DIR, file), 'utf8');
    const apply = db.transaction(() => {
      db.exec(sql);
      db.prepare('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)').run(
        file,
        new Date().toISOString()
      );
    });
    apply();
    newlyApplied.push(file);
  }

  return newlyApplied;
}
