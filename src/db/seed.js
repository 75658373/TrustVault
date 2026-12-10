import crypto from 'node:crypto';
import { recordAudit } from '../audit.js';
import { loadConfig } from '../config.js';
import { hashPassword } from '../crypto.js';
import { openDatabase, runMigrations } from './database.js';

const config = loadConfig();
const db = openDatabase(config.dbPath);
runMigrations(db);

const demoUsers = [
  {
    name: 'Vault Administrator',
    email: 'admin@trustvault.local',
    password: 'AdminVault!2026',
    role: 'ADMIN',
  },
  {
    name: 'Alice Vance',
    email: 'alice@trustvault.local',
    password: 'AliceVault!2026',
    role: 'USER',
  },
  {
    name: 'Bob Mercer',
    email: 'bob@trustvault.local',
    password: 'BobVault!2026',
    role: 'USER',
  },
];

for (const u of demoUsers) {
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(u.email);
  if (existing) {
    console.log(`User already exists: ${u.email}`);
    continue;
  }
  const id = crypto.randomUUID();
  db.prepare(`
    INSERT INTO users (id, name, email, password_hash, role, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, u.name, u.email, hashPassword(u.password), u.role, new Date().toISOString());

  recordAudit(db, {
    actorId: id,
    actorEmail: u.email,
    action: 'SEED_USER',
    status: 'INFO',
    detail: `Seeded ${u.role} account`,
    ip: '127.0.0.1',
  });
  console.log(`Seeded ${u.role}: ${u.email} / ${u.password}`);
}

db.close();
