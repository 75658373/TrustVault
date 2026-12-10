import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createApp } from '../src/app.js';
import { verifyAuditChain } from '../src/audit.js';
import { hashPassword } from '../src/crypto.js';
import { createRateLimiter } from '../src/middleware/security.js';

class CookieClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookies = new Map();
  }

  _updateCookies(res) {
    const setCookies = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const raw of setCookies) {
      const first = raw.split(';')[0];
      const eq = first.indexOf('=');
      if (eq <= 0) continue;
      const name = first.slice(0, eq).trim();
      const val = first.slice(eq + 1).trim();
      if (!val || raw.includes('Max-Age=0')) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, val);
      }
    }
  }

  _cookieHeader() {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  async req(method, urlPath, { json, rawBody, headers = {} } = {}) {
    const hdrs = { ...headers };
    const cookieStr = this._cookieHeader();
    if (cookieStr) hdrs.cookie = cookieStr;

    let body;
    if (json !== undefined) {
      hdrs['content-type'] = 'application/json';
      body = JSON.stringify(json);
    } else if (rawBody !== undefined) {
      body = rawBody;
    }

    const res = await fetch(`${this.baseUrl}${urlPath}`, {
      method,
      headers: hdrs,
      body,
    });
    this._updateCookies(res);
    const text = await res.text();
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
    return { status: res.status, headers: res.headers, text, json: parsed };
  }
}

describe('TrustVault Security Guarantees (G1-G5)', () => {
  let tmpDir;
  let server;
  let db;
  let config;
  let baseUrl;

  let alice;
  let bob;
  let charlie;
  let admin;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trustvault-test-'));
    const created = createApp({
      dataDir: tmpDir,
      dbPath: path.join(tmpDir, 'test.db'),
      storageDir: path.join(tmpDir, 'vault'),
      port: 0,
      host: '127.0.0.1',
      nodeEnv: 'test',
      authRateLimiter: createRateLimiter({ windowMs: 60_000, maxAttempts: 500 }),
    });
    db = created.db;
    config = created.config;

    await new Promise((resolve) => {
      server = created.app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });

    // Seed an ADMIN directly in DB (self-registration cannot elevate to ADMIN)
    db.prepare(
      'INSERT INTO users (id, name, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(
      crypto.randomUUID(),
      'Vault Admin',
      'admin@vault.test',
      hashPassword('AdminPass123!'),
      'ADMIN',
      new Date().toISOString()
    );

    alice = new CookieClient(baseUrl);
    bob = new CookieClient(baseUrl);
    charlie = new CookieClient(baseUrl);
    admin = new CookieClient(baseUrl);
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('enforces server-side authentication, prevents role escalation, and invalidates sessions on logout', async () => {
    const anon = new CookieClient(baseUrl);
    assert.equal((await anon.req('GET', '/api/documents')).status, 401);
    assert.equal((await anon.req('GET', '/api/audit')).status, 401);

    // Attempt privilege escalation during registration
    const regAlice = await alice.req('POST', '/api/register', {
      json: {
        name: 'Alice',
        email: 'alice@vault.test',
        password: 'AlicePassword123',
        role: 'ADMIN',
      },
    });
    assert.equal(regAlice.status, 201);
    assert.equal(regAlice.json.role, 'USER');

    const regBob = await bob.req('POST', '/api/register', {
      json: {
        name: 'Bob',
        email: 'bob@vault.test',
        password: 'BobPassword123',
      },
    });
    assert.equal(regBob.status, 201);

    const regCharlie = await charlie.req('POST', '/api/register', {
      json: {
        name: 'Charlie',
        email: 'charlie@vault.test',
        password: 'CharliePassword123',
      },
    });
    assert.equal(regCharlie.status, 201);

    // Wrong password rejected + logged
    const badLogin = await admin.req('POST', '/api/login', {
      json: {
        email: 'admin@vault.test',
        password: 'WrongPassword',
      },
    });
    assert.equal(badLogin.status, 401);

    // Valid admin login
    const okAdmin = await admin.req('POST', '/api/login', {
      json: {
        email: 'admin@vault.test',
        password: 'AdminPass123!',
      },
    });
    assert.equal(okAdmin.status, 200);
    assert.equal(okAdmin.json.role, 'ADMIN');

    // Logout destroys session server-side
    const tempClient = new CookieClient(baseUrl);
    await tempClient.req('POST', '/api/login', {
      json: {
        email: 'bob@vault.test',
        password: 'BobPassword123',
      },
    });
    const savedCookie = tempClient._cookieHeader();
    assert.ok(savedCookie.includes('tv_session='));
    await tempClient.req('POST', '/api/logout');

    const reuseRes = await fetch(`${baseUrl}/api/me`, {
      headers: { cookie: savedCookie },
    });
    assert.equal(reuseRes.status, 401);
  });

  it('G1, G2, G3, G4: enforces default privacy, view vs download, owner-only controls, and instant revocation', async () => {
    const secretPayload = 'TOP-SECRET-QUARTERLY-FINANCIALS-2026';
    const upload = await alice.req('POST', '/api/documents', {
      rawBody: Buffer.from(secretPayload, 'utf8'),
      headers: {
        'content-type': 'text/plain',
        'x-filename': 'q4-financials.txt',
        'x-classification': 'RESTRICTED',
      },
    });
    assert.equal(upload.status, 201);
    const docId = upload.json.id;

    // Encryption at rest check: ciphertext on disk must NOT contain plaintext
    const diskBytes = fs.readFileSync(path.join(config.storageDir, `${docId}.enc`));
    assert.equal(diskBytes.includes(Buffer.from(secretPayload, 'utf8')), false);

    // G1: Bob cannot see, view, download, or guess the document
    const bobList = await bob.req('GET', '/api/documents');
    assert.equal(bobList.json.owned.length, 0);
    assert.equal(bobList.json.shared.length, 0);
    assert.equal((await bob.req('GET', `/api/documents/${docId}`)).status, 403);
    assert.equal((await bob.req('GET', `/api/documents/${docId}/view`)).status, 403);
    assert.equal((await bob.req('GET', `/api/documents/${docId}/download`)).status, 403);
    assert.equal((await bob.req('GET', `/api/documents/${crypto.randomUUID()}`)).status, 403);

    // G4: Bob cannot share, revoke, delete, or read audit trail
    assert.equal(
      (await bob.req('POST', `/api/documents/${docId}/share`, { json: { email: 'charlie@vault.test', permission: 'VIEW' } })).status,
      403
    );
    assert.equal(
      (await bob.req('POST', `/api/documents/${docId}/revoke`, { json: { email: 'charlie@vault.test' } })).status,
      403
    );
    assert.equal((await bob.req('DELETE', `/api/documents/${docId}`)).status, 403);
    assert.equal((await bob.req('GET', `/api/documents/${docId}/audit`)).status, 403);

    // G3: Alice shares with Bob as VIEW only
    const grantView = await alice.req('POST', `/api/documents/${docId}/share`, {
      json: {
        email: 'bob@vault.test',
        permission: 'VIEW',
      },
    });
    assert.equal(grantView.status, 200);
    const viewOnlyToken = grantView.json.shareToken;
    assert.ok(viewOnlyToken);

    // Bob can view via direct endpoint AND share token, but CANNOT download via either
    const bobView = await bob.req('GET', `/api/documents/${docId}/view`);
    assert.equal(bobView.status, 200);
    assert.equal(bobView.text, secretPayload);
    assert.ok(bobView.headers.get('content-security-policy')?.includes('sandbox'));
    assert.ok(bobView.headers.get('cache-control')?.includes('no-store'));

    assert.equal((await bob.req('GET', `/api/documents/${docId}/download`)).status, 403);
    assert.equal((await bob.req('GET', `/api/s/${viewOnlyToken}/view`)).status, 200);
    assert.equal((await bob.req('GET', `/api/s/${viewOnlyToken}/download`)).status, 403);

    // Charlie cannot use Bob's share token (user-bound token)
    assert.equal((await charlie.req('GET', `/api/s/${viewOnlyToken}/view`)).status, 403);

    // G4: Bob with VIEW still cannot share or escalate his own access
    assert.equal(
      (await bob.req('POST', `/api/documents/${docId}/share`, { json: { email: 'bob@vault.test', permission: 'DOWNLOAD' } })).status,
      403
    );

    // Upgrade Bob to DOWNLOAD -> download now works, old share token is rotated/revoked
    const grantDl = await alice.req('POST', `/api/documents/${docId}/share`, {
      json: {
        email: 'bob@vault.test',
        permission: 'DOWNLOAD',
      },
    });
    assert.equal(grantDl.status, 200);
    const dlToken = grantDl.json.shareToken;

    const bobDl = await bob.req('GET', `/api/documents/${docId}/download`);
    assert.equal(bobDl.status, 200);
    assert.equal(bobDl.text, secretPayload);
    assert.ok(bobDl.headers.get('content-disposition')?.startsWith('attachment;'));
    assert.equal((await bob.req('GET', `/api/s/${dlToken}/download`)).status, 200);
    // Superseded token is immediately invalid
    assert.equal((await bob.req('GET', `/api/s/${viewOnlyToken}/view`)).status, 403);

    // Zero-trust Admin check: Admin can inspect audit trail, CANNOT view or download file content
    assert.equal((await admin.req('GET', `/api/documents/${docId}/audit`)).status, 200);
    assert.equal((await admin.req('GET', `/api/documents/${docId}/view`)).status, 403);
    assert.equal((await admin.req('GET', `/api/documents/${docId}/download`)).status, 403);

    // G2: Revoke Bob's access -> every path refuses immediately
    const bobMeta = await bob.req('GET', `/api/documents/${docId}`);
    assert.equal(bobMeta.status, 200);

    const revoke = await alice.req('POST', `/api/documents/${docId}/revoke`, {
      json: {
        email: 'bob@vault.test',
      },
    });
    assert.equal(revoke.status, 200);
    assert.equal(revoke.json.revoked, true);

    assert.equal((await bob.req('GET', `/api/documents/${docId}`)).status, 403);
    assert.equal((await bob.req('GET', `/api/documents/${docId}/view`)).status, 403);
    assert.equal((await bob.req('GET', `/api/documents/${docId}/download`)).status, 403);
    assert.equal((await bob.req('GET', `/api/s/${dlToken}/view`)).status, 403);
    assert.equal((await bob.req('GET', `/api/s/${dlToken}/download`)).status, 403);
    assert.equal((await bob.req('GET', '/api/documents')).json.shared.length, 0);
  });

  it('neutralizes active HTML/JSON uploads cleanly', async () => {
    const xssHtml = '<html><body><script>alert(document.cookie)</script></body></html>';
    const upHtml = await alice.req('POST', '/api/documents', {
      rawBody: Buffer.from(xssHtml, 'utf8'),
      headers: {
        'content-type': 'text/html',
        'x-filename': '../../evil.html',
      },
    });
    assert.equal(upHtml.status, 201);
    assert.equal(upHtml.json.name, 'evil.html');

    const viewHtml = await alice.req('GET', `/api/documents/${upHtml.json.id}/view`);
    assert.equal(viewHtml.status, 200);
    assert.ok(viewHtml.headers.get('content-type')?.startsWith('text/plain'));
    assert.ok(viewHtml.headers.get('content-security-policy')?.includes('sandbox'));

    // Also verify .json file upload is treated as raw binary file, not consumed by express.json()
    const upJson = await alice.req('POST', '/api/documents', {
      rawBody: Buffer.from('{"secret":true}', 'utf8'),
      headers: {
        'content-type': 'application/json',
        'x-filename': 'config.json',
      },
    });
    assert.equal(upJson.status, 201);
    const dlJson = await alice.req('GET', `/api/documents/${upJson.json.id}/download`);
    assert.equal(dlJson.status, 200);
    assert.equal(dlJson.text, '{"secret":true}');
  });

  it('G5: enforces append-only audit trail, preserves deleted document logs, and detects tampering', async () => {
    // HTTP mutation attempts refused
    assert.equal((await admin.req('DELETE', '/api/audit')).status, 405);
    assert.equal((await admin.req('PUT', '/api/audit')).status, 405);
    assert.equal((await admin.req('PATCH', '/api/audit')).status, 405);

    // Upload and delete a document, verifying audit trail persists after deletion
    const up = await alice.req('POST', '/api/documents', {
      rawBody: Buffer.from('ephemeral-doc', 'utf8'),
      headers: { 'content-type': 'text/plain', 'x-filename': 'ephemeral.txt' },
    });
    const delId = up.json.id;
    assert.equal((await alice.req('DELETE', `/api/documents/${delId}`)).status, 200);
    assert.equal(fs.existsSync(path.join(config.storageDir, `${delId}.enc`)), false);

    const aliceAudit = await alice.req('GET', '/api/audit');
    assert.equal(aliceAudit.status, 200);
    assert.equal(aliceAudit.json.scope, 'OWNER');
    assert.ok(aliceAudit.json.rows.some((r) => r.doc_id === delId && r.action === 'DELETE' && r.status === 'ALLOWED'));

    // SQLite triggers block UPDATE and DELETE directly at DB layer
    assert.throws(
      () => db.prepare("UPDATE audit_log SET detail = 'forged' WHERE seq = 1").run(),
      /append-only/
    );
    assert.throws(
      () => db.prepare('DELETE FROM audit_log WHERE seq = 1').run(),
      /append-only/
    );

    // Verify full chain integrity before adversarial tamper test
    const cleanChain = verifyAuditChain(db);
    assert.equal(cleanChain.valid, true);
    assert.ok(cleanChain.count > 10);

    // Simulate out-of-band DB file tampering (dropping trigger) and confirm verifyAuditChain catches it
    db.exec('DROP TRIGGER trg_audit_no_update');
    db.prepare("UPDATE audit_log SET detail = 'tampered entry' WHERE seq = 2").run();
    const tamperedChain = verifyAuditChain(db);
    assert.equal(tamperedChain.valid, false);
    assert.equal(tamperedChain.brokenAt, 2);
  });
});
