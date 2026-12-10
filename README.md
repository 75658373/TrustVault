# TrustVault

**TrustVault** is a zero-trust archival document-sharing vault where unauthorized users cannot reach files, every access decision is enforced server-side, revocations take effect instantaneously across all endpoints and share tokens, and every security-relevant event is recorded in a tamper-evident, append-only SHA-256 hash chain.

## Guarantees Implemented

- **G1 — Server-Side Authorization:** Every document endpoint resolves permissions through `resolveDocumentAccess()` in `src/policy.js`. Documents are private by default; guessing UUIDs or probing endpoints returns `HTTP 403` and logs a `DENIED` audit entry.
- **G2 — Immediate Revocation:** Revoking access (`POST /api/documents/:id/revoke`) atomically removes the `shares` grant and marks all user-bound `share_links` as `revoked_at` in a single SQLite transaction. Direct ID endpoints and share tokens refuse access immediately.
- **G3 — Permission Level Enforcement:** `VIEW` grants allow inline sandboxed viewing (`/view` with `CSP: sandbox` and `Cache-Control: no-store`) and return `HTTP 403` on `/download` and `/api/s/:token/download`.
- **G4 — Owner-Only Controls & Zero-Trust Admin:** Only the document owner (or an admin for governance) can share, revoke, or delete a document. Admins can inspect audit trails and manage sharing without being able to decrypt or open private file contents.
- **G5 — Complete & Tamper-Evident Audit Trail:** All security events (`REGISTER`, `LOGIN`, `LOGOUT`, `UPLOAD`, `DOCUMENT_META`, `VIEW`, `DOWNLOAD`, `SHARE_GRANT`, `SHARE_REVOKE`, `DELETE`, `AUDIT_READ`, `AUDIT_MUTATION_ATTEMPT`) write one hash-chained row into `audit_log`. SQLite triggers (`trg_audit_no_update`, `trg_audit_no_delete`) forbid edits/deletes at the database layer, and `verifyAuditChain()` verifies cryptographic integrity from genesis.
- **Encryption at Rest:** Every uploaded file is encrypted in memory with a unique 256-bit Data Encryption Key (`AES-256-GCM`, `AAD = docId`), and the DEK is wrapped with `VAULT_MASTER_KEY` (`AES-256-GCM`) before writing `<docId>.enc` to disk.

## Project Structure

```text
trustvault/
├── public/
│   ├── index.html             # Archival SPA shell (strict CSP, zero inline scripts)
│   ├── styles.css             # Warm archival paper & ink / obsidian ledger theme
│   └── app.js                 # Client router, vault, dossier viewer, audit inspector
├── src/
│   ├── app.js                 # Express app wiring, security middleware, static hosting
│   ├── audit.js               # Serialized hash-chained audit writer & verifier
│   ├── config.js              # Environment config & master key management
│   ├── crypto.js              # scrypt password hashing, AES-256-GCM envelope crypto, SHA-256
│   ├── policy.js              # Centralized server-side authorization engine
│   ├── server.js              # HTTP entrypoint
│   ├── db/
│   │   ├── database.js        # SQLite connection (WAL + foreign keys) & migration runner
│   │   ├── migrate.js         # Standalone migration CLI
│   │   ├── seed.js            # Optional demo users (ADMIN + 2 USER accounts)
│   │   └── migrations/
│   │       └── 001_initial.sql
│   ├── middleware/
│   │   ├── auth.js            # Server-side DB sessions & HttpOnly cookie parsing
│   │   └── security.js        # Security headers, CSRF origin check, auth rate limiter
│   └── routes/
│       ├── auth.js            # /api/register, /api/login, /api/logout, /api/me
│       ├── documents.js       # /api/documents*, /api/s/:token*
│       └── audit.js           # /api/audit, /api/documents/:id/audit (405 on mutations)
├── tests/
│   └── security.test.js       # End-to-end tests proving G1-G5 & threat mitigations
├── Dockerfile
├── render.yaml
├── THREATS.md
└── PROMPTS.md
```

## Quick Start (Local)

**Prerequisites:** Node.js >= 22.13 (uses Node's built-in `node:sqlite` driver — no C++ build tools required)

```bash
npm install
npm run migrate
# Optional: seed demo accounts (admin@trustvault.local, alice@trustvault.local, bob@trustvault.local)
npm run seed
npm start
```

Open `http://localhost:3000`.

### Run Security & Guarantee Tests

```bash
npm test
```

## Configuration

Copy `.env.example` to `.env` (or set environment variables in your host):

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3000` | HTTP port |
| `NODE_ENV` | `development` | Set to `production` behind HTTPS |
| `TRUST_PROXY` | `false` | Set to `true` behind Render/Railway/Fly reverse proxy |
| `DATA_DIR` | `./data` | Directory for SQLite DB and encrypted `.enc` blobs |
| `VAULT_MASTER_KEY` | auto-generated in `DATA_DIR/.master.key` | 64-char hex or 32-byte base64 AES-256 master key (set explicitly in production!) |
| `SESSION_TTL_MS` | `86400000` | Session lifetime in ms (24 hours) |
| `MAX_FILE_BYTES` | `10485760` | Max upload size in bytes (10 MB) |

## Deployment (Render / Railway / Docker)

A `Dockerfile` and `render.yaml` are included. Ensure:
1. `NODE_ENV=production` and `TRUST_PROXY=true`
2. `VAULT_MASTER_KEY` is set to a secret 64-character hex string
3. `/data` is backed by a persistent disk/volume so SQLite and `.enc` blobs persist across restarts.

```bash
docker build -t trustvault .
docker run -p 3000:3000 -e VAULT_MASTER_KEY=<64-hex-chars> -v trustvault_data:/data trustvault
```
