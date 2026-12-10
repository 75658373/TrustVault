# TrustVault Threat Model (`THREATS.md`)

This document enumerates the attack vectors considered while designing **TrustVault**, the exact server-side controls that neutralize each threat, and the automated tests in `tests/security.test.js` that verify those controls.

---

## 1. Broken Object-Level Authorization / IDOR (Guarantee G1)

**Threat:** An authenticated user (`Bob`) guesses, enumerates, or reuses a document UUID owned by `Alice` and calls `GET /api/documents/:id`, `GET /api/documents/:id/view`, or `GET /api/documents/:id/download` directly via `curl` or browser DevTools.

**Mitigation:**
- Every document endpoint calls `resolveDocumentAccess(db, req.user, docId)` in `src/policy.js` before touching disk or returning metadata.
- Uploaded documents start with zero rows in `shares` (private by default).
- Unauthorized requests and unknown UUIDs both return `HTTP 403` (`Access denied`) so attackers cannot probe whether a document ID exists, and every denied probe is recorded in `audit_log`.

**Proof:** `tests/security.test.js` — test *"G1, G2, G3, G4: enforces default privacy..."* asserts `403` for `Bob` on metadata, `/view`, `/download`, and random UUIDs.

---

## 2. Stale Links, Cached Files, and Slow Revocation (Guarantee G2)

**Threat:** After `Alice` revokes `Bob`'s access, `Bob` attempts to keep accessing the file using:
1. Direct API endpoints (`/api/documents/:id/view`, `/api/documents/:id/download`)
2. A previously issued share link (`/api/s/:token/view`, `/api/s/:token/download`)
3. Browser-cached copies of a previously viewed document.

**Mitigation:**
- `POST /api/documents/:id/revoke` runs an atomic SQLite transaction (`src/routes/documents.js`) that deletes the row in `shares` AND sets `revoked_at` on all active `share_links` for `(doc_id, user_id)`.
- Every `/api/s/:token/*` request verifies three conditions on the server:
  1. The hashed token exists and `revoked_at IS NULL`
  2. `link.user_id === req.user.id` (user-bound capability token; stolen links cannot be used by other accounts)
  3. Live `resolveDocumentAccess(db, req.user, link.doc_id)` still permits the requested action.
- `/view` and `/download` set `Cache-Control: no-store, no-cache, must-revalidate, private` and `Pragma: no-cache` to prevent proxy or browser caching.

**Proof:** `tests/security.test.js` asserts immediate `403` on `/documents/:id`, `/view`, `/download`, `/s/:token/view`, and `/s/:token/download` right after revocation, and verifies `Charlie` cannot use `Bob`'s share token.

---

## 3. View-Only Bypass & Permission Escalation (Guarantee G3)

**Threat:** A user granted `VIEW` permission tries to download the file by hitting `/api/documents/:id/download` directly, using a share link `/api/s/:token/download`, or sending `{ permission: "DOWNLOAD" }` to `/share`.

**Mitigation:**
- `resolveDocumentAccess()` sets `canDownload = false` and `canManage = false` whenever `share.permission === 'VIEW'`.
- `GET /api/documents/:id/download` and `GET /api/s/:token/download` explicitly check `policy.canDownload` and return `HTTP 403` + log `DOWNLOAD DENIED`.
- `POST /api/documents/:id/share` requires `policy.canManage === true` (`OWNER` or `ADMIN` only).

**Proof:** `tests/security.test.js` verifies `Bob` with `VIEW` gets `200` on `/view` and `/s/:token/view` while receiving `403` on `/download`, `/s/:token/download`, and self-share escalation.

---

## 4. Non-Owner Governance & Over-Privileged Admin (Guarantee G4)

**Threat:**
- A shared recipient (`Bob` with `DOWNLOAD`) tries to share the document with `Charlie`, revoke other recipients, delete the document, or read its audit trail.
- Alternatively, an `ADMIN` account tries to silently read confidential documents belonging to ordinary users.

**Mitigation:**
- `resolveDocumentAccess()` sets `canManage = false` and `canAudit = false` for both `VIEW` and `DOWNLOAD` recipients.
- Zero-trust separation of duties: `ADMIN` receives `canManage = true` and `canAudit = true`, but `canViewContent = false` and `canDownload = false` — Administrators can govern access and inspect the audit ledger without ever decrypting private user files.

**Proof:** `tests/security.test.js` confirms `Bob` gets `403` on `/share`, `/revoke`, `DELETE`, and `/audit`, and `Admin` gets `200` on `/audit` while receiving `403` on `/view` and `/download`.

---

## 5. Mass-Assignment Privilege Escalation on Registration

**Threat:** An attacker sends `POST /api/register` with `{"name":"Eve","email":"eve@evil.test","password":"Password123","role":"ADMIN"}` hoping to mint an Administrator account.

**Mitigation:** `src/routes/auth.js` ignores any `role` field in the request body and hardcodes `role: 'USER'` for all self-registered accounts.

**Proof:** `tests/security.test.js` sends `role: 'ADMIN'` in Alice's registration payload and asserts `res.json.role === 'USER'`.

---

## 6. Stored XSS via Uploaded Active Content (`.html` / `.svg`)

**Threat:** An attacker uploads a malicious `.html` or `.svg` containing `<script>fetch('/api/documents/...')</script>` and convinces a colleague or owner to open `/api/documents/:id/view` directly in a browser tab on the TrustVault origin.

**Mitigation:**
- `sendDocumentContent()` in `src/routes/documents.js` downgrades active markup MIME types (`text/html`, `image/svg+xml`, `application/xhtml+xml`, `application/xml`, `text/xml`) to `text/plain; charset=utf-8` on `/view`.
- `/view` also emits `Content-Security-Policy: sandbox; default-src 'none'; ...` and `X-Content-Type-Options: nosniff`.
- The UI renders previews inside `<iframe sandbox="" ...>` so scripts have no origin privileges and cannot read cookies or call `/api/*`.

**Proof:** `tests/security.test.js` (*"neutralizes active HTML/JSON uploads cleanly"*) uploads `../../evil.html` with `<script>`, verifies path traversal is stripped (`evil.html`), and verifies `/view` returns `text/plain` with `CSP: sandbox`.

---

## 7. Session Hijacking, Timing Oracles, CSRF, and Brute-Force Login

**Threat:**
- Stolen DB read exposes session tokens or passwords.
- Login timing differs between existing and non-existing emails.
- Cross-site `POST` request triggers state changes via victim's session cookie.
- Credential stuffing against `/api/login`.

**Mitigation:**
- Passwords hashed with `scrypt` (random 16-byte salt, `N=16384, r=8, p=1`) and compared via `crypto.timingSafeEqual`. Non-existent emails still run `verifyPassword` against a dummy scrypt hash to prevent timing user enumeration.
- Session tokens are 256-bit `crypto.randomBytes(32)` values; only their `SHA-256` digest is stored in SQLite `sessions`. Cookies are `HttpOnly; SameSite=Lax` (and `Secure` in HTTPS production).
- Logout deletes the session row from SQLite immediately.
- `csrfOriginCheck` (`src/middleware/security.js`) rejects cross-origin mutating `/api/*` requests when `Origin` mismatches `Host`.
- `createRateLimiter` throttles `/api/login` and `/api/register`.

**Proof:** `tests/security.test.js` verifies logged-out session cookies are rejected (`401`) and invalid logins fail cleanly.

---

## 8. Disk Compromise & Plaintext Leakage

**Threat:** Someone gains read access to the `data/vault/` storage directory on disk.

**Mitigation:**
- `encryptDocumentBytes()` (`src/crypto.js`) generates a fresh 256-bit `DEK` per document, encrypts the file with `AES-256-GCM` (`AAD = docId`), and wraps the `DEK` with `VAULT_MASTER_KEY` (`AES-256-GCM`, `AAD = docId`).
- Only `<docId>.enc` ciphertext is ever written to disk. Deleting a document removes the `.enc` file immediately.

**Proof:** `tests/security.test.js` reads the raw `.enc` file from disk and asserts the plaintext secret string is absent.

---

## 9. Audit Log Tampering, Gaps, and Deletion Loss (Guarantee G5)

**Threat:**
- An attacker or rogue admin calls `DELETE /api/audit` or `PUT /api/audit` via HTTP.
- Someone modifies or deletes rows directly inside SQLite.
- Concurrent requests race for `seq` or `prev_hash`, breaking the hash chain.
- Deleting a document cascades and erases its audit history.

**Mitigation:**
- HTTP `PUT`/`PATCH`/`DELETE` on `/api/audit` and `/api/documents/:id/audit` return `405 Method Not Allowed` and log `AUDIT_MUTATION_ATTEMPT`.
- SQLite triggers (`trg_audit_no_update`, `trg_audit_no_delete` in `001_initial.sql`) abort any `UPDATE` or `DELETE` on `audit_log`.
- `recordAudit()` (`src/audit.js`) uses `db.transaction(...).immediate()` to serialize `seq = last.seq + 1` and `prev_hash = last.entry_hash` without needing an `UPDATE`.
- `audit_log.doc_id` intentionally has no `ON DELETE CASCADE` foreign key, preserving full history after document deletion.
- `verifyAuditChain(db)` recomputes every `entry_hash` from genesis and reports the exact `seq` if out-of-band tampering occurs.

**Proof:** `tests/security.test.js` (*"G5: enforces append-only audit trail..."*) tests `405` HTTP rejections, post-delete audit persistence, SQLite trigger errors, and `verifyAuditChain()` detecting simulated out-of-band row modification at `seq = 2`.
