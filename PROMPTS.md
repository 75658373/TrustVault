# Engineering & AI Review Log (`PROMPTS.md`)

This log documents specific design pitfalls, subtle bugs caught during implementation, and architectural decisions made while building **TrustVault** with AI assistance.

---

### 1. Catching `express.json()` Consuming `.json` File Uploads

- **What went wrong in the initial design:** Express apps commonly mount `app.use(express.json())` globally and use `express.raw({ type: '*/*' })` on the binary upload route `POST /api/documents`. When a user uploads a `.json` document (`Content-Type: application/json`), the global `express.json()` middleware consumes the request stream *first*, replacing `req.body` with a parsed JavaScript object instead of a `Buffer`—causing valid `.json` uploads to fail with `400 Non-empty file payload is required`.
- **What we did:** In `src/app.js`, wrapped `express.json({ limit: '64kb' })` in a guard that skips JSON parsing whenever `req.path === '/api/documents' && req.method === 'POST'`. Added a dedicated `.json` upload/download test case in `tests/security.test.js`.

---

### 2. Hash-Chaining `audit_log` Without Violating Append-Only SQLite Triggers

- **What went wrong in the initial design:** Computing a hash chain that includes the monotonic `seq` number normally tempts an implementation to `INSERT` the row, read `lastInsertRowid`, and then `UPDATE audit_log SET entry_hash = ?`. However, our database-level immutability trigger (`trg_audit_no_update`) strictly forbids `UPDATE` on `audit_log`.
- **What we did:** In `src/audit.js`, `recordAudit()` runs inside `db.transaction(...).immediate()`, which acquires SQLite's write lock upfront. It reads `MAX(seq)` and the previous `entry_hash`, computes `seq = last.seq + 1` and `entry_hash` in memory, and performs a single `INSERT`—avoiding `UPDATE` completely and preventing concurrent request race conditions on `prev_hash`.

---

### 3. Preserving Audit Logs After Document Deletion

- **What went wrong in the initial design:** Adding `REFERENCES documents(id) ON DELETE CASCADE` to `audit_log.doc_id` looks clean in a normalized schema, but violates Guarantee **G5**: deleting a document would erase its upload, share, view, and revoke history (and trigger `trg_audit_no_delete` failures during `DELETE /api/documents/:id`).
- **What we did:** Removed the foreign key constraint on `audit_log.doc_id` in `src/db/migrations/001_initial.sql`. Updated `GET /api/audit` for `OWNER` scope so it includes documents where the user has a recorded `UPLOAD` (`ALLOWED`) event, ensuring owners can still audit deleted documents' histories.

---

### 4. Making Share Links Respect Both Immediate Revocation (G2) and User Identity (G1)

- **What went wrong in naive token designs:** Bearer share links (`/s/:token`) are often implemented as unauthenticated capability URLs, or only checked against a `share_links` table without re-evaluating live `shares` permissions. That creates two risks: leaked URLs grant anonymous access, and permission downgrades (`DOWNLOAD -> VIEW`) aren't reflected in old tokens.
- **What we did:** Share links in TrustVault are **user-bound capability tokens** (`/api/s/:token/view` and `/api/s/:token/download`):
  1. Callers must be authenticated (`requireAuth`) and match `link.user_id === req.user.id`.
  2. The server checks `link.revoked_at IS NULL` AND calls `resolveDocumentAccess(db, req.user, link.doc_id)` live on every request.
  3. `POST /api/documents/:id/revoke` deletes `shares` and sets `revoked_at` on `share_links` inside one SQLite transaction.

---

### 5. Preventing Stored XSS When Viewing Uploaded `.html` / `.svg` Files

- **What went wrong in naive inline previews:** Serving an uploaded `.html` or `.svg` file with its original `Content-Type` on `/api/documents/:id/view` allows an attacker to open the URL directly in a browser tab (outside `<iframe sandbox>`) and execute JavaScript under the TrustVault origin.
- **What we did:** `sendDocumentContent()` in `src/routes/documents.js` downgrades active markup MIME types (`text/html`, `image/svg+xml`, `application/xhtml+xml`, `application/xml`, `text/xml`) to `text/plain; charset=utf-8` on `/view`, sets `Content-Security-Policy: sandbox; default-src 'none'; ...`, and sets `X-Content-Type-Options: nosniff`.

---

### 6. Fixing Async `render()` Race Conditions in the Vanilla SPA

- **What went wrong in the initial frontend pattern:** Calling `go('/doc/' + id)` (which triggers a `hashchange` event) alongside an explicit `render()` caused two concurrent async `render()` executions to race and append duplicate DOM trees into `#app`.
- **What we did:** Added a monotonic `renderGeneration` counter in `public/app.js` and replaced `app.append(...)` with `app.replaceChildren(view)` guarded by `if (gen !== renderGeneration) return;`.

---

### 7. Zero-Trust Separation of Duties for `ADMIN`

- **Design refinement:** Granting `ADMIN` unrestricted `/view` and `/download` access to every user's encrypted documents creates an insider-threat privacy risk. Following the principle of least privilege, `resolveDocumentAccess()` gives `ADMIN` governance (`canManage`, `canAudit`) while setting `canViewContent = false` and `canDownload = false` for documents they do not own.

---

### 8. Eliminating Native C++ SQLite Build Failures on Node 24 (`node:sqlite`)

- **What went wrong initially:** Using `better-sqlite3` on Windows with Node.js v24.12.0 introduces native addon (`node-gyp`) resolution/compilation friction when Visual Studio C++ build tools or matching prebuilds are missing.
- **What we did:** Replaced `better-sqlite3` in `src/db/database.js` with Node's built-in `node:sqlite` (`DatabaseSync`) wrapped with lightweight `db.pragma()` and `db.transaction()` (`.immediate()` / `.deferred()` / `.exclusive()`) helpers, leaving `express` as the sole npm dependency.
