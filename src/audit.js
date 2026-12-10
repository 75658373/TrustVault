import { computeAuditEntryHash, GENESIS_HASH } from './crypto.js';

/**
 * Append a single tamper-evident, hash-chained entry to audit_log.
 * Uses SQLite IMMEDIATE transaction to serialize seq assignment and prev_hash linking
 * without ever issuing an UPDATE on audit_log.
 */
export function recordAudit(db, {
  actorId = null,
  actorEmail = 'anonymous',
  action,
  docId = null,
  status = 'ALLOWED',
  detail = '',
  ip = null,
}) {
  const writeEntry = db.transaction(() => {
    const last = db
      .prepare('SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1')
      .get();

    const seq = last ? last.seq + 1 : 1;
    const prevHash = last ? last.entry_hash : GENESIS_HASH;
    const ts = new Date().toISOString();

    const entryHash = computeAuditEntryHash({
      seq,
      ts,
      actorId,
      actorEmail,
      action,
      docId,
      status,
      detail,
      ip,
      prevHash,
    });

    db.prepare(`
      INSERT INTO audit_log (seq, ts, actor_id, actor_email, action, doc_id, status, detail, ip, prev_hash, entry_hash)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(seq, ts, actorId, actorEmail, action, docId, status, detail, ip, prevHash, entryHash);

    return { seq, ts, prevHash, entryHash };
  });

  return writeEntry.immediate();
}

/**
 * Walk every row in audit_log in sequence order and verify cryptographic hash linkage.
 */
export function verifyAuditChain(db) {
  const rows = db
    .prepare(
      'SELECT seq, ts, actor_id, actor_email, action, doc_id, status, detail, ip, prev_hash, entry_hash FROM audit_log ORDER BY seq ASC'
    )
    .all();

  let expectedPrev = GENESIS_HASH;
  let expectedSeq = 1;

  for (const row of rows) {
    if (row.seq !== expectedSeq) {
      return {
        valid: false,
        count: rows.length,
        head: rows.length ? rows[rows.length - 1].entry_hash : null,
        brokenAt: expectedSeq,
        reason: `Sequence gap detected before seq ${row.seq}`,
      };
    }

    if (row.prev_hash !== expectedPrev) {
      return {
        valid: false,
        count: rows.length,
        head: rows.length ? rows[rows.length - 1].entry_hash : null,
        brokenAt: row.seq,
        reason: `prev_hash mismatch at seq ${row.seq}`,
      };
    }

    const recomputed = computeAuditEntryHash({
      seq: row.seq,
      ts: row.ts,
      actorId: row.actor_id,
      actorEmail: row.actor_email,
      action: row.action,
      docId: row.doc_id,
      status: row.status,
      detail: row.detail,
      ip: row.ip,
      prevHash: row.prev_hash,
    });

    if (recomputed !== row.entry_hash) {
      return {
        valid: false,
        count: rows.length,
        head: rows.length ? rows[rows.length - 1].entry_hash : null,
        brokenAt: row.seq,
        reason: `entry_hash tampered at seq ${row.seq}`,
      };
    }

    expectedPrev = row.entry_hash;
    expectedSeq += 1;
  }

  return {
    valid: true,
    count: rows.length,
    head: rows.length ? rows[rows.length - 1].entry_hash : null,
    brokenAt: null,
    reason: null,
  };
}
