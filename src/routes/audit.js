import express from 'express';
import { recordAudit, verifyAuditChain } from '../audit.js';
import { getClientIp, requireAuth } from '../middleware/auth.js';
import { resolveDocumentAccess } from '../policy.js';

export function createAuditRouter(db) {
  const router = express.Router();

  // Per-document audit trail: OWNER or ADMIN only.
  router.get('/documents/:id/audit', requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const policy = resolveDocumentAccess(db, req.user, req.params.id);

    if (!policy.canAudit) {
      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'AUDIT_READ',
        docId: req.params.id,
        status: 'DENIED',
        detail: `Audit trail access denied (access=${policy.access})`,
        ip,
      });
      return res.status(403).json({ error: 'Only the document owner or an admin can view this audit trail.' });
    }

    const rows = db
      .prepare(
        `SELECT seq, ts, actor_id, actor_email AS actor, action, doc_id, status, detail, ip, prev_hash, entry_hash
         FROM audit_log
         WHERE doc_id = ?
         ORDER BY seq DESC`
      )
      .all(req.params.id);

    return res.json(rows);
  });

  // System / Owner audit ledger view:
  // - ADMIN sees full ledger + full chain verification
  // - USER sees ledger scoped to documents they uploaded/own + their own account events
  router.get('/audit', requireAuth, (req, res) => {
    const chain = verifyAuditChain(db);

    if (req.user.role === 'ADMIN') {
      const rows = db
        .prepare(
          `SELECT seq, ts, actor_id, actor_email AS actor, action, doc_id, status, detail, ip, prev_hash, entry_hash
           FROM audit_log
           ORDER BY seq DESC
           LIMIT 500`
        )
        .all();

      return res.json({ scope: 'ADMIN', chain, rows });
    }

    const rows = db
      .prepare(
        `SELECT seq, ts, actor_id, actor_email AS actor, action, doc_id, status, detail, ip, prev_hash, entry_hash
         FROM audit_log
         WHERE doc_id IN (
           SELECT id FROM documents WHERE owner_id = ?
           UNION
           SELECT doc_id FROM audit_log WHERE actor_id = ? AND action = 'UPLOAD' AND status = 'ALLOWED' AND doc_id IS NOT NULL
         )
         OR (actor_id = ? AND doc_id IS NULL)
         ORDER BY seq DESC
         LIMIT 500`
      )
      .all(req.user.id, req.user.id, req.user.id);

    return res.json({ scope: 'OWNER', chain, rows });
  });

  // Explicitly refuse any mutation attempts on the append-only audit log.
  const rejectMutation = (req, res) => {
    recordAudit(db, {
      actorId: req.user ? req.user.id : null,
      actorEmail: req.user ? req.user.email : 'anonymous',
      action: 'AUDIT_MUTATION_ATTEMPT',
      docId: req.params.id || null,
      status: 'DENIED',
      detail: `Rejected ${req.method} ${req.originalUrl}`,
      ip: getClientIp(req),
    });
    return res.status(405).json({ error: 'Audit ledger is strictly append-only and cannot be modified or deleted.' });
  };

  router.put('/audit', rejectMutation);
  router.patch('/audit', rejectMutation);
  router.delete('/audit', rejectMutation);
  router.put('/documents/:id/audit', rejectMutation);
  router.patch('/documents/:id/audit', rejectMutation);
  router.delete('/documents/:id/audit', rejectMutation);

  return router;
}
