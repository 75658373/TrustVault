import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { recordAudit } from '../audit.js';
import {
  decryptDocumentBytes,
  encryptDocumentBytes,
  generateOpaqueToken,
  sha256Hex,
} from '../crypto.js';
import { getClientIp, requireAuth } from '../middleware/auth.js';
import { resolveDocumentAccess } from '../policy.js';

const VALID_CLASSIFICATIONS = new Set(['INTERNAL', 'CONFIDENTIAL', 'RESTRICTED']);
const ACTIVE_MARKUP_MIMES = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'application/xml',
  'text/xml',
]);

function sanitizeFilename(rawName) {
  let decoded = String(rawName || 'untitled.bin');
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    // Keep original if malformed URI encoding
  }
  const base = path.basename(decoded).replace(/[\x00-\x1f\x7f"\\]/g, '_').trim();
  return (base || 'untitled.bin').slice(0, 180);
}

function normalizeMime(rawMime) {
  const clean = String(rawMime || 'application/octet-stream')
    .split(';')[0]
    .trim()
    .toLowerCase();
  return clean || 'application/octet-stream';
}

function readDecryptedDocument(doc, config) {
  const filePath = path.join(config.storageDir, doc.storage_key);
  const ciphertext = fs.readFileSync(filePath);
  return decryptDocumentBytes(ciphertext, doc, doc.id, config.masterKey);
}

function sendDocumentContent(res, doc, plaintext, mode) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  const safeName = doc.original_name.replace(/"/g, "'");

  if (mode === 'download') {
    res.setHeader('Content-Type', doc.mime_type);
    res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
    return res.send(plaintext);
  }

  // Hardened inline view: prevent active HTML/SVG/XML script execution on TrustVault origin.
  const servedMime = ACTIVE_MARKUP_MIMES.has(doc.mime_type)
    ? 'text/plain; charset=utf-8'
    : doc.mime_type;

  res.setHeader(
    'Content-Security-Policy',
    "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data: blob:;"
  );
  res.setHeader('Content-Type', servedMime);
  res.setHeader('Content-Disposition', `inline; filename="${safeName}"`);
  return res.send(plaintext);
}

export function createDocumentsRouter(db, config) {
  const router = express.Router();

  router.get('/documents', requireAuth, (req, res) => {
    const owned = db
      .prepare(
        `SELECT d.id, d.title, d.classification, d.original_name AS name, d.mime_type AS mime,
                d.size_bytes AS size, d.sha256_plaintext AS sha256, d.created_at,
                (SELECT COUNT(*) FROM shares s WHERE s.doc_id = d.id) AS share_count
         FROM documents d
         WHERE d.owner_id = ?
         ORDER BY d.created_at DESC`
      )
      .all(req.user.id);

    const shared = db
      .prepare(
        `SELECT d.id, d.title, d.classification, d.original_name AS name, d.mime_type AS mime,
                d.size_bytes AS size, d.sha256_plaintext AS sha256, d.created_at,
                s.permission, u.email AS owner, u.name AS owner_name
         FROM shares s
         JOIN documents d ON d.id = s.doc_id
         JOIN users u ON u.id = d.owner_id
         WHERE s.user_id = ?
         ORDER BY s.updated_at DESC`
      )
      .all(req.user.id);

    res.json({ owned, shared });
  });

  router.post(
    '/documents',
    requireAuth,
    express.raw({ type: '*/*', limit: config.maxFileBytes }),
    (req, res) => {
      const ip = getClientIp(req);
      const body = req.body;

      if (!Buffer.isBuffer(body) || body.length === 0) {
        return res.status(400).json({ error: 'Non-empty file payload is required.' });
      }
      if (body.length > config.maxFileBytes) {
        return res.status(413).json({ error: `File exceeds ${config.maxFileBytes} byte limit.` });
      }

      const originalName = sanitizeFilename(req.headers['x-filename']);
      const rawTitle = req.headers['x-title']
        ? sanitizeFilename(req.headers['x-title'])
        : originalName;
      const classificationRaw = String(req.headers['x-classification'] || 'CONFIDENTIAL')
        .trim()
        .toUpperCase();
      const classification = VALID_CLASSIFICATIONS.has(classificationRaw)
        ? classificationRaw
        : 'CONFIDENTIAL';
      const mimeType = normalizeMime(req.headers['content-type']);

      const docId = crypto.randomUUID();
      const storageKey = `${docId}.enc`;
      const encrypted = encryptDocumentBytes(body, docId, config.masterKey);
      const createdAt = new Date().toISOString();

      const filePath = path.join(config.storageDir, storageKey);
      fs.writeFileSync(filePath, encrypted.ciphertext);

      try {
        const insertDoc = db.transaction(() => {
          db.prepare(`
            INSERT INTO documents (
              id, owner_id, title, classification, original_name, mime_type, size_bytes,
              sha256_plaintext, storage_key, wrapped_dek, dek_iv, dek_tag, file_iv, file_tag, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run(
            docId,
            req.user.id,
            rawTitle,
            classification,
            originalName,
            mimeType,
            body.length,
            encrypted.sha256Plaintext,
            storageKey,
            encrypted.wrappedDek,
            encrypted.dekIv,
            encrypted.dekTag,
            encrypted.fileIv,
            encrypted.fileTag,
            createdAt
          );
        });
        insertDoc();
      } catch (err) {
        fs.rmSync(filePath, { force: true });
        throw err;
      }

      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'UPLOAD',
        docId,
        status: 'ALLOWED',
        detail: `Encrypted & stored ${originalName} (${body.length} bytes, ${classification})`,
        ip,
      });

      return res.status(201).json({
        id: docId,
        title: rawTitle,
        classification,
        name: originalName,
        mime: mimeType,
        size: body.length,
        sha256: encrypted.sha256Plaintext,
        created_at: createdAt,
      });
    }
  );

  router.get('/documents/:id', requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const policy = resolveDocumentAccess(db, req.user, req.params.id);

    if (policy.access === 'NONE') {
      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'DOCUMENT_META',
        docId: req.params.id,
        status: 'DENIED',
        detail: 'Unauthorized document metadata access blocked',
        ip,
      });
      return res.status(403).json({ error: 'Access denied' });
    }

    const { doc, access, canManage } = policy;
    let shares = [];
    if (canManage) {
      shares = db
        .prepare(
          `SELECT s.user_id, u.email, u.name, s.permission, s.created_at, s.updated_at,
                  (SELECT COUNT(*) FROM share_links sl
                   WHERE sl.doc_id = s.doc_id AND sl.user_id = s.user_id AND sl.revoked_at IS NULL) AS active_links
           FROM shares s
           JOIN users u ON u.id = s.user_id
           WHERE s.doc_id = ?
           ORDER BY u.email ASC`
        )
        .all(doc.id);
    }

    return res.json({
      id: doc.id,
      title: doc.title,
      classification: doc.classification,
      name: doc.original_name,
      mime: doc.mime_type,
      size: doc.size_bytes,
      sha256: doc.sha256_plaintext,
      owner: doc.owner_email,
      owner_name: doc.owner_name,
      created_at: doc.created_at,
      access,
      manage: canManage,
      shares,
    });
  });

  router.get('/documents/:id/view', requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const policy = resolveDocumentAccess(db, req.user, req.params.id);

    if (!policy.canViewContent) {
      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'VIEW',
        docId: req.params.id,
        status: 'DENIED',
        detail: `View refused (access=${policy.access})`,
        ip,
      });
      return res.status(403).json({ error: 'Access denied' });
    }

    const plaintext = readDecryptedDocument(policy.doc, config);
    recordAudit(db, {
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'VIEW',
      docId: policy.doc.id,
      status: 'ALLOWED',
      detail: `Inline view decrypted (${policy.access})`,
      ip,
    });

    return sendDocumentContent(res, policy.doc, plaintext, 'view');
  });

  router.get('/documents/:id/download', requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const policy = resolveDocumentAccess(db, req.user, req.params.id);

    if (!policy.canDownload) {
      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'DOWNLOAD',
        docId: req.params.id,
        status: 'DENIED',
        detail: `Download refused (access=${policy.access})`,
        ip,
      });
      return res.status(403).json({
        error:
          policy.access === 'VIEW'
            ? 'Download forbidden: you only have VIEW permission on this document.'
            : 'Access denied',
      });
    }

    const plaintext = readDecryptedDocument(policy.doc, config);
    recordAudit(db, {
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'DOWNLOAD',
      docId: policy.doc.id,
      status: 'ALLOWED',
      detail: `File downloaded (${policy.access})`,
      ip,
    });

    return sendDocumentContent(res, policy.doc, plaintext, 'download');
  });

  router.post('/documents/:id/share', requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const policy = resolveDocumentAccess(db, req.user, req.params.id);

    if (!policy.canManage) {
      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'SHARE_GRANT',
        docId: req.params.id,
        status: 'DENIED',
        detail: `Only owner/admin can share (access=${policy.access})`,
        ip,
      });
      return res.status(403).json({ error: 'Only the document owner or an admin can share this document.' });
    }

    const targetEmail = String(req.body?.email || '').trim().toLowerCase();
    const permission = String(req.body?.permission || '').trim().toUpperCase();

    if (!targetEmail) {
      return res.status(400).json({ error: 'Recipient email is required.' });
    }
    if (permission !== 'VIEW' && permission !== 'DOWNLOAD') {
      return res.status(400).json({ error: 'Permission must be VIEW or DOWNLOAD.' });
    }

    const targetUser = db
      .prepare('SELECT id, name, email FROM users WHERE email = ?')
      .get(targetEmail);

    if (!targetUser) {
      return res.status(404).json({ error: 'No registered user found with that email.' });
    }
    if (targetUser.id === policy.doc.owner_id) {
      return res.status(400).json({ error: 'Cannot share a document with its own owner.' });
    }

    const now = new Date().toISOString();
    const rawLinkToken = generateOpaqueToken(24);
    const linkTokenHash = sha256Hex(rawLinkToken);

    const grantTx = db.transaction(() => {
      db.prepare(`
        INSERT INTO shares (id, doc_id, user_id, permission, granted_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(doc_id, user_id) DO UPDATE SET
          permission = excluded.permission,
          granted_by = excluded.granted_by,
          updated_at = excluded.updated_at
      `).run(
        crypto.randomUUID(),
        policy.doc.id,
        targetUser.id,
        permission,
        req.user.id,
        now,
        now
      );

      db.prepare(
        'UPDATE share_links SET revoked_at = ? WHERE doc_id = ? AND user_id = ? AND revoked_at IS NULL'
      ).run(now, policy.doc.id, targetUser.id);

      db.prepare(`
        INSERT INTO share_links (id, token_hash, doc_id, user_id, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(crypto.randomUUID(), linkTokenHash, policy.doc.id, targetUser.id, req.user.id, now);
    });
    grantTx();

    recordAudit(db, {
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'SHARE_GRANT',
      docId: policy.doc.id,
      status: 'ALLOWED',
      detail: `Granted ${permission} to ${targetUser.email}`,
      ip,
    });

    return res.json({
      ok: true,
      share: {
        user_id: targetUser.id,
        email: targetUser.email,
        name: targetUser.name,
        permission,
      },
      shareToken: rawLinkToken,
      links: {
        view: `/api/s/${rawLinkToken}/view`,
        download: `/api/s/${rawLinkToken}/download`,
      },
    });
  });

  router.post('/documents/:id/revoke', requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const policy = resolveDocumentAccess(db, req.user, req.params.id);

    if (!policy.canManage) {
      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'SHARE_REVOKE',
        docId: req.params.id,
        status: 'DENIED',
        detail: `Only owner/admin can revoke access (access=${policy.access})`,
        ip,
      });
      return res.status(403).json({ error: 'Only the document owner or an admin can revoke access.' });
    }

    const userId = req.body?.userId ? String(req.body.userId) : null;
    const email = req.body?.email ? String(req.body.email).trim().toLowerCase() : null;

    let target = null;
    if (userId) {
      target = db.prepare('SELECT id, email FROM users WHERE id = ?').get(userId);
    } else if (email) {
      target = db.prepare('SELECT id, email FROM users WHERE email = ?').get(email);
    } else {
      return res.status(400).json({ error: 'userId or email is required.' });
    }

    if (!target) {
      return res.status(404).json({ error: 'Target user not found.' });
    }

    const now = new Date().toISOString();
    let changes = 0;

    const revokeTx = db.transaction(() => {
      const del = db
        .prepare('DELETE FROM shares WHERE doc_id = ? AND user_id = ?')
        .run(policy.doc.id, target.id);
      changes = del.changes;

      db.prepare(
        'UPDATE share_links SET revoked_at = ? WHERE doc_id = ? AND user_id = ? AND revoked_at IS NULL'
      ).run(now, policy.doc.id, target.id);
    });
    revokeTx();

    recordAudit(db, {
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'SHARE_REVOKE',
      docId: policy.doc.id,
      status: 'ALLOWED',
      detail: `Revoked access and share links for ${target.email}`,
      ip,
    });

    return res.json({ ok: true, revoked: changes > 0 });
  });

  router.delete('/documents/:id', requireAuth, (req, res) => {
    const ip = getClientIp(req);
    const policy = resolveDocumentAccess(db, req.user, req.params.id);

    if (!policy.canManage) {
      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: 'DELETE',
        docId: req.params.id,
        status: 'DENIED',
        detail: `Only owner/admin can delete (access=${policy.access})`,
        ip,
      });
      return res.status(403).json({ error: 'Only the document owner or an admin can delete this document.' });
    }

    const storageKey = policy.doc.storage_key;
    const docName = policy.doc.original_name;

    db.prepare('DELETE FROM documents WHERE id = ?').run(policy.doc.id);
    fs.rmSync(path.join(config.storageDir, storageKey), { force: true });

    recordAudit(db, {
      actorId: req.user.id,
      actorEmail: req.user.email,
      action: 'DELETE',
      docId: policy.doc.id,
      status: 'ALLOWED',
      detail: `Deleted document ${docName} and wiped encrypted blob`,
      ip,
    });

    return res.json({ ok: true });
  });

  // User-bound capability share links (verifies BOTH link revocation AND live share permission!)
  function handleShareLink(mode) {
    return (req, res) => {
      const ip = getClientIp(req);
      const tokenHash = sha256Hex(String(req.params.token || ''));
      const link = db
        .prepare('SELECT id, doc_id, user_id, revoked_at FROM share_links WHERE token_hash = ?')
        .get(tokenHash);

      if (!link || link.revoked_at !== null || link.user_id !== req.user.id) {
        recordAudit(db, {
          actorId: req.user.id,
          actorEmail: req.user.email,
          action: mode === 'download' ? 'SHARE_LINK_DOWNLOAD' : 'SHARE_LINK_VIEW',
          docId: link ? link.doc_id : null,
          status: 'DENIED',
          detail: !link
            ? 'Unknown share link token rejected'
            : link.revoked_at !== null
              ? 'Revoked share link rejected'
              : 'Share link bound to a different user',
          ip,
        });
        return res.status(403).json({ error: 'Share link is invalid or has been revoked.' });
      }

      const policy = resolveDocumentAccess(db, req.user, link.doc_id);
      const permitted = mode === 'download' ? policy.canDownload : policy.canViewContent;

      if (!permitted) {
        recordAudit(db, {
          actorId: req.user.id,
          actorEmail: req.user.email,
          action: mode === 'download' ? 'SHARE_LINK_DOWNLOAD' : 'SHARE_LINK_VIEW',
          docId: link.doc_id,
          status: 'DENIED',
          detail: `Share link denied by live policy (access=${policy.access})`,
          ip,
        });
        return res.status(403).json({
          error:
            policy.access === 'VIEW' && mode === 'download'
              ? 'Download forbidden: share permission is VIEW only.'
              : 'Share link is invalid or has been revoked.',
        });
      }

      const plaintext = readDecryptedDocument(policy.doc, config);
      recordAudit(db, {
        actorId: req.user.id,
        actorEmail: req.user.email,
        action: mode === 'download' ? 'SHARE_LINK_DOWNLOAD' : 'SHARE_LINK_VIEW',
        docId: policy.doc.id,
        status: 'ALLOWED',
        detail: `Accessed via user-bound share link (${policy.access})`,
        ip,
      });

      return sendDocumentContent(res, policy.doc, plaintext, mode);
    };
  }

  router.get('/s/:token/view', requireAuth, handleShareLink('view'));
  router.get('/s/:token/download', requireAuth, handleShareLink('download'));

  return router;
}
