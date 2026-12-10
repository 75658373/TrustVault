/**
 * Centralized server-side authorization policy engine (G1, G2, G3, G4).
 * Every document access, share, revoke, delete, and audit read resolves here.
 */

export function resolveDocumentAccess(db, user, docId) {
  if (!user || !docId) {
    return {
      exists: false,
      doc: null,
      access: 'NONE',
      canViewContent: false,
      canDownload: false,
      canManage: false,
      canAudit: false,
    };
  }

  const doc = db
    .prepare(
      `SELECT d.*, u.email AS owner_email, u.name AS owner_name
       FROM documents d
       JOIN users u ON u.id = d.owner_id
       WHERE d.id = ?`
    )
    .get(docId);

  if (!doc) {
    return {
      exists: false,
      doc: null,
      access: 'NONE',
      canViewContent: false,
      canDownload: false,
      canManage: false,
      canAudit: false,
    };
  }

  if (doc.owner_id === user.id) {
    return {
      exists: true,
      doc,
      access: 'OWNER',
      canViewContent: true,
      canDownload: true,
      canManage: true,
      canAudit: true,
    };
  }

  // Zero-trust governance: Admins can manage/audit documents but cannot open private file contents.
  if (user.role === 'ADMIN') {
    return {
      exists: true,
      doc,
      access: 'ADMIN',
      canViewContent: false,
      canDownload: false,
      canManage: true,
      canAudit: true,
    };
  }

  const share = db
    .prepare('SELECT permission FROM shares WHERE doc_id = ? AND user_id = ?')
    .get(docId, user.id);

  if (!share) {
    return {
      exists: true,
      doc,
      access: 'NONE',
      canViewContent: false,
      canDownload: false,
      canManage: false,
      canAudit: false,
    };
  }

  if (share.permission === 'DOWNLOAD') {
    return {
      exists: true,
      doc,
      access: 'DOWNLOAD',
      canViewContent: true,
      canDownload: true,
      canManage: false,
      canAudit: false,
    };
  }

  return {
    exists: true,
    doc,
    access: 'VIEW',
    canViewContent: true,
    canDownload: false,
    canManage: false,
    canAudit: false,
  };
}
