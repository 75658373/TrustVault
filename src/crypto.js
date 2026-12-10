import crypto from 'node:crypto';

const SCRYPT_KEYLEN = 64;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };
export const GENESIS_HASH = '0'.repeat(64);

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN, SCRYPT_PARAMS).toString('hex');
  return `scrypt$${SCRYPT_PARAMS.N}$${SCRYPT_PARAMS.r}$${SCRYPT_PARAMS.p}$${salt}$${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;

  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  const salt = parts[4];
  const expectedHex = parts[5];

  if (!Number.isFinite(N) || !Number.isFinite(r) || !Number.isFinite(p) || !salt || !expectedHex) {
    return false;
  }

  const expected = Buffer.from(expectedHex, 'hex');
  const derived = crypto.scryptSync(password, salt, expected.length, { N, r, p });
  return crypto.timingSafeEqual(expected, derived);
}

export function generateOpaqueToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

/**
 * Envelope encryption for uploaded files:
 *  - Random 256-bit DEK per document
 *  - File encrypted with AES-256-GCM (AAD = docId)
 *  - DEK wrapped with server MASTER_KEY using AES-256-GCM (AAD = docId)
 */
export function encryptDocumentBytes(plaintextBuffer, docId, masterKey) {
  const dek = crypto.randomBytes(32);
  const fileIv = crypto.randomBytes(12);
  const aad = Buffer.from(docId, 'utf8');

  const fileCipher = crypto.createCipheriv('aes-256-gcm', dek, fileIv);
  fileCipher.setAAD(aad);
  const ciphertext = Buffer.concat([fileCipher.update(plaintextBuffer), fileCipher.final()]);
  const fileTag = fileCipher.getAuthTag();

  const dekIv = crypto.randomBytes(12);
  const dekCipher = crypto.createCipheriv('aes-256-gcm', masterKey, dekIv);
  dekCipher.setAAD(aad);
  const wrappedDek = Buffer.concat([dekCipher.update(dek), dekCipher.final()]);
  const dekTag = dekCipher.getAuthTag();

  dek.fill(0);

  return {
    ciphertext,
    sha256Plaintext: sha256Hex(plaintextBuffer),
    wrappedDek: wrappedDek.toString('base64'),
    dekIv: dekIv.toString('base64'),
    dekTag: dekTag.toString('base64'),
    fileIv: fileIv.toString('base64'),
    fileTag: fileTag.toString('base64'),
  };
}

export function decryptDocumentBytes(ciphertextBuffer, meta, docId, masterKey) {
  const aad = Buffer.from(docId, 'utf8');

  const dekDecipher = crypto.createDecipheriv(
    'aes-256-gcm',
    masterKey,
    Buffer.from(meta.dek_iv, 'base64')
  );
  dekDecipher.setAAD(aad);
  dekDecipher.setAuthTag(Buffer.from(meta.dek_tag, 'base64'));
  const dek = Buffer.concat([
    dekDecipher.update(Buffer.from(meta.wrapped_dek, 'base64')),
    dekDecipher.final(),
  ]);

  try {
    const fileDecipher = crypto.createDecipheriv(
      'aes-256-gcm',
      dek,
      Buffer.from(meta.file_iv, 'base64')
    );
    fileDecipher.setAAD(aad);
    fileDecipher.setAuthTag(Buffer.from(meta.file_tag, 'base64'));
    return Buffer.concat([fileDecipher.update(ciphertextBuffer), fileDecipher.final()]);
  } finally {
    dek.fill(0);
  }
}

export function computeAuditEntryHash({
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
}) {
  const canonical = JSON.stringify([
    seq,
    ts,
    actorId ?? '',
    actorEmail,
    action,
    docId ?? '',
    status,
    detail,
    ip ?? '',
    prevHash,
  ]);
  return sha256Hex(canonical);
}
