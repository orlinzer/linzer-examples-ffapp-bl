import crypto from 'node:crypto';

/**
 * Envelope AES-256-GCM encryption for sensitive database columns (TOTP secrets, DES-DAT-007).
 * Format: v1:<ivHex>:<tagHex>:<cipherHex>
 */
export function encryptColumn(plaintext: string, keyHex: string): string {
  const key = Buffer.from(keyHex, 'hex');
  if (key.length !== 32) {
    throw new Error('APP_ENCRYPTION_KEY_V1 must be 64 hex chars (32 bytes).');
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptColumn(envelope: string, keyHex: string): string {
  const parts = envelope.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Unsupported ciphertext envelope version.');
  }
  const [, ivHex, tagHex, cipherHex] = parts as [string, string, string, string];
  const key = Buffer.from(keyHex, 'hex');
  if (key.length !== 32) {
    throw new Error('APP_ENCRYPTION_KEY_V1 must be 64 hex chars (32 bytes).');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(cipherHex, 'hex')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}
