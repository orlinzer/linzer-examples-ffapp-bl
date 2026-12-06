import crypto from 'node:crypto';

/** Pure cryptographic helpers for pseudonymized actors & tamper-evident SHA-256 audit log chains (FR-TEN-002). */

export const GENESIS_AUDIT_HASH = '0'.repeat(64);

export function computeActorHash(userId: string, hmacSecret: string): string {
  return crypto.createHmac('sha256', hmacSecret).update(userId).digest('hex');
}

export function computeAuditRowHash(input: {
  prevHash: string;
  id: string;
  createdAtIso: string;
  tenantId: string | null;
  actorHash: string;
  action: string;
  targetType: string;
  targetId: string;
}): string {
  const canonical = [
    input.prevHash,
    input.id,
    input.createdAtIso,
    input.tenantId ?? '',
    input.actorHash,
    input.action,
    input.targetType,
    input.targetId,
  ].join('|');
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export interface VerifiableAuditRow {
  id: string;
  createdAtIso: string;
  tenantId: string | null;
  actorHash: string;
  action: string;
  targetType: string;
  targetId: string;
  prevHash: string;
  rowHash: string;
}

export function verifyAuditHashChain(rows: VerifiableAuditRow[]): {
  valid: boolean;
  checkedRows: number;
  brokenAtId: string | null;
} {
  for (let i = 0; i < rows.length; i += 1) {
    const row = rows[i]!;
    if (i === 0 && row.prevHash !== GENESIS_AUDIT_HASH) {
      return { valid: false, checkedRows: i + 1, brokenAtId: row.id };
    }
    if (i > 0 && row.prevHash !== rows[i - 1]!.rowHash) {
      return { valid: false, checkedRows: i + 1, brokenAtId: row.id };
    }
    const expected = computeAuditRowHash(row);
    if (row.rowHash !== expected) {
      return { valid: false, checkedRows: i + 1, brokenAtId: row.id };
    }
  }
  return { valid: true, checkedRows: rows.length, brokenAtId: null };
}
