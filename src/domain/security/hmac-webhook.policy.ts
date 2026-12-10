import crypto from 'node:crypto';

/**
 * Signs an outbound or inbound webhook payload with HMAC-SHA256 using timestamp binding (FR-TEN-004, NFR-SEC-013).
 */
export function signWebhookPayload(payloadText: string, secret: string, timestampSec: number): string {
  const signedContent = `${timestampSec}.${payloadText}`;
  const digest = crypto.createHmac('sha256', secret).update(signedContent, 'utf8').digest('hex');
  return `t=${timestampSec},v1=${digest}`;
}

export function verifyWebhookSignature(input: {
  payloadText: string;
  secret: string;
  signatureHeader: string;
  nowSec?: number;
  maxToleranceSec?: number;
}): { valid: boolean; timestampSec?: number; reason?: string } {
  const parts = Object.fromEntries(
    input.signatureHeader
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((kv) => {
        const idx = kv.indexOf('=');
        return idx > 0 ? [kv.slice(0, idx), kv.slice(idx + 1)] : [kv, ''];
      }),
  );

  const tsStr = parts['t'];
  const sigHex = parts['v1'];
  if (!tsStr || !sigHex || !/^\d+$/.test(tsStr) || !/^[0-9a-fA-F]{64}$/.test(sigHex)) {
    return { valid: false, reason: 'Malformed webhook signature header.' };
  }

  const ts = Number.parseInt(tsStr, 10);
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const tolerance = input.maxToleranceSec ?? 300;
  if (Math.abs(nowSec - ts) > tolerance) {
    return { valid: false, reason: 'Webhook signature timestamp outside replay tolerance window.' };
  }

  const expectedHex = crypto
    .createHmac('sha256', input.secret)
    .update(`${ts}.${input.payloadText}`, 'utf8')
    .digest('hex');

  const a = Buffer.from(sigHex, 'hex');
  const b = Buffer.from(expectedHex, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'Invalid webhook HMAC signature.' };
  }

  return { valid: true, timestampSec: ts };
}
