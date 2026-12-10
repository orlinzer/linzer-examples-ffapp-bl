import crypto from 'node:crypto';

function parseHhMm(value: string | null | undefined): number | null {
  if (!value || !/^\d{2}:\d{2}$/.test(value)) return null;
  const [hStr, mStr] = value.split(':');
  const h = Number.parseInt(hStr!, 10);
  const m = Number.parseInt(mStr!, 10);
  if (h > 23 || m > 59) return null;
  return h * 60 + m;
}

/**
 * Determines if local minute falls inside [quietStart, quietEnd), handling overnight wraparound (FR-NOTF-003).
 */
export function isWithinQuietHours(input: {
  minuteOfDayUtc: number;
  quietStart: string | null;
  quietEnd: string | null;
}): boolean {
  const start = parseHhMm(input.quietStart);
  const end = parseHhMm(input.quietEnd);
  if (start === null || end === null || start === end) return false;
  const now = ((input.minuteOfDayUtc % 1440) + 1440) % 1440;
  if (start < end) {
    return now >= start && now < end;
  }
  return now >= start || now < end;
}

export function selectDeliveryChannels(input: {
  category: 'security' | 'workspace' | 'transactional' | 'marketing' | 'system';
  inQuietHours: boolean;
  marketingUnsubscribed: boolean;
  channelRules: { push: boolean; email: boolean; in_app: boolean; sms_fallback: boolean };
  emailSuppressed: boolean;
}): { push: boolean; email: boolean; in_app: boolean; sms_fallback: boolean } {
  if (input.category === 'marketing' && input.marketingUnsubscribed) {
    return { push: false, email: false, in_app: false, sms_fallback: false };
  }
  if (input.category === 'security') {
    return {
      push: input.channelRules.push,
      email: !input.emailSuppressed,
      in_app: true,
      sms_fallback: input.emailSuppressed && input.channelRules.sms_fallback,
    };
  }
  const emailAllowed = !input.emailSuppressed && input.channelRules.email;
  return {
    push: !input.inQuietHours && input.channelRules.push,
    email: !input.inQuietHours && emailAllowed,
    in_app: input.channelRules.in_app,
    sms_fallback: !input.inQuietHours && !emailAllowed && input.channelRules.sms_fallback,
  };
}

/** Creates an HMAC-signed stateless RFC 8058 one-click unsubscribe token. */
export function createUnsubscribeToken(userId: string, secret: string): string {
  const payload = Buffer.from(userId, 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('base64url');
  return `${payload}.${sig}`;
}

export function verifyUnsubscribeToken(token: string, secret: string): string | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  if (!payload || !sig) return null;
  const expected = crypto.createHmac('sha256', secret).update(payload, 'utf8').digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return Buffer.from(payload, 'base64url').toString('utf8');
}
