import type { CalendarIcsRequest } from '@ffapp/contracts';

function toIcsUtc(iso: string): string {
  return iso.replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Expands RFC 5545 RRULE recurrences in UTC without local DST shift anomalies (FR-UX-014, TEC-023).
 */
export function expandRruleUtc(startIso: string, rrule?: string, maxCount = 3): string[] {
  const start = new Date(startIso);
  if (Number.isNaN(start.getTime())) return [];
  const cap = Math.max(1, Math.min(maxCount, 52));
  if (!rrule) return [start.toISOString()];

  const map = Object.fromEntries(
    rrule
      .toUpperCase()
      .split(';')
      .map((part) => part.split('='))
      .filter((kv): kv is [string, string] => kv.length === 2),
  );
  const freq = map['FREQ'] || 'WEEKLY';
  const interval = Math.max(1, Number.parseInt(map['INTERVAL'] || '1', 10) || 1);
  const count = map['COUNT'] ? Math.max(1, Math.min(Number.parseInt(map['COUNT'], 10) || cap, cap)) : cap;

  const occurrences: string[] = [];
  for (let idx = 0; idx < count; idx += 1) {
    const dt = new Date(start.getTime());
    if (freq === 'DAILY') {
      dt.setUTCDate(dt.getUTCDate() + idx * interval);
    } else if (freq === 'MONTHLY') {
      dt.setUTCMonth(dt.getUTCMonth() + idx * interval);
    } else {
      dt.setUTCDate(dt.getUTCDate() + idx * 7 * interval);
    }
    occurrences.push(dt.toISOString());
  }
  return occurrences;
}

export function buildRfc5545Ics(input: CalendarIcsRequest): { ics: string; occurrences: string[] } {
  const occurrences = expandRruleUtc(input.start_iso, input.rrule, input.count);
  const startMs = new Date(input.start_iso).getTime();
  const endIso = new Date(startMs + input.duration_minutes * 60_000).toISOString();
  const safeSummary = input.title.replace(/[\r\n]+/g, ' ').trim();
  const safeDesc = (input.description ?? '').replace(/[\r\n]+/g, ' ').trim();
  const lines = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Linzer Hub//Backend Extensions//EN',
    'BEGIN:VEVENT',
    `UID:${toIcsUtc(input.start_iso)}@linzerhub.local`,
    `DTSTAMP:${toIcsUtc(new Date().toISOString())}`,
    `DTSTART:${toIcsUtc(input.start_iso)}`,
    `DTEND:${toIcsUtc(endIso)}`,
    `SUMMARY:${safeSummary}`,
    ...(safeDesc ? [`DESCRIPTION:${safeDesc}`] : []),
    ...(input.rrule ? [`RRULE:${input.rrule.toUpperCase()}`] : []),
    'END:VEVENT',
    'END:VCALENDAR',
  ];
  return {
    ics: `${lines.join('\r\n')}\r\n`,
    occurrences,
  };
}

export function buildApnsPayload(input: {
  title: string;
  body: string;
  category: 'WORKSPACE_ACTION';
}): Record<string, unknown> {
  return {
    aps: {
      alert: { title: input.title, body: input.body },
      sound: 'default',
      'mutable-content': 1,
      category: input.category,
    },
    actions: ['reply', 'approve', 'snooze'],
  };
}

export function buildFcmPayload(input: {
  token: string;
  title: string;
  body: string;
  clickAction: string;
}): Record<string, unknown> {
  return {
    message: {
      token: input.token,
      notification: { title: input.title, body: input.body },
      android: {
        priority: 'high',
        notification: { click_action: input.clickAction },
      },
      data: { actions: 'reply,approve,snooze' },
    },
  };
}

/**
 * Normalizes Sign in with Apple identity claims including Private Relay emails (FR-AUTH-010).
 */
export function normalizeApplePrivateRelayClaims(claims: {
  sub: string;
  email?: string;
  isPrivateEmail?: boolean;
}): { subject: string; email: string; isPrivateRelay: boolean } {
  const email = (claims.email || `${claims.sub}@privaterelay.appleid.com`).trim().toLowerCase();
  const isPrivateRelay = Boolean(claims.isPrivateEmail) || email.endsWith('@privaterelay.appleid.com');
  return {
    subject: claims.sub,
    email,
    isPrivateRelay,
  };
}
