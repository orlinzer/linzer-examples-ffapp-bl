import type { ReplayDomEvent } from '@ffapp/contracts';

const EMAIL_RE = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const JWT_RE = /eyJ[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]{6,}\.[a-zA-Z0-9_-]{6,}/g;
const API_KEY_RE = /lzh_(?:live|test)_[a-zA-Z0-9_-]{8,}/g;
const PHONE_RE = /\+\d{7,15}/g;
const BEARER_RE = /Bearer\s+[a-zA-Z0-9._-]+/gi;

const SENSITIVE_KEYS = new Set([
  'password',
  'new_password',
  'secret',
  'token',
  'access_token',
  'refresh_token',
  'authorization',
  'cookie',
  'api_key',
  'email',
  'phone',
  'phone_e164',
]);

/**
 * Scrubs emails, phone numbers, JWTs, Bearer headers, and API keys from logs, traces, analytics & replays (NFR-PRV-003).
 */
export function scrubPiiValue(text: string): string {
  return text
    .replace(BEARER_RE, 'Bearer [REDACTED_TOKEN]')
    .replace(JWT_RE, '[REDACTED_TOKEN]')
    .replace(API_KEY_RE, '[REDACTED_API_KEY]')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(PHONE_RE, '[REDACTED_PHONE]');
}

export function scrubPiiRecord(input: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input)) {
    if (SENSITIVE_KEYS.has(k.toLowerCase())) {
      out[k] = '[REDACTED]';
    } else if (typeof v === 'string') {
      out[k] = scrubPiiValue(v);
    } else if (Array.isArray(v)) {
      out[k] = v.map((el) =>
        el && typeof el === 'object' && !Array.isArray(el)
          ? scrubPiiRecord(el as Record<string, unknown>)
          : typeof el === 'string'
            ? scrubPiiValue(el)
            : el,
      );
    } else if (v && typeof v === 'object') {
      out[k] = scrubPiiRecord(v as Record<string, unknown>);
    } else {
      out[k] = v;
    }
  }
  return out;
}

export function scrubReplayEvents(events: ReplayDomEvent[]): ReplayDomEvent[] {
  return events.map((ev) => ({
    ...ev,
    selector: ev.selector ? scrubPiiValue(ev.selector) : undefined,
    text: ev.text ? scrubPiiValue(ev.text) : undefined,
    value: ev.value !== undefined ? (ev.selector?.toLowerCase().includes('password') ? '[REDACTED]' : scrubPiiValue(ev.value)) : undefined,
  }));
}
