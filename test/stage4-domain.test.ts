import { describe, expect, it } from 'vitest';
import { evaluateAgeGate } from '../src/domain/compliance/age-gate.policy';
import {
  createUnsubscribeToken,
  isWithinQuietHours,
  selectDeliveryChannels,
  verifyUnsubscribeToken,
} from '../src/domain/notifications/delivery.policy';
import { signWebhookPayload, verifyWebhookSignature } from '../src/domain/security/hmac-webhook.policy';
import { sanitizeSvgContent, validateOutboundWebhookUrl } from '../src/domain/security/ssrf.policy';
import { TurnstileAttestationAdapter } from '../src/adapters/security/attestation.adapter';

describe('Stage 4 BL Security, Compliance & Notification Policies', () => {
  it('blocks private, loopback, and metadata URLs for SSRF protection and sanitizes SVG scripts (NFR-SEC-005)', () => {
    expect(validateOutboundWebhookUrl('https://hooks.example.org/events').valid).toBe(true);
    expect(validateOutboundWebhookUrl('http://127.0.0.1:4100/internal').valid).toBe(false);
    expect(validateOutboundWebhookUrl('http://169.254.169.254/latest/meta-data').valid).toBe(false);
    expect(validateOutboundWebhookUrl('http://10.0.0.5/hook').valid).toBe(false);
    expect(validateOutboundWebhookUrl('http://192.168.1.10/hook').valid).toBe(false);
    expect(validateOutboundWebhookUrl('http://localhost/hook').valid).toBe(false);

    const safeSvg = sanitizeSvgContent('<svg onload="alert(1)"><script>evil()</script><circle r="5"/></svg>');
    expect(safeSvg).not.toContain('<script>');
    expect(safeSvg).not.toContain('onload');
    expect(safeSvg).toContain('<circle r="5"/>');
  });

  it('signs and verifies HMAC-SHA256 webhooks with replay window rejection (NFR-SEC-013, FR-TEN-004)', () => {
    const body = '{"event_id":"ev1"}';
    const secret = 'linzer-test-webhook-secret';
    const now = 1_750_000_000;
    const sig = signWebhookPayload(body, secret, now);

    expect(verifyWebhookSignature({ payloadText: body, secret, signatureHeader: sig, nowSec: now + 60 }).valid).toBe(true);
    expect(verifyWebhookSignature({ payloadText: body, secret, signatureHeader: sig, nowSec: now + 600 }).valid).toBe(
      false,
    );
    expect(
      verifyWebhookSignature({ payloadText: '{"event_id":"tampered"}', secret, signatureHeader: sig, nowSec: now + 10 })
        .valid,
    ).toBe(false);
  });

  it('enforces regional COPPA (13+) and GDPR-K (16+) age gating (FR-COMP-004)', () => {
    expect(evaluateAgeGate({ birthYear: 2012, region: 'US', currentYear: 2026 }).allowed).toBe(true);
    expect(evaluateAgeGate({ birthYear: 2015, region: 'US', currentYear: 2026 }).allowed).toBe(false);
    expect(evaluateAgeGate({ birthYear: 2012, region: 'EU', currentYear: 2026 }).allowed).toBe(false);
    expect(evaluateAgeGate({ birthYear: 2008, region: 'EU', currentYear: 2026 }).allowed).toBe(true);
  });

  it('enforces quiet hours, security bypass, and RFC 8058 stateless unsubscribe tokens (FR-NOTF-003)', () => {
    expect(isWithinQuietHours({ minuteOfDayUtc: 23 * 60, quietStart: '22:00', quietEnd: '07:00' })).toBe(true);
    expect(isWithinQuietHours({ minuteOfDayUtc: 12 * 60, quietStart: '22:00', quietEnd: '07:00' })).toBe(false);

    const channels = selectDeliveryChannels({
      category: 'transactional',
      inQuietHours: true,
      marketingUnsubscribed: false,
      channelRules: { push: true, email: true, in_app: true, sms_fallback: true },
      emailSuppressed: false,
    });
    expect(channels.push).toBe(false);
    expect(channels.in_app).toBe(true);

    const secChannels = selectDeliveryChannels({
      category: 'security',
      inQuietHours: true,
      marketingUnsubscribed: true,
      channelRules: { push: true, email: true, in_app: true, sms_fallback: true },
      emailSuppressed: true,
    });
    expect(secChannels.push).toBe(true);
    expect(secChannels.sms_fallback).toBe(true);

    const token = createUnsubscribeToken('user-123', 'hmac-dev-secret');
    expect(verifyUnsubscribeToken(token, 'hmac-dev-secret')).toBe('user-123');
    expect(verifyUnsubscribeToken(`${token}tampered`, 'hmac-dev-secret')).toBeNull();
  });

  it('verifies client attestation tokens deterministically in dev/test mode (NFR-SEC-016)', async () => {
    const adapter = new TurnstileAttestationAdapter(undefined, 'test');
    expect(await adapter.verifyToken('dev-turnstile-token')).toBe(true);
    expect(await adapter.verifyToken('invalid')).toBe(false);
  });
});
