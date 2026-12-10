import { describe, expect, it } from 'vitest';
import { ApnsFcmPushAdapter } from '../src/adapters/push/apns-fcm-push.adapter';
import {
  buildApnsPayload,
  buildFcmPayload,
  buildRfc5545Ics,
  expandRruleUtc,
  normalizeApplePrivateRelayClaims,
} from '../src/domain/extensions/extensions.policy';

describe('Stage 8 Native Extensions, APNs/FCM Push, ICS RRULE & Sign in with Apple (FR-AUTH-010, FR-NOTF-004, FR-UX-014/015)', () => {
  it('expands RFC 5545 RRULE across DST boundaries in UTC and builds VCALENDAR export', () => {
    const occ = expandRruleUtc('2026-03-07T15:00:00.000Z', 'FREQ=DAILY;INTERVAL=1;COUNT=3', 3);
    expect(occ).toEqual([
      '2026-03-07T15:00:00.000Z',
      '2026-03-08T15:00:00.000Z',
      '2026-03-09T15:00:00.000Z',
    ]);

    const res = buildRfc5545Ics({
      title: 'Weekly Architecture Sync',
      description: 'Review milestones',
      start_iso: '2026-12-15T09:00:00.000Z',
      duration_minutes: 45,
      rrule: 'FREQ=WEEKLY;COUNT=2',
      count: 2,
    });
    expect(res.ics).toContain('BEGIN:VCALENDAR');
    expect(res.ics).toContain('SUMMARY:Weekly Architecture Sync');
    expect(res.ics).toContain('RRULE:FREQ=WEEKLY;COUNT=2');
  });

  it('builds APNs & FCM interactive push payloads (reply/approve/snooze) and dispatches through PushProvider port', async () => {
    const adapter = new ApnsFcmPushAdapter('test');
    await adapter.sendPush({
      token: 'apns:device-token-123',
      title: 'Workspace Approval',
      body: 'Approve deployment request?',
    });
    await adapter.sendPush({
      token: 'fcm-device-token-456',
      title: 'New Comment',
      body: '@pro mentioned you.',
    });

    expect(adapter.dispatches).toHaveLength(2);
    expect(adapter.dispatches[0]?.platform).toBe('apns');
    expect(adapter.dispatches[1]?.platform).toBe('fcm');

    const apns = buildApnsPayload({ title: 'Hi', body: 'World', category: 'WORKSPACE_ACTION' });
    expect(apns.actions).toEqual(['reply', 'approve', 'snooze']);
    const fcm = buildFcmPayload({ token: 't1', title: 'Hi', body: 'World', clickAction: 'LINZERHUB_ACTION' });
    expect((fcm.message as { token: string }).token).toBe('t1');
  });

  it('normalizes Sign in with Apple Private Relay email claims cleanly', () => {
    const relay = normalizeApplePrivateRelayClaims({ sub: 'apple-sub-001', isPrivateEmail: true });
    expect(relay.email).toBe('apple-sub-001@privaterelay.appleid.com');
    expect(relay.isPrivateRelay).toBe(true);

    const explicit = normalizeApplePrivateRelayClaims({ sub: 'apple-sub-002', email: 'ProUser@LinzerHub.Local' });
    expect(explicit.email).toBe('prouser@linzerhub.local');
    expect(explicit.isPrivateRelay).toBe(false);
  });
});
