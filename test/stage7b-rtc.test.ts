import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  evaluateRecordingConsentGate,
  evaluateRtcQosPolicy,
  generateEphemeralTurnCredentials,
  signLivekitAccessToken,
  verifyLivekitAccessToken,
} from '../src/domain/rtc/rtc.policy';

describe('Stage 7B WebRTC Domain Policies (ARC-012, FR-RTC-003/005, NFR-PERF-004)', () => {
  it('generates valid coturn HMAC-SHA1 ephemeral ICE credentials with bounded TTL', () => {
    const secret = 'linzer-dev-turn-hmac-secret-only';
    const fixedNowMs = 1_750_000_000_000;
    const bundle = generateEphemeralTurnCredentials({
      turnHost: '127.0.0.1',
      turnPort: 3478,
      sharedSecret: secret,
      userId: 'user-123',
      ttlSeconds: 3600,
      nowMs: fixedNowMs,
    });

    expect(bundle.iceServers).toHaveLength(2);
    const turn = bundle.iceServers[1]!;
    expect(turn.username).toBe(`${1_750_000_000 + 3600}:user-123`);
    const expectedHmac = crypto.createHmac('sha1', secret).update(turn.username!).digest('base64');
    expect(turn.credential).toBe(expectedHmac);
    expect(bundle.expiresAtIso).toBe(new Date((1_750_000_000 + 3600) * 1000).toISOString());
  });

  it('signs and verifies LiveKit HS256 SFU access JWT tokens with tenant-scoped room grants', () => {
    const secret = 'linzer-dev-livekit-secret-minimum-32-chars';
    const jwt = signLivekitAccessToken({
      apiKey: 'linzer-dev-livekit-key',
      apiSecret: secret,
      userId: '00000000-0000-7000-8000-000000000003',
      displayName: 'Pro Member',
      roomName: 'tenant-201-room-abc',
      ttlSeconds: 1800,
    });

    const claims = verifyLivekitAccessToken(jwt, secret);
    expect(claims).not.toBeNull();
    expect(claims?.iss).toBe('linzer-dev-livekit-key');
    expect(claims?.video.roomJoin).toBe(true);
    expect(claims?.video.room).toBe('tenant-201-room-abc');
    expect(verifyLivekitAccessToken(jwt, 'wrong-secret')).toBeNull();
  });

  it('enforces explicit recording consent from every active room participant and evaluates QoS degradation', () => {
    const blocked = evaluateRecordingConsentGate(
      ['u1', 'u2'],
      [{ userId: 'u1', consentType: 'recording', granted: true }],
      'recording',
    );
    expect(blocked.allowed).toBe(false);
    expect(blocked.missingUserIds).toEqual(['u2']);

    const cleared = evaluateRecordingConsentGate(
      ['u1', 'u2'],
      [
        { userId: 'u1', consentType: 'recording', granted: true },
        { userId: 'u2', consentType: 'recording', granted: true },
      ],
      'recording',
    );
    expect(cleared.allowed).toBe(true);
    expect(cleared.missingUserIds).toHaveLength(0);

    const degraded = evaluateRtcQosPolicy({
      rtt_ms: 810,
      jitter_ms: 95,
      packet_loss_pct: 22,
      bitrate_kbps: 80,
      active_layer: 'high',
      ice_restart_count: 0,
      audio_only: false,
    });
    expect(degraded.recommendedLayer).toBe('audio_only');
    expect(degraded.degraded).toBe(true);
    expect(degraded.shouldRestartIce).toBe(true);
  });
});
