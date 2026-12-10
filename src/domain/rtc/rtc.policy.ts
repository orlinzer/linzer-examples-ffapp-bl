import crypto from 'node:crypto';
import type {
  RtcConsentType,
  RtcIceServer,
  RtcQosSampleRequest,
  RtcSimulcastLayer,
} from '@ffapp/contracts';

export interface EphemeralTurnBundle {
  iceServers: RtcIceServer[];
  expiresAtIso: string;
}

/**
 * Generates coturn REST API ephemeral HMAC-SHA1 credentials (ARC-012)
 * with configurable TTL (default 3600s).
 */
export function generateEphemeralTurnCredentials(params: {
  turnHost: string;
  turnPort: number;
  sharedSecret: string;
  userId: string;
  ttlSeconds?: number;
  nowMs?: number;
}): EphemeralTurnBundle {
  const ttlSec = Math.max(60, Math.min(params.ttlSeconds ?? 3600, 86400));
  const nowSec = Math.floor((params.nowMs ?? Date.now()) / 1000);
  const expiry = nowSec + ttlSec;
  const username = `${expiry}:${params.userId}`;
  const credential = crypto.createHmac('sha1', params.sharedSecret).update(username).digest('base64');
  const hostPort = `${params.turnHost}:${params.turnPort}`;
  return {
    iceServers: [
      { urls: [`stun:${hostPort}`] },
      {
        urls: [`turn:${hostPort}?transport=udp`, `turn:${hostPort}?transport=tcp`],
        username,
        credential,
      },
    ],
    expiresAtIso: new Date(expiry * 1000).toISOString(),
  };
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

export interface LivekitTokenClaims {
  iss: string;
  sub: string;
  name: string;
  nbf: number;
  exp: number;
  video: {
    roomJoin: boolean;
    room: string;
    canPublish: boolean;
    canSubscribe: boolean;
    canPublishData: boolean;
  };
}

/**
 * Signs a standard LiveKit SFU room access JWT (HS256) with tenant-scoped room grants.
 */
export function signLivekitAccessToken(params: {
  apiKey: string;
  apiSecret: string;
  userId: string;
  displayName: string;
  roomName: string;
  ttlSeconds?: number;
  nowMs?: number;
}): string {
  const ttlSec = Math.max(60, Math.min(params.ttlSeconds ?? 3600, 86400));
  const nowSec = Math.floor((params.nowMs ?? Date.now()) / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadObj: LivekitTokenClaims = {
    iss: params.apiKey,
    sub: params.userId,
    name: params.displayName,
    nbf: nowSec - 5,
    exp: nowSec + ttlSec,
    video: {
      roomJoin: true,
      room: params.roomName,
      canPublish: true,
      canSubscribe: true,
      canPublishData: true,
    },
  };
  const payload = base64UrlEncode(JSON.stringify(payloadObj));
  const signingInput = `${header}.${payload}`;
  const sig = crypto.createHmac('sha256', params.apiSecret).update(signingInput).digest('base64url');
  return `${signingInput}.${sig}`;
}

export function verifyLivekitAccessToken(token: string, apiSecret: string): LivekitTokenClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts as [string, string, string];
  const expected = crypto.createHmac('sha256', apiSecret).update(`${header}.${payload}`).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as LivekitTokenClaims;
}

export interface ConsentGateResult {
  allowed: boolean;
  missingUserIds: string[];
}

/**
 * Enforces explicit consent from all active room participants before starting
 * call recording or AI transcription (FR-RTC-005).
 */
export function evaluateRecordingConsentGate(
  activeUserIds: string[],
  consents: Array<{ userId: string; consentType: string; granted: boolean }>,
  consentType: RtcConsentType,
): ConsentGateResult {
  const uniqueActive = [...new Set(activeUserIds)];
  const grantedSet = new Set(
    consents.filter((c) => c.consentType === consentType && c.granted).map((c) => c.userId),
  );
  const missingUserIds = uniqueActive.filter((uid) => !grantedSet.has(uid));
  return {
    allowed: uniqueActive.length > 0 && missingUserIds.length === 0,
    missingUserIds,
  };
}

export interface RtcQosEvaluation {
  recommendedLayer: RtcSimulcastLayer;
  degraded: boolean;
  shouldRestartIce: boolean;
  reason: string;
}

/**
 * Computes adaptive simulcast degradation and ICE restart trigger from getStats() telemetry (NFR-PERF-004).
 */
export function evaluateRtcQosPolicy(sample: RtcQosSampleRequest): RtcQosEvaluation {
  if (sample.packet_loss_pct >= 15 || sample.rtt_ms >= 600 || sample.jitter_ms >= 90 || sample.bitrate_kbps < 96) {
    return {
      recommendedLayer: 'audio_only',
      degraded: true,
      shouldRestartIce: sample.packet_loss_pct >= 20 || sample.rtt_ms >= 750,
      reason: 'High packet loss or RTT threshold exceeded; stepping down to audio_only.',
    };
  }
  if (sample.packet_loss_pct >= 6 || sample.rtt_ms >= 300 || sample.jitter_ms >= 45 || sample.bitrate_kbps < 350) {
    return {
      recommendedLayer: 'low',
      degraded: true,
      shouldRestartIce: false,
      reason: 'Bandwidth constrained; lowering simulcast tier to low.',
    };
  }
  if (sample.packet_loss_pct >= 2 || sample.rtt_ms >= 160 || sample.jitter_ms >= 25 || sample.bitrate_kbps < 850) {
    return {
      recommendedLayer: 'medium',
      degraded: true,
      shouldRestartIce: false,
      reason: 'Moderate jitter/RTT variance; adapting simulcast tier to medium.',
    };
  }
  return {
    recommendedLayer: 'high',
    degraded: false,
    shouldRestartIce: false,
    reason: 'Network conditions healthy; maintaining high simulcast quality.',
  };
}
