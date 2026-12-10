import crypto from 'node:crypto';
import type { AdSlotConfigResponse } from '@ffapp/contracts';

export function isOfficialTestAdUnit(unitId: string): boolean {
  return unitId.startsWith('linzer-test-') || unitId.startsWith('ca-app-pub-3940256099942544/');
}

export function buildAdSsvSigningInput(input: {
  transaction_id: string;
  user_id: string;
  reward_type: string;
  reward_amount: number;
  timestamp: number;
}): string {
  return `${input.transaction_id}:${input.user_id}:${input.reward_type}:${input.reward_amount}:${input.timestamp}`;
}

export function signAdSsvPayload(
  secret: string,
  input: {
    transaction_id: string;
    user_id: string;
    reward_type: string;
    reward_amount: number;
    timestamp: number;
  },
): string {
  return crypto.createHmac('sha256', secret).update(buildAdSsvSigningInput(input), 'utf8').digest('hex');
}

export function verifyAdSsvSignature(
  secret: string,
  input: {
    transaction_id: string;
    user_id: string;
    reward_type: string;
    reward_amount: number;
    timestamp: number;
    signature: string;
  },
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (Math.abs(nowSec - input.timestamp) > 600) {
    return false;
  }
  const expectedHex = signAdSsvPayload(secret, input);
  const a = Buffer.from(expectedHex, 'utf8');
  const b = Buffer.from(input.signature.trim().toLowerCase(), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function resolveAdSlotPolicy(input: {
  adFree: boolean;
  consentAdvertising: boolean;
  isUnderage: boolean;
  unitId: string;
}): AdSlotConfigResponse {
  if (input.adFree) {
    return {
      ads_enabled: false,
      ad_free: true,
      personalized: false,
      child_directed: input.isUnderage,
      unit_id: input.unitId,
      width: 320,
      height: 100,
      reason: 'ad_free_paid_entitlement',
    };
  }
  if (input.isUnderage) {
    return {
      ads_enabled: true,
      ad_free: false,
      personalized: false,
      child_directed: true,
      unit_id: input.unitId,
      width: 320,
      height: 100,
      reason: 'coppa_gdpr_k_non_personalized',
    };
  }
  return {
    ads_enabled: true,
    ad_free: false,
    personalized: input.consentAdvertising,
    child_directed: false,
    unit_id: input.unitId,
    width: 320,
    height: 100,
    reason: input.consentAdvertising ? 'personalized_cmp_consented' : 'non_personalized_fallback',
  };
}
