import { describe, expect, it } from 'vitest';
import {
  isOfficialTestAdUnit,
  resolveAdSlotPolicy,
  signAdSsvPayload,
  verifyAdSsvSignature,
} from '../src/domain/billing/ad-policy';
import { applyBillingTransition, deriveRecoveryBanner } from '../src/domain/billing/entitlement-state.policy';
import { computeCheckoutPricing, convertUsdCents, resolveVatRatePct } from '../src/domain/billing/pricing.policy';
import { evaluateUsageMeter, wouldExceedQuota } from '../src/domain/billing/quota.policy';

describe('Stage 5 domain policies (Monetization, Quotas & Ad-Policy)', () => {
  it('transitions billing lifecycle cleanly including grace, hold, recovery, and immediate revocation (ARC-007, FR-BILL-006/009)', () => {
    const grace = applyBillingTransition('active', 'renewal_failed');
    expect(grace.nextStatus).toBe('grace_period');
    expect(grace.adFree).toBe(true);
    expect(grace.recoveryBanner).toBe('grace_period');
    expect(grace.graceDays).toBe(7);

    const hold = applyBillingTransition('grace_period', 'grace_expired');
    expect(hold.nextStatus).toBe('on_hold');
    expect(hold.adFree).toBe(false);
    expect(hold.recoveryBanner).toBe('on_hold');

    const recovered = applyBillingTransition('on_hold', 'payment_recovered');
    expect(recovered.nextStatus).toBe('active');
    expect(recovered.adFree).toBe(true);
    expect(recovered.recoveryBanner).toBe('none');

    const refunded = applyBillingTransition('active', 'refund');
    expect(refunded.nextStatus).toBe('revoked');
    expect(refunded.adFree).toBe(false);
    expect(refunded.useFreePlan).toBe(true);
    expect(deriveRecoveryBanner('revoked')).toBe('revoked');

    const familyRevoked = applyBillingTransition('active', 'family_sharing_revoked');
    expect(familyRevoked.nextStatus).toBe('revoked');
    expect(familyRevoked.adFree).toBe(false);
  });

  it('computes localized currencies, VAT/tax breakdown, and promo discounts accurately (FR-BILL-004/005/010)', () => {
    expect(convertUsdCents(1500, 'EUR')).toEqual({ currency: 'EUR', cents: 1380 });
    expect(resolveVatRatePct('DE')).toBe(19);

    const breakdown = computeCheckoutPricing({
      planCode: 'pro_monthly',
      baseUsdCents: 1500,
      interval: 'month',
      currency: 'EUR',
      countryCode: 'DE',
      promoCode: 'LAUNCH20',
      discountPct: 20,
    });
    expect(breakdown.subtotal_cents).toBe(1380);
    expect(breakdown.discount_cents).toBe(276);
    expect(breakdown.vat_rate_pct).toBe(19);
    expect(breakdown.vat_cents).toBe(210);
    expect(breakdown.total_cents).toBe(1314);
    expect(breakdown.promo_applied).toBe('LAUNCH20');
  });

  it('enforces 80% warning threshold and 100% hard write quota across extensible meters (FR-BILL-007)', () => {
    const warnMeter = evaluateUsageMeter('items', 40, 50, null);
    expect(warnMeter.percent_used).toBe(80);
    expect(warnMeter.warning_80).toBe(true);
    expect(warnMeter.exceeded_100).toBe(false);
    expect(wouldExceedQuota(49, 50, 1)).toBe(false);
    expect(wouldExceedQuota(50, 50, 1)).toBe(true);

    const aiMeter = evaluateUsageMeter('ai_tokens', 5000, 5000, null);
    expect(aiMeter.exceeded_100).toBe(true);
  });

  it('verifies official test ad IDs, CMP/COPPA non-personalized fallback, and HMAC SSV callbacks (FR-BILL-011/012)', () => {
    expect(isOfficialTestAdUnit('ca-app-pub-3940256099942544/6300978111')).toBe(true);
    expect(isOfficialTestAdUnit('ca-app-pub-1234567890123456/1111111111')).toBe(false);

    expect(
      resolveAdSlotPolicy({
        adFree: true,
        consentAdvertising: true,
        isUnderage: false,
        unitId: 'linzer-test-ad-unit-banner',
      }).ads_enabled,
    ).toBe(false);

    expect(
      resolveAdSlotPolicy({
        adFree: false,
        consentAdvertising: true,
        isUnderage: true,
        unitId: 'linzer-test-ad-unit-banner',
      }),
    ).toMatchObject({ ads_enabled: true, personalized: false, child_directed: true });

    const nowSec = Math.floor(Date.now() / 1000);
    const basePayload = {
      transaction_id: 'tx-unit-ssv-1',
      user_id: '00000000-0000-7000-8000-000000000001',
      reward_type: 'bonus_quota_credit',
      reward_amount: 10,
      timestamp: nowSec,
    };
    const sig = signAdSsvPayload('linzer-ffapp-ad-ssv-dev-only', basePayload);
    expect(verifyAdSsvSignature('linzer-ffapp-ad-ssv-dev-only', { ...basePayload, signature: sig }, nowSec)).toBe(true);
    expect(
      verifyAdSsvSignature('linzer-ffapp-ad-ssv-dev-only', { ...basePayload, signature: '0'.repeat(64) }, nowSec),
    ).toBe(false);
  });
});
