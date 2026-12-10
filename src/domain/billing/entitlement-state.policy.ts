import type { BillingWebhookEventType, RecoveryBannerKind, SubscriptionStatus } from '@ffapp/contracts';

export interface BillingTransitionResult {
  nextStatus: SubscriptionStatus;
  adFree: boolean;
  recoveryBanner: RecoveryBannerKind;
  useFreePlan: boolean;
  graceDays: number | null;
  periodDays: number | null;
}

const GRACE_DAYS = 7;

export function deriveRecoveryBanner(status: SubscriptionStatus): RecoveryBannerKind {
  switch (status) {
    case 'grace_period':
      return 'grace_period';
    case 'on_hold':
      return 'on_hold';
    case 'past_due':
      return 'past_due';
    case 'revoked':
      return 'revoked';
    default:
      return 'none';
  }
}

/**
 * Pure billing state machine matching ARC-007 & FR-BILL-006/009 transitions.
 */
export function applyBillingTransition(
  currentStatus: SubscriptionStatus,
  eventType: BillingWebhookEventType,
): BillingTransitionResult {
  switch (eventType) {
    case 'checkout_completed':
    case 'trial_converted':
    case 'payment_recovered':
    case 'resumed':
      return {
        nextStatus: 'active',
        adFree: true,
        recoveryBanner: 'none',
        useFreePlan: false,
        graceDays: null,
        periodDays: 30,
      };
    case 'trial_started':
      return {
        nextStatus: 'trialing',
        adFree: true,
        recoveryBanner: 'none',
        useFreePlan: false,
        graceDays: null,
        periodDays: 14,
      };
    case 'renewal_failed':
      if (currentStatus === 'active' || currentStatus === 'trialing' || currentStatus === 'past_due') {
        return {
          nextStatus: 'grace_period',
          adFree: true,
          recoveryBanner: 'grace_period',
          useFreePlan: false,
          graceDays: GRACE_DAYS,
          periodDays: null,
        };
      }
      return {
        nextStatus: 'on_hold',
        adFree: false,
        recoveryBanner: 'on_hold',
        useFreePlan: false,
        graceDays: null,
        periodDays: null,
      };
    case 'grace_expired':
      return {
        nextStatus: 'on_hold',
        adFree: false,
        recoveryBanner: 'on_hold',
        useFreePlan: false,
        graceDays: null,
        periodDays: null,
      };
    case 'paused':
      return {
        nextStatus: 'paused',
        adFree: false,
        recoveryBanner: 'none',
        useFreePlan: false,
        graceDays: null,
        periodDays: null,
      };
    case 'canceled':
      return {
        nextStatus: 'canceled',
        adFree: currentStatus === 'active' || currentStatus === 'trialing',
        recoveryBanner: 'none',
        useFreePlan: false,
        graceDays: null,
        periodDays: null,
      };
    case 'refund':
    case 'chargeback':
    case 'family_sharing_revoked':
      return {
        nextStatus: 'revoked',
        adFree: false,
        recoveryBanner: 'revoked',
        useFreePlan: true,
        graceDays: null,
        periodDays: null,
      };
    case 'trial_expired':
    case 'hold_expired':
    case 'period_ended':
    default:
      return {
        nextStatus: 'free',
        adFree: false,
        recoveryBanner: 'none',
        useFreePlan: true,
        graceDays: null,
        periodDays: null,
      };
  }
}
