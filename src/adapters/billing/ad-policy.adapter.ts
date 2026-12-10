import { isOfficialTestAdUnit, verifyAdSsvSignature } from '../../domain/billing/ad-policy';
import type { AdProvider } from '../../ports';

/**
 * Hexagonal ad policy & server-side verification (SSV) adapter (FR-BILL-011/012).
 */
export class VerifiedAdPolicyAdapter implements AdProvider {
  constructor(
    private readonly ssvSecret: string,
    private readonly webUnitId: string,
    private readonly mobileUnitId: string,
    private readonly nodeEnv: string,
  ) {
    if (this.nodeEnv !== 'production' && (!isOfficialTestAdUnit(webUnitId) || !isOfficialTestAdUnit(mobileUnitId))) {
      throw new Error('Non-production AdProvider must only be initialized with official test ad unit IDs.');
    }
  }

  getWebUnitId(): string {
    return this.webUnitId;
  }

  async verifySsvCallback(payload: Record<string, string>): Promise<boolean> {
    const transactionId = payload['transaction_id'] ?? '';
    const userId = payload['user_id'] ?? '';
    const rewardType = payload['reward_type'] ?? 'bonus_quota_credit';
    const rewardAmount = Number.parseInt(payload['reward_amount'] ?? '1', 10);
    const timestamp = Number.parseInt(payload['timestamp'] ?? '0', 10);
    const signature = payload['signature'] ?? '';
    if (!transactionId || !userId || !signature || !Number.isFinite(timestamp) || timestamp <= 0) {
      return false;
    }
    return verifyAdSsvSignature(this.ssvSecret, {
      transaction_id: transactionId,
      user_id: userId,
      reward_type: rewardType,
      reward_amount: Number.isFinite(rewardAmount) ? rewardAmount : 1,
      timestamp,
      signature,
    });
  }
}
