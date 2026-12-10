import type { PlanQuotas, UsageMeterItem, UsageMeterKey } from '@ffapp/contracts';

export const METER_KEYS: readonly UsageMeterKey[] = ['seats', 'items', 'storage_bytes', 'ai_tokens'];

export function getQuotaLimitForMeter(quotas: PlanQuotas, key: UsageMeterKey): number {
  switch (key) {
    case 'seats':
      return quotas.max_seats;
    case 'items':
      return quotas.max_items;
    case 'storage_bytes':
      return quotas.max_storage_bytes;
    case 'ai_tokens':
      return quotas.max_ai_tokens_monthly;
  }
}

export function evaluateUsageMeter(
  meterKey: UsageMeterKey,
  usedValue: number,
  limitValue: number,
  warn80SentAt: Date | null,
): UsageMeterItem {
  const safeLimit = Math.max(0, limitValue);
  const safeUsed = Math.max(0, usedValue);
  const pct = safeLimit === 0 ? 100 : Math.min(100, Math.round((safeUsed / safeLimit) * 100));
  return {
    meter_key: meterKey,
    used_value: safeUsed,
    limit_value: safeLimit,
    percent_used: pct,
    warning_80: pct >= 80,
    exceeded_100: safeLimit === 0 ? safeUsed > 0 : safeUsed >= safeLimit,
    warn_80_sent_at: warn80SentAt ? warn80SentAt.toISOString() : null,
  };
}

export function wouldExceedQuota(usedValue: number, limitValue: number, delta: number): boolean {
  if (delta <= 0) return false;
  return usedValue + delta > limitValue;
}
