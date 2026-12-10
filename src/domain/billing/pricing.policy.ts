import type { CheckoutPricingBreakdown } from '@ffapp/contracts';

const CURRENCY_RATES: Record<string, number> = {
  USD: 1,
  EUR: 0.92,
  GBP: 0.79,
  ILS: 3.65,
};

const COUNTRY_VAT_RATES: Record<string, number> = {
  US: 0,
  DE: 19,
  FR: 20,
  GB: 20,
  IL: 18,
  CA: 13,
};

const CURRENCY_SYMBOLS: Record<string, string> = {
  USD: '$',
  EUR: '€',
  GBP: '£',
  ILS: '₪',
};

export function convertUsdCents(usdCents: number, targetCurrency: string): { currency: string; cents: number } {
  const code = targetCurrency.toUpperCase();
  const rate = CURRENCY_RATES[code] ?? 1;
  const resolvedCode = CURRENCY_RATES[code] ? code : 'USD';
  return {
    currency: resolvedCode,
    cents: Math.round(usdCents * rate),
  };
}

export function formatLocalizedCents(cents: number, currency: string): string {
  const code = currency.toUpperCase();
  const sym = CURRENCY_SYMBOLS[code] ?? `${code} `;
  return `${sym}${(cents / 100).toFixed(2)}`;
}

export function resolveVatRatePct(countryCode: string): number {
  return COUNTRY_VAT_RATES[countryCode.toUpperCase()] ?? 0;
}

export function computeCheckoutPricing(input: {
  planCode: string;
  baseUsdCents: number;
  interval: 'month' | 'year';
  currency: string;
  countryCode: string;
  promoCode: string | null;
  discountPct: number;
}): CheckoutPricingBreakdown {
  const converted = convertUsdCents(input.baseUsdCents, input.currency);
  const subtotalCents = converted.cents;
  const discountCents =
    input.discountPct > 0 ? Math.round((subtotalCents * Math.min(100, Math.max(0, input.discountPct))) / 100) : 0;
  const taxableCents = Math.max(0, subtotalCents - discountCents);
  const vatRatePct = resolveVatRatePct(input.countryCode);
  const vatCents = Math.round((taxableCents * vatRatePct) / 100);
  const totalCents = taxableCents + vatCents;

  return {
    plan_code: input.planCode,
    currency: converted.currency,
    interval: input.interval,
    subtotal_cents: subtotalCents,
    discount_cents: discountCents,
    vat_rate_pct: vatRatePct,
    vat_cents: vatCents,
    total_cents: totalCents,
    promo_applied: discountCents > 0 ? input.promoCode : null,
    auto_renewal_notice:
      subtotalCents > 0
        ? `Recurs automatically every ${input.interval} until canceled.`
        : 'Free tier has no recurring charge.',
    cancellation_terms: 'Cancel any time from Billing Portal or mobile store settings before next renewal.',
    refund_policy_url: '/terms#refunds',
  };
}
