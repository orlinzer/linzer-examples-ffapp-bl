import type { BillingProviderKind } from '@ffapp/contracts';
import type { BillingProvider } from '../../ports';

/**
 * Hexagonal billing provider adapter supporting local simulation and Stripe Test Mode (FR-BILL-001/003/010).
 */
export class StripeOrLocalBillingAdapter implements BillingProvider {
  constructor(
    private readonly publicBaseUrl: string,
    private readonly stripeTestKey?: string,
  ) {}

  async listCatalog(): Promise<Array<{ code: string; name: string; priceCents: number }>> {
    return [
      { code: 'free', name: 'Free', priceCents: 0 },
      { code: 'pro_monthly', name: 'Pro Monthly', priceCents: 1500 },
      { code: 'pro_yearly', name: 'Pro Yearly', priceCents: 14400 },
    ];
  }

  getPortalUrls(tenantId: string, provider: BillingProviderKind) {
    const modeSuffix = this.stripeTestKey?.startsWith('sk_test_') ? 'stripe-test' : 'local-sim';
    return {
      portal_url: `${this.publicBaseUrl.replace(/\/$/, '')}/billing?portal=${modeSuffix}&tenant_id=${encodeURIComponent(tenantId)}`,
      ios_manage_url: 'https://apps.apple.com/account/subscriptions',
      android_manage_url: 'https://play.google.com/store/account/subscriptions',
      provider,
    };
  }
}
