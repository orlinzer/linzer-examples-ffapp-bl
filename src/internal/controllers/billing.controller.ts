import {
  AdSsvCallbackRequestSchema,
  BillingWebhookEventRequestSchema,
  CheckoutPreviewRequestSchema,
  CheckoutRequestSchema,
  DevBillingSimRequestSchema,
  PromoValidateRequestSchema,
  ReferralAttributionRequestSchema,
  RestorePurchasesRequestSchema,
  type BillingProviderKind,
} from '@ffapp/contracts';
import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  Inject,
  Param,
  Post,
  Query,
  UnauthorizedException,
} from '@nestjs/common';
import { BillingService } from '../../adapters/billing/billing.service';

function requireUserId(userId?: string): string {
  if (!userId) {
    throw new UnauthorizedException('Authentication context required.');
  }
  return userId;
}

@Controller('internal/v1')
export class BillingInternalController {
  constructor(@Inject(BillingService) private readonly billing: BillingService) {}

  @Get('billing/catalog')
  getCatalog(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Query('currency') currency?: string,
    @Query('country') country?: string,
  ) {
    return this.billing.getCatalog(currency || 'USD', country || 'US', userId);
  }

  @Post('billing/promo/validate')
  validatePromo(@Body() body: unknown) {
    const parsed = PromoValidateRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid promo payload');
    }
    return this.billing.validatePromo(parsed.data.code);
  }

  @Post('workspaces/:wid/billing/preview')
  previewCheckout(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
    @Body() body: unknown,
  ) {
    const parsed = CheckoutPreviewRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid checkout preview payload');
    }
    return this.billing.previewCheckout(wid, requireUserId(userId), isAdmin === 'true', parsed.data);
  }

  @Post('workspaces/:wid/billing/checkout')
  checkout(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Body() body: unknown,
  ) {
    const parsed = CheckoutRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid checkout payload');
    }
    return this.billing.checkout(wid, requireUserId(userId), isAdmin === 'true', parsed.data, traceId || 'trace-checkout');
  }

  @Post('workspaces/:wid/billing/portal')
  createPortal(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.billing.createPortalLink(wid, requireUserId(userId), isAdmin === 'true');
  }

  @Post('workspaces/:wid/billing/restore')
  restorePurchases(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Body() body: unknown,
  ) {
    const parsed = RestorePurchasesRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid restore payload');
    }
    return this.billing.restorePurchases(
      wid,
      requireUserId(userId),
      isAdmin === 'true',
      parsed.data,
      traceId || 'trace-restore',
    );
  }

  @Get('workspaces/:wid/entitlements')
  getEntitlements(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.billing.getWorkspaceEntitlement(wid, requireUserId(userId), isAdmin === 'true');
  }

  @Get('workspaces/:wid/usage')
  async getUsage(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    const ent = await this.billing.getWorkspaceEntitlement(wid, requireUserId(userId), isAdmin === 'true');
    return ent.meters;
  }

  @Get('referrals')
  getReferrals(@Headers('x-auth-user-id') userId?: string) {
    return this.billing.getReferralSummary(requireUserId(userId));
  }

  @Post('referrals/attribute')
  attributeReferral(@Headers('x-auth-user-id') userId: string | undefined, @Body() body: unknown) {
    const parsed = ReferralAttributionRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid referral payload');
    }
    return this.billing.attributeReferral(requireUserId(userId), parsed.data);
  }

  @Post('webhooks/billing/:provider')
  processWebhook(
    @Param('provider') provider: string,
    @Headers('x-billing-signature') signatureHeader: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Body() body: unknown,
  ) {
    const allowed: Record<string, BillingProviderKind> = {
      stripe: 'stripe',
      apple: 'apple_iap',
      'google-play': 'play_billing',
    };
    const resolved = allowed[provider];
    if (!resolved) {
      throw new BadRequestException(`Unsupported billing webhook provider '${provider}'.`);
    }
    const parsed = BillingWebhookEventRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid billing webhook payload');
    }
    return this.billing.processProviderWebhook(resolved, signatureHeader, parsed.data, traceId || 'trace-bill-wh');
  }

  @Get('ads/config')
  getAdConfig(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Query('tenant_id') tenantId?: string,
    @Query('consent_advertising') consentAd?: string,
    @Query('underage') underage?: string,
  ) {
    if (!tenantId) {
      throw new BadRequestException('tenant_id query parameter is required.');
    }
    return this.billing.getAdSlotConfig(
      requireUserId(userId),
      tenantId,
      isAdmin === 'true',
      consentAd === 'true',
      underage === 'true',
    );
  }

  @Post('ads/ssv')
  verifyAdSsv(@Headers('x-request-id') traceId: string | undefined, @Body() body: unknown) {
    const parsed = AdSsvCallbackRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid ad SSV payload');
    }
    return this.billing.verifyAdSsvCallback(parsed.data, traceId || 'trace-ad-ssv');
  }

  @Post('dev/simulators/billing-event')
  runSimulator(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Body() body: unknown,
  ) {
    const parsed = DevBillingSimRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid billing simulator payload');
    }
    return this.billing.runDevSimulatorScenario(
      requireUserId(userId),
      isAdmin === 'true',
      parsed.data,
      traceId || 'trace-bill-sim',
    );
  }
}
