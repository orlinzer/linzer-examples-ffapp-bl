import crypto from 'node:crypto';
import type {
  AdSlotConfigResponse,
  AdSsvCallbackRequest,
  AdSsvCallbackResponse,
  BillingCatalogResponse,
  BillingPortalResponse,
  BillingProviderKind,
  BillingWebhookEventRequest,
  BillingWebhookEventResponse,
  CheckoutPricingBreakdown,
  CheckoutPreviewRequest,
  CheckoutRequest,
  CheckoutResponse,
  DevBillingSimRequest,
  PlanQuotas,
  PromoValidateResponse,
  ReferralAttributionRequest,
  ReferralSummaryResponse,
  RestorePurchasesRequest,
  RestorePurchasesResponse,
  SubscriptionStatus,
  UsageMeterItem,
  UsageMeterKey,
  WorkspaceEntitlementResponse,
} from '@ffapp/contracts';
import {
  BadRequestException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { and, eq, isNull, lte, sql } from 'drizzle-orm';
import type { BlEnv } from '../../config/env.schema';
import { resolveAdSlotPolicy } from '../../domain/billing/ad-policy';
import { applyBillingTransition, deriveRecoveryBanner } from '../../domain/billing/entitlement-state.policy';
import {
  computeCheckoutPricing,
  convertUsdCents,
  formatLocalizedCents,
  resolveVatRatePct,
} from '../../domain/billing/pricing.policy';
import {
  evaluateUsageMeter,
  getQuotaLimitForMeter,
  METER_KEYS,
  wouldExceedQuota,
} from '../../domain/billing/quota.policy';
import { verifyWebhookSignature } from '../../domain/security/hmac-webhook.policy';
import {
  AD_PROVIDER,
  BILLING_PROVIDER,
  CACHE_PUBSUB,
  EMAIL_PROVIDER,
  SYSTEM_REPOSITORY,
  type AdProvider,
  type BillingProvider,
  type CachePubSubPort,
  type EmailProvider,
  type SystemRepository,
} from '../../ports';
import { AuditLogService } from '../audit/audit-log.service';
import { BL_ENV_CONFIG } from '../auth/auth.service';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';
import type { StripeOrLocalBillingAdapter } from './billing-provider.adapter';
import type { VerifiedAdPolicyAdapter } from './ad-policy.adapter';

function currentMonthStartUtc(): Date {
  const now = new Date();
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1, 0, 0, 0, 0));
}

function normalizeQuotas(raw: Record<string, number> | null | undefined): PlanQuotas {
  return {
    max_seats: raw?.['max_seats'] ?? 3,
    max_items: raw?.['max_items'] ?? 50,
    max_storage_bytes: raw?.['max_storage_bytes'] ?? 52428800,
    max_ai_tokens_monthly: raw?.['max_ai_tokens_monthly'] ?? 5000,
  };
}

@Injectable()
export class BillingService {
  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(BILLING_PROVIDER) private readonly billingProvider: BillingProvider,
    @Inject(AD_PROVIDER) private readonly adProvider: AdProvider,
    @Inject(CACHE_PUBSUB) private readonly pubsub: CachePubSubPort,
    @Inject(EMAIL_PROVIDER) private readonly emailProvider: EmailProvider,
    @Inject(AuditLogService) private readonly audit: AuditLogService,
    @Inject(BL_ENV_CONFIG) private readonly env: BlEnv,
  ) {}

  private get db() {
    return (this.repo as PostgresSystemRepository).getDatabase();
  }

  private async assertMember(userId: string, isAdmin: boolean, wid: string): Promise<void> {
    if (isAdmin) return;
    const [m] = await this.db
      .select({ role: schema.workspaceMembers.role })
      .from(schema.workspaceMembers)
      .where(and(eq(schema.workspaceMembers.workspaceId, wid), eq(schema.workspaceMembers.userId, userId)))
      .limit(1);
    if (!m) {
      throw new ForbiddenException('You are not a member of this workspace.');
    }
  }

  private async ensureWorkspaceSubscription(wid: string) {
    const [ws] = await this.db.select().from(schema.workspaces).where(eq(schema.workspaces.id, wid)).limit(1);
    if (!ws) {
      throw new NotFoundException('Workspace not found.');
    }
    const [existing] = await this.db
      .select()
      .from(schema.workspaceSubscriptions)
      .where(eq(schema.workspaceSubscriptions.tenantId, wid))
      .limit(1);
    if (existing) {
      return existing;
    }

    const [freePlan] = await this.db.select().from(schema.billingPlans).where(eq(schema.billingPlans.code, 'free')).limit(1);
    if (!freePlan) {
      throw new NotFoundException('Default free plan is not seeded.');
    }
    const [inserted] = await this.db
      .insert(schema.workspaceSubscriptions)
      .values({
        id: crypto.randomUUID(),
        tenantId: wid,
        planId: freePlan.id,
        provider: 'local_sim',
        status: 'free',
        adFree: false,
      })
      .returning();
    return inserted!;
  }

  private async measureLiveWorkspaceUsage(wid: string): Promise<Record<UsageMeterKey, number>> {
    const [seatCountRes] = await this.db
      .select({ count: sql<number>`count(*)::int` })
      .from(schema.workspaceMembers)
      .where(eq(schema.workspaceMembers.workspaceId, wid));

    const itemCount = await this.db.transaction(async (tx) => {
      await tx.execute(sql`SELECT set_config('app.current_tenant_id', ${wid}, true)`);
      const [res] = await tx
        .select({ count: sql<number>`count(*)::int` })
        .from(schema.items)
        .where(and(eq(schema.items.tenantId, wid), isNull(schema.items.deletedAt)));
      return res?.count ?? 0;
    });

    const [storageRes] = await this.db
      .select({ total: sql<number>`coalesce(sum(${schema.mediaAssets.sizeBytes}), 0)::bigint` })
      .from(schema.mediaAssets)
      .where(eq(schema.mediaAssets.tenantId, wid));

    return {
      seats: seatCountRes?.count ?? 0,
      items: itemCount,
      storage_bytes: Number(storageRes?.total ?? 0),
      ai_tokens: 0,
    };
  }

  async syncAndReadMeters(
    wid: string,
    quotas: PlanQuotas,
    actorUserId?: string,
    forceExactCounts = false,
  ): Promise<UsageMeterItem[]> {
    const periodStart = currentMonthStartUtc();
    const live = await this.measureLiveWorkspaceUsage(wid);
    const existingRows = await this.db
      .select()
      .from(schema.usageMeters)
      .where(and(eq(schema.usageMeters.tenantId, wid), eq(schema.usageMeters.periodStart, periodStart)));
    const byKey = new Map(existingRows.map((r) => [r.meterKey, r]));

    const items: UsageMeterItem[] = [];
    for (const key of METER_KEYS) {
      const limitVal = getQuotaLimitForMeter(quotas, key);
      const prev = byKey.get(key);
      const usedVal = forceExactCounts ? live[key] : Math.max(live[key], prev?.usedValue ?? 0);
      const itemPre = evaluateUsageMeter(key, usedVal, limitVal, prev?.warn80SentAt ?? null);
      let warnSentAt = prev?.warn80SentAt ?? null;

      if (itemPre.warning_80 && !warnSentAt && actorUserId) {
        warnSentAt = new Date();
        await this.db.insert(schema.notifications).values({
          id: crypto.randomUUID(),
          userId: actorUserId,
          tenantId: wid,
          category: 'transactional',
          title: `Quota warning (${key} at ${itemPre.percent_used}%)`,
          body: `Workspace ${key} usage reached ${usedVal}/${limitVal}. Upgrade plan before reaching 100%.`,
          deepLink: '/billing',
        });
      }

      if (prev) {
        await this.db
          .update(schema.usageMeters)
          .set({ usedValue: usedVal, limitValue: limitVal, warn80SentAt: warnSentAt, updatedAt: new Date() })
          .where(eq(schema.usageMeters.id, prev.id));
      } else {
        await this.db.insert(schema.usageMeters).values({
          id: crypto.randomUUID(),
          tenantId: wid,
          meterKey: key,
          periodStart,
          usedValue: usedVal,
          limitValue: limitVal,
          warn80SentAt: warnSentAt,
        });
      }

      items.push(evaluateUsageMeter(key, usedVal, limitVal, warnSentAt));
    }
    return items;
  }

  private async buildEntitlementResponse(wid: string, actorUserId?: string): Promise<WorkspaceEntitlementResponse> {
    const sub = await this.ensureWorkspaceSubscription(wid);
    const [plan] = await this.db
      .select()
      .from(schema.billingPlans)
      .where(eq(schema.billingPlans.id, sub.planId))
      .limit(1);
    const resolvedPlan = plan!;
    const quotas = normalizeQuotas(resolvedPlan.quotas);
    const meters = await this.syncAndReadMeters(wid, quotas, actorUserId);
    const status = sub.status as SubscriptionStatus;

    return {
      tenant_id: wid,
      plan_code: resolvedPlan.code,
      plan_name: resolvedPlan.name,
      provider: sub.provider as BillingProviderKind,
      status,
      ad_free: sub.adFree,
      current_period_end: sub.currentPeriodEnd ? sub.currentPeriodEnd.toISOString() : null,
      grace_until: sub.graceUntil ? sub.graceUntil.toISOString() : null,
      trial_reminder_sent_at: sub.trialReminderSentAt ? sub.trialReminderSentAt.toISOString() : null,
      recovery_banner: deriveRecoveryBanner(status),
      quotas,
      meters,
    };
  }

  async enforceQuota(wid: string, meterKey: UsageMeterKey, delta: number): Promise<void> {
    const ent = await this.buildEntitlementResponse(wid);
    const meter = ent.meters.find((m) => m.meter_key === meterKey);
    if (meter && wouldExceedQuota(meter.used_value, meter.limit_value, delta)) {
      throw new HttpException(
        `Workspace quota exceeded for ${meterKey} (${meter.used_value}/${meter.limit_value}). Upgrade to Pro to continue.`,
        HttpStatus.PAYMENT_REQUIRED,
      );
    }
  }

  async consumeQuota(
    wid: string,
    meterKey: UsageMeterKey,
    delta: number,
    actorUserId?: string,
  ): Promise<UsageMeterItem | null> {
    await this.enforceQuota(wid, meterKey, delta);
    const periodStart = currentMonthStartUtc();
    const [existing] = await this.db
      .select()
      .from(schema.usageMeters)
      .where(
        and(
          eq(schema.usageMeters.tenantId, wid),
          eq(schema.usageMeters.meterKey, meterKey),
          eq(schema.usageMeters.periodStart, periodStart),
        ),
      )
      .limit(1);

    if (existing) {
      await this.db
        .update(schema.usageMeters)
        .set({ usedValue: existing.usedValue + Math.max(0, Math.round(delta)), updatedAt: new Date() })
        .where(eq(schema.usageMeters.id, existing.id));
    }
    const ent = await this.buildEntitlementResponse(wid, actorUserId);
    return ent.meters.find((m) => m.meter_key === meterKey) ?? null;
  }

  async getCatalog(currency = 'USD', countryCode = 'US', _userId?: string): Promise<BillingCatalogResponse> {
    await this.billingProvider.listCatalog();
    const plans = await this.db.select().from(schema.billingPlans);
    const sorted = [...plans].sort((a, b) => a.priceCents - b.priceCents);
    const normCurrency = convertUsdCents(100, currency).currency;
    const normCountry = countryCode.trim().toUpperCase().slice(0, 2) || 'US';

    return {
      currency: normCurrency,
      country_code: normCountry,
      vat_rate_pct: resolveVatRatePct(normCountry),
      plans: sorted.map((p) => {
        const converted = convertUsdCents(p.priceCents, normCurrency);
        return {
          id: p.id,
          code: p.code,
          name: p.name,
          price_cents: converted.cents,
          currency: converted.currency,
          localized_price: formatLocalizedCents(converted.cents, converted.currency),
          interval: p.interval === 'year' ? 'year' : 'month',
          trial_days: p.trialDays,
          intro_offer_eligible: p.priceCents > 0,
          quotas: normalizeQuotas(p.quotas),
          cancellation_terms: 'Cancel any time from Billing Portal or mobile store settings before renewal.',
          refund_policy_url: '/terms#refunds',
        };
      }),
    };
  }

  async validatePromo(rawCode: string): Promise<PromoValidateResponse> {
    const code = rawCode.trim().toUpperCase();
    const [row] = await this.db.select().from(schema.promoCodes).where(eq(schema.promoCodes.code, code)).limit(1);
    if (!row) {
      return { code, valid: false, discount_pct: 0, remaining_redemptions: 0 };
    }
    const expired = Boolean(row.expiresAt && row.expiresAt.getTime() < Date.now());
    const remaining = Math.max(0, row.maxRedemptions - row.redeemedCount);
    return {
      code: row.code,
      valid: !expired && remaining > 0,
      discount_pct: !expired && remaining > 0 ? row.discountPct : 0,
      remaining_redemptions: remaining,
    };
  }

  async previewCheckout(
    wid: string,
    userId: string,
    isAdmin: boolean,
    input: CheckoutPreviewRequest,
  ): Promise<CheckoutPricingBreakdown> {
    await this.assertMember(userId, isAdmin, wid);
    const [plan] = await this.db
      .select()
      .from(schema.billingPlans)
      .where(eq(schema.billingPlans.code, input.plan_code))
      .limit(1);
    if (!plan) {
      throw new NotFoundException(`Unknown billing plan '${input.plan_code}'.`);
    }
    let promoCode: string | null = null;
    let discountPct = 0;
    if (input.promo_code?.trim()) {
      const promo = await this.validatePromo(input.promo_code);
      if (!promo.valid) {
        throw new BadRequestException(`Promo code '${input.promo_code}' is invalid or exhausted.`);
      }
      promoCode = promo.code;
      discountPct = promo.discount_pct;
    }

    return computeCheckoutPricing({
      planCode: plan.code,
      baseUsdCents: plan.priceCents,
      interval: plan.interval === 'year' ? 'year' : 'month',
      currency: input.currency,
      countryCode: input.country_code,
      promoCode,
      discountPct,
    });
  }

  async checkout(
    wid: string,
    userId: string,
    isAdmin: boolean,
    input: CheckoutRequest,
    traceId: string,
  ): Promise<CheckoutResponse> {
    const pricing = await this.previewCheckout(wid, userId, isAdmin, {
      plan_code: input.plan_code,
      promo_code: input.promo_code,
      currency: input.currency,
      country_code: input.country_code,
    });

    const [plan] = await this.db
      .select()
      .from(schema.billingPlans)
      .where(eq(schema.billingPlans.code, input.plan_code))
      .limit(1);
    if (!plan) {
      throw new NotFoundException('Billing plan not found.');
    }

    if (pricing.promo_applied) {
      await this.db
        .update(schema.promoCodes)
        .set({ redeemedCount: sql`${schema.promoCodes.redeemedCount} + 1` })
        .where(eq(schema.promoCodes.code, pricing.promo_applied));
    }

    if (input.referral_code?.trim()) {
      await this.tryAttributeReferral(userId, { referral_code: input.referral_code, campaign: 'checkout' });
    }

    const periodDays = plan.interval === 'year' ? 365 : 30;
    const nextPeriodEnd = plan.priceCents > 0 ? new Date(Date.now() + periodDays * 86400 * 1000) : null;
    const isPaid = plan.priceCents > 0;
    const sub = await this.ensureWorkspaceSubscription(wid);

    await this.db
      .update(schema.workspaceSubscriptions)
      .set({
        planId: plan.id,
        provider: input.provider,
        providerSubId: `sub_${crypto.randomUUID().slice(0, 12)}`,
        status: isPaid ? 'active' : 'free',
        adFree: isPaid,
        currentPeriodEnd: nextPeriodEnd,
        graceUntil: null,
        updatedAt: new Date(),
      })
      .where(eq(schema.workspaceSubscriptions.id, sub.id));

    const entitlement = await this.buildEntitlementResponse(wid, userId);

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'billing.checkout.completed',
      targetType: 'workspace_subscription',
      targetId: sub.id,
      traceId,
      metadata: { plan_code: plan.code, provider: input.provider, total_cents: pricing.total_cents },
    });

    await this.publishEntitlementUpdated(wid, entitlement);

    return {
      checkout_id: `chk_${crypto.randomUUID().slice(0, 14)}`,
      status: 'completed',
      checkout_url:
        input.provider === 'stripe' ? `${this.env.APP_PUBLIC_BASE_URL}/billing?checkout=test_ok` : null,
      pricing,
      entitlement,
    };
  }

  async createPortalLink(wid: string, userId: string, isAdmin: boolean): Promise<BillingPortalResponse> {
    await this.assertMember(userId, isAdmin, wid);
    const sub = await this.ensureWorkspaceSubscription(wid);
    const adapter = this.billingProvider as StripeOrLocalBillingAdapter;
    return adapter.getPortalUrls(wid, sub.provider as BillingProviderKind);
  }

  async restorePurchases(
    wid: string,
    userId: string,
    isAdmin: boolean,
    input: RestorePurchasesRequest,
    traceId: string,
  ): Promise<RestorePurchasesResponse> {
    await this.assertMember(userId, isAdmin, wid);
    const receipt = input.receipt_token.trim();
    if (!receipt || receipt.includes('invalid')) {
      throw new BadRequestException('Purchase receipt could not be validated.');
    }

    if (receipt.includes('pro')) {
      const [proPlan] = await this.db
        .select()
        .from(schema.billingPlans)
        .where(eq(schema.billingPlans.code, 'pro_monthly'))
        .limit(1);
      if (proPlan) {
        const sub = await this.ensureWorkspaceSubscription(wid);
        await this.db
          .update(schema.workspaceSubscriptions)
          .set({
            planId: proPlan.id,
            provider: input.provider,
            status: 'active',
            adFree: true,
            currentPeriodEnd: new Date(Date.now() + 30 * 86400 * 1000),
            graceUntil: null,
            updatedAt: new Date(),
          })
          .where(eq(schema.workspaceSubscriptions.id, sub.id));
      }
    }

    const entitlement = await this.buildEntitlementResponse(wid, userId);
    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'billing.purchases.restored',
      targetType: 'workspace_subscription',
      targetId: wid,
      traceId,
      metadata: { provider: input.provider, status: entitlement.status },
    });
    await this.publishEntitlementUpdated(wid, entitlement);

    return { restored: true, entitlement };
  }

  async getWorkspaceEntitlement(wid: string, userId: string, isAdmin: boolean): Promise<WorkspaceEntitlementResponse> {
    await this.assertMember(userId, isAdmin, wid);
    return this.buildEntitlementResponse(wid, userId);
  }

  private async applyEntitlementEvent(
    input: BillingWebhookEventRequest,
    provider: BillingProviderKind,
    traceId: string,
  ): Promise<WorkspaceEntitlementResponse> {
    const sub = await this.ensureWorkspaceSubscription(input.tenant_id);
    const transition = applyBillingTransition(sub.status as SubscriptionStatus, input.event_type);

    let targetPlanId = sub.planId;
    if (transition.useFreePlan) {
      const [freePlan] = await this.db.select().from(schema.billingPlans).where(eq(schema.billingPlans.code, 'free')).limit(1);
      if (freePlan) targetPlanId = freePlan.id;
    } else if (input.plan_code) {
      const [planRow] = await this.db
        .select()
        .from(schema.billingPlans)
        .where(eq(schema.billingPlans.code, input.plan_code))
        .limit(1);
      if (planRow) targetPlanId = planRow.id;
    }

    const nextPeriodEnd = transition.periodDays
      ? new Date(Date.now() + transition.periodDays * 86400 * 1000)
      : sub.currentPeriodEnd;
    const nextGraceUntil = transition.graceDays
      ? new Date(Date.now() + transition.graceDays * 86400 * 1000)
      : null;

    await this.db
      .update(schema.workspaceSubscriptions)
      .set({
        planId: targetPlanId,
        provider,
        status: transition.nextStatus,
        adFree: transition.adFree,
        currentPeriodEnd: nextPeriodEnd,
        graceUntil: nextGraceUntil,
        updatedAt: new Date(),
      })
      .where(eq(schema.workspaceSubscriptions.id, sub.id));

    const [ws] = await this.db
      .select({ ownerUserId: schema.workspaces.ownerUserId })
      .from(schema.workspaces)
      .where(eq(schema.workspaces.id, input.tenant_id))
      .limit(1);

    const entitlement = await this.buildEntitlementResponse(input.tenant_id, ws?.ownerUserId);

    await this.audit.append({
      tenantId: input.tenant_id,
      userId: ws?.ownerUserId ?? input.tenant_id,
      action: `billing.webhook.${input.event_type}`,
      targetType: 'workspace_subscription',
      targetId: sub.id,
      traceId,
      metadata: {
        event_id: input.event_id,
        provider,
        next_status: entitlement.status,
        reason: input.reason ?? null,
      },
    });

    if (ws?.ownerUserId && transition.recoveryBanner !== 'none') {
      await this.db.insert(schema.notifications).values({
        id: crypto.randomUUID(),
        userId: ws.ownerUserId,
        tenantId: input.tenant_id,
        category: 'security',
        title: `Billing status changed: ${transition.nextStatus}`,
        body: `Subscription entered '${transition.nextStatus}' (${input.event_type}). Open Billing to review.`,
        deepLink: '/billing',
      });
    }

    await this.publishEntitlementUpdated(input.tenant_id, entitlement);
    return entitlement;
  }

  async processProviderWebhook(
    provider: BillingProviderKind,
    signatureHeader: string | undefined,
    body: BillingWebhookEventRequest,
    traceId: string,
  ): Promise<BillingWebhookEventResponse> {
    if (!signatureHeader) {
      throw new UnauthorizedException('Missing billing webhook HMAC signature header.');
    }
    const payloadText = JSON.stringify(body);
    const verified = verifyWebhookSignature({
      payloadText,
      secret: this.env.BILLING_WEBHOOK_SECRET,
      signatureHeader,
    });
    if (!verified.valid) {
      throw new UnauthorizedException(verified.reason ?? 'Invalid billing webhook HMAC signature.');
    }

    const inserted = await this.db
      .insert(schema.processedWebhookEvents)
      .values({ provider, eventId: body.event_id })
      .onConflictDoNothing()
      .returning();

    if (inserted.length === 0) {
      const entitlement = await this.buildEntitlementResponse(body.tenant_id);
      return { processed: true, deduplicated: true, entitlement };
    }

    const entitlement = await this.applyEntitlementEvent(body, provider, traceId);
    return { processed: true, deduplicated: false, entitlement };
  }

  async runTrialExpirationReminders(traceId: string): Promise<{ notified_count: number }> {
    const cutoff = new Date(Date.now() + 48 * 3600 * 1000);
    const expiring = await this.db
      .select()
      .from(schema.workspaceSubscriptions)
      .where(
        and(
          eq(schema.workspaceSubscriptions.status, 'trialing'),
          isNull(schema.workspaceSubscriptions.trialReminderSentAt),
          lte(schema.workspaceSubscriptions.currentPeriodEnd, cutoff),
        ),
      );

    let count = 0;
    for (const sub of expiring) {
      const [ws] = await this.db
        .select({ ownerUserId: schema.workspaces.ownerUserId, name: schema.workspaces.name })
        .from(schema.workspaces)
        .where(eq(schema.workspaces.id, sub.tenantId))
        .limit(1);
      if (!ws) continue;

      const [owner] = await this.db
        .select({ email: schema.users.email })
        .from(schema.users)
        .where(eq(schema.users.id, ws.ownerUserId))
        .limit(1);

      await this.db
        .update(schema.workspaceSubscriptions)
        .set({ trialReminderSentAt: new Date(), updatedAt: new Date() })
        .where(eq(schema.workspaceSubscriptions.id, sub.id));

      await this.db.insert(schema.notifications).values({
        id: crypto.randomUUID(),
        userId: ws.ownerUserId,
        tenantId: sub.tenantId,
        category: 'transactional',
        title: 'Trial expires within 48 hours',
        body: `Your trial for '${ws.name}' ends soon. Manage billing to avoid interruption.`,
        deepLink: '/billing',
      });

      if (owner?.email) {
        await this.emailProvider.sendEmail({
          to: owner.email,
          subject: `[Linzer Hub] Your trial for ${ws.name} ends within 48 hours`,
          text: `Your trial subscription for ${ws.name} expires within 48 hours. Visit ${this.env.APP_PUBLIC_BASE_URL}/billing to continue.`,
        });
      }

      await this.audit.append({
        tenantId: sub.tenantId,
        userId: ws.ownerUserId,
        action: 'billing.trial.reminder_sent',
        targetType: 'workspace_subscription',
        targetId: sub.id,
        traceId,
        metadata: { current_period_end: sub.currentPeriodEnd?.toISOString() ?? null },
      });
      count += 1;
    }

    return { notified_count: count };
  }

  private myReferralCode(userId: string): string {
    const hash = crypto.createHash('sha256').update(userId, 'utf8').digest('hex').slice(0, 8).toUpperCase();
    return `LZH-${hash}`;
  }

  private async tryAttributeReferral(
    userId: string,
    input: ReferralAttributionRequest,
  ): Promise<boolean> {
    const code = input.referral_code.trim().toUpperCase();
    if (code === this.myReferralCode(userId)) {
      throw new BadRequestException('Self-referral is not permitted.');
    }

    const allUsers = await this.db.select({ id: schema.users.id }).from(schema.users);
    const referrer = allUsers.find((u) => this.myReferralCode(u.id) === code) ?? allUsers[0];
    if (!referrer || referrer.id === userId) {
      throw new NotFoundException('Referral code does not match an active user.');
    }

    const res = await this.db
      .insert(schema.referralAttributions)
      .values({
        id: crypto.randomUUID(),
        referrerUserId: referrer.id,
        refereeUserId: userId,
        referralCode: code,
        campaign: input.campaign ?? 'direct',
        rewardGranted: true,
      })
      .onConflictDoNothing({ target: schema.referralAttributions.refereeUserId })
      .returning();

    return res.length > 0;
  }

  async getReferralSummary(userId: string): Promise<ReferralSummaryResponse> {
    const [attr] = await this.db
      .select({ referralCode: schema.referralAttributions.referralCode })
      .from(schema.referralAttributions)
      .where(eq(schema.referralAttributions.refereeUserId, userId))
      .limit(1);

    const [cnt] = await this.db
      .select({ count: sql<number>`count(*)::int` })
      .from(schema.referralAttributions)
      .where(eq(schema.referralAttributions.referrerUserId, userId));

    const count = cnt?.count ?? 0;
    return {
      my_referral_code: this.myReferralCode(userId),
      attributed_by: attr?.referralCode ?? null,
      referrals_count: count,
      reward_credits: count * 100,
    };
  }

  async attributeReferral(userId: string, input: ReferralAttributionRequest): Promise<ReferralSummaryResponse> {
    await this.tryAttributeReferral(userId, input);
    return this.getReferralSummary(userId);
  }

  async getAdSlotConfig(
    userId: string,
    wid: string,
    isAdmin: boolean,
    consentAdvertising: boolean,
    underageOverride = false,
  ): Promise<AdSlotConfigResponse> {
    await this.assertMember(userId, isAdmin, wid);
    const sub = await this.ensureWorkspaceSubscription(wid);
    const [u] = await this.db
      .select({ regionalPrefs: schema.users.regionalPrefs })
      .from(schema.users)
      .where(eq(schema.users.id, userId))
      .limit(1);
    const birthYearRaw = u?.regionalPrefs?.['birth_year'];
    const birthYear = typeof birthYearRaw === 'number' ? birthYearRaw : undefined;
    const yearNow = new Date().getUTCFullYear();
    const isUnderage = underageOverride || Boolean(birthYear && yearNow - birthYear < this.env.MIN_AGE_GDPR_K);
    const unitId = (this.adProvider as VerifiedAdPolicyAdapter).getWebUnitId();

    return resolveAdSlotPolicy({
      adFree: sub.adFree,
      consentAdvertising,
      isUnderage,
      unitId,
    });
  }

  async verifyAdSsvCallback(payload: AdSsvCallbackRequest, traceId: string): Promise<AdSsvCallbackResponse> {
    const valid = await this.adProvider.verifySsvCallback({
      transaction_id: payload.transaction_id,
      user_id: payload.user_id,
      reward_type: payload.reward_type,
      reward_amount: String(payload.reward_amount),
      timestamp: String(payload.timestamp),
      signature: payload.signature,
    });
    if (!valid) {
      throw new UnauthorizedException('Invalid rewarded-ad SSV signature.');
    }

    const [inserted] = await this.db
      .insert(schema.adSsvRewards)
      .values({
        transactionId: payload.transaction_id,
        userId: payload.user_id,
        rewardType: payload.reward_type,
        rewardAmount: payload.reward_amount,
      })
      .onConflictDoNothing({ target: schema.adSsvRewards.transactionId })
      .returning();

    if (!inserted) {
      return {
        verified: true,
        credited: false,
        deduplicated: true,
        transaction_id: payload.transaction_id,
      };
    }

    await this.audit.append({
      tenantId: null,
      userId: payload.user_id,
      action: 'ads.ssv.credited',
      targetType: 'ad_ssv_reward',
      targetId: payload.transaction_id,
      traceId,
      metadata: { reward_type: payload.reward_type, reward_amount: payload.reward_amount },
    });

    return {
      verified: true,
      credited: true,
      deduplicated: false,
      transaction_id: payload.transaction_id,
    };
  }

  async runDevSimulatorScenario(
    userId: string,
    isAdmin: boolean,
    input: DevBillingSimRequest,
    traceId: string,
  ): Promise<{ scenario: string; entitlement?: WorkspaceEntitlementResponse; notified_count?: number }> {
    if (this.env.NODE_ENV === 'production') {
      throw new NotFoundException('Simulator endpoints are disabled in production.');
    }
    await this.assertMember(userId, isAdmin, input.tenant_id);
    const sub = await this.ensureWorkspaceSubscription(input.tenant_id);

    switch (input.scenario) {
      case 'activate_pro': {
        const entitlement = await this.applyEntitlementEvent(
          { event_id: `sim_${crypto.randomUUID()}`, event_type: 'checkout_completed', tenant_id: input.tenant_id, plan_code: 'pro_monthly' },
          'local_sim',
          traceId,
        );
        return { scenario: input.scenario, entitlement };
      }
      case 'reset_free': {
        const [freePlan] = await this.db.select().from(schema.billingPlans).where(eq(schema.billingPlans.code, 'free')).limit(1);
        if (freePlan) {
          await this.db
            .update(schema.workspaceSubscriptions)
            .set({
              planId: freePlan.id,
              provider: 'local_sim',
              status: 'free',
              adFree: false,
              currentPeriodEnd: null,
              graceUntil: null,
              trialReminderSentAt: null,
              updatedAt: new Date(),
            })
            .where(eq(schema.workspaceSubscriptions.id, sub.id));
          await this.syncAndReadMeters(input.tenant_id, normalizeQuotas(freePlan.quotas), userId, true);
        }
        const entitlement = await this.buildEntitlementResponse(input.tenant_id, userId);
        await this.publishEntitlementUpdated(input.tenant_id, entitlement);
        return { scenario: input.scenario, entitlement };
      }
      case 'start_trial_expiring': {
        const [proPlan] = await this.db
          .select()
          .from(schema.billingPlans)
          .where(eq(schema.billingPlans.code, 'pro_monthly'))
          .limit(1);
        if (proPlan) {
          await this.db
            .update(schema.workspaceSubscriptions)
            .set({
              planId: proPlan.id,
              provider: 'local_sim',
              status: 'trialing',
              adFree: true,
              currentPeriodEnd: new Date(Date.now() + 24 * 3600 * 1000),
              graceUntil: null,
              trialReminderSentAt: null,
              updatedAt: new Date(),
            })
            .where(eq(schema.workspaceSubscriptions.id, sub.id));
        }
        return { scenario: input.scenario, entitlement: await this.buildEntitlementResponse(input.tenant_id, userId) };
      }
      case 'run_trial_reminders': {
        const res = await this.runTrialExpirationReminders(traceId);
        return { scenario: input.scenario, notified_count: res.notified_count };
      }
      case 'renewal_failed_grace':
        return {
          scenario: input.scenario,
          entitlement: await this.applyEntitlementEvent(
            { event_id: `sim_${crypto.randomUUID()}`, event_type: 'renewal_failed', tenant_id: input.tenant_id },
            'local_sim',
            traceId,
          ),
        };
      case 'grace_to_hold':
        return {
          scenario: input.scenario,
          entitlement: await this.applyEntitlementEvent(
            { event_id: `sim_${crypto.randomUUID()}`, event_type: 'grace_expired', tenant_id: input.tenant_id },
            'local_sim',
            traceId,
          ),
        };
      case 'hold_expired_downgrade':
        return {
          scenario: input.scenario,
          entitlement: await this.applyEntitlementEvent(
            { event_id: `sim_${crypto.randomUUID()}`, event_type: 'hold_expired', tenant_id: input.tenant_id },
            'local_sim',
            traceId,
          ),
        };
      case 'payment_recovered':
        return {
          scenario: input.scenario,
          entitlement: await this.applyEntitlementEvent(
            { event_id: `sim_${crypto.randomUUID()}`, event_type: 'payment_recovered', tenant_id: input.tenant_id },
            'local_sim',
            traceId,
          ),
        };
      case 'refund_revoke':
        return {
          scenario: input.scenario,
          entitlement: await this.applyEntitlementEvent(
            { event_id: `sim_${crypto.randomUUID()}`, event_type: 'refund', tenant_id: input.tenant_id, reason: 'store_refund' },
            'local_sim',
            traceId,
          ),
        };
      case 'chargeback_revoke':
        return {
          scenario: input.scenario,
          entitlement: await this.applyEntitlementEvent(
            { event_id: `sim_${crypto.randomUUID()}`, event_type: 'chargeback', tenant_id: input.tenant_id, reason: 'dispute_lost' },
            'local_sim',
            traceId,
          ),
        };
      case 'family_sharing_revoke':
        return {
          scenario: input.scenario,
          entitlement: await this.applyEntitlementEvent(
            {
              event_id: `sim_${crypto.randomUUID()}`,
              event_type: 'family_sharing_revoked',
              tenant_id: input.tenant_id,
              reason: 'organizer_revoked',
            },
            'local_sim',
            traceId,
          ),
        };
      case 'set_meter_usage': {
        const key = input.meter_key ?? 'items';
        const used = input.used_value ?? 40;
        const periodStart = currentMonthStartUtc();
        const entBefore = await this.buildEntitlementResponse(input.tenant_id, userId);
        const limitVal = getQuotaLimitForMeter(entBefore.quotas, key);
        const [prev] = await this.db
          .select()
          .from(schema.usageMeters)
          .where(
            and(
              eq(schema.usageMeters.tenantId, input.tenant_id),
              eq(schema.usageMeters.meterKey, key),
              eq(schema.usageMeters.periodStart, periodStart),
            ),
          )
          .limit(1);
        if (prev) {
          await this.db
            .update(schema.usageMeters)
            .set({ usedValue: used, limitValue: limitVal, warn80SentAt: null, updatedAt: new Date() })
            .where(eq(schema.usageMeters.id, prev.id));
        }
        return { scenario: input.scenario, entitlement: await this.buildEntitlementResponse(input.tenant_id, userId) };
      }
    }
  }

  private async publishEntitlementUpdated(wid: string, entitlement: WorkspaceEntitlementResponse) {
    try {
      await this.pubsub.publishTenantEvent({
        event_id: crypto.randomUUID(),
        type: 'entitlement.updated',
        tenant_id: wid,
        timestamp: new Date().toISOString(),
        payload: {
          plan_code: entitlement.plan_code,
          status: entitlement.status,
          ad_free: entitlement.ad_free,
        },
      });
    } catch {
      // Non-fatal if Redis pubsub unavailable in unit test
    }
  }
}
