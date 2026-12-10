import crypto from 'node:crypto';
import type {
  ApiKeySummary,
  CreateApiKeyRequest,
  CreateApiKeyResponse,
  CreateWebhookRequest,
  NotificationCenterPreferences,
  NotificationItemDto,
  NotificationListResponse,
  OutboundWebhookSummary,
  PushTokenRecord,
  PushTokenRegisterRequest,
  UpdateNotificationPreferencesRequest,
  UpdateWebhookRequest,
} from '@ffapp/contracts';
import {
  BadRequestException,
  ForbiddenException,
  Inject,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { and, desc, eq, isNull } from 'drizzle-orm';
import type { BlEnv } from '../../config/env.schema';
import { createUnsubscribeToken, isWithinQuietHours, selectDeliveryChannels, verifyUnsubscribeToken } from '../../domain/notifications/delivery.policy';
import { verifyWebhookSignature } from '../../domain/security/hmac-webhook.policy';
import { validateOutboundWebhookUrl } from '../../domain/security/ssrf.policy';
import { EMAIL_PROVIDER, PUSH_PROVIDER, SYSTEM_REPOSITORY, type EmailProvider, type PushProvider, type SystemRepository } from '../../ports';
import { AuditLogService } from '../audit/audit-log.service';
import { BL_ENV_CONFIG } from '../auth/auth.service';
import { encryptColumn } from '../crypto/column-crypto';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';
import { Stage4WorkersAdapter } from '../queue/stage4-workers.adapter';

function sha256Buf(v: string): Buffer {
  return crypto.createHash('sha256').update(v, 'utf8').digest();
}

@Injectable()
export class NotificationsAndIntegrationsService {
  private readonly ephemeralVapidPublicKey: string;

  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(EMAIL_PROVIDER) private readonly emailProvider: EmailProvider,
    @Inject(PUSH_PROVIDER) private readonly pushProvider: PushProvider,
    @Inject(AuditLogService) private readonly audit: AuditLogService,
    @Inject(Stage4WorkersAdapter) private readonly workers: Stage4WorkersAdapter,
    @Inject(BL_ENV_CONFIG) private readonly env: BlEnv,
  ) {
    // Ephemeral runtime-generated P-256 public key so zero hardcoded key material exists in repo (FR-NOTF-001)
    const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    this.ephemeralVapidPublicKey = publicKey
      .export({ type: 'spki', format: 'der' })
      .toString('base64url')
      .slice(0, 88);
  }

  private get db() {
    return (this.repo as PostgresSystemRepository).getDatabase();
  }

  private async assertTenantManage(userId: string, isAdmin: boolean, workspaceId: string): Promise<void> {
    if (isAdmin) return;
    const [m] = await this.db
      .select({ role: schema.workspaceMembers.role })
      .from(schema.workspaceMembers)
      .where(and(eq(schema.workspaceMembers.workspaceId, workspaceId), eq(schema.workspaceMembers.userId, userId)))
      .limit(1);

    if (!m || (m.role !== 'owner' && m.role !== 'admin')) {
      throw new ForbiddenException('Workspace owner or admin role required for keys/webhooks.');
    }
  }

  getVapidPublicKey(): { public_key: string } {
    return { public_key: this.ephemeralVapidPublicKey };
  }

  async listNotifications(userId: string, unreadOnly = false): Promise<NotificationListResponse> {
    const allRows = await this.db
      .select()
      .from(schema.notifications)
      .where(eq(schema.notifications.userId, userId))
      .orderBy(desc(schema.notifications.createdAt))
      .limit(50);

    const unreadCount = allRows.filter((r) => !r.readAt).length;
    const filtered = unreadOnly ? allRows.filter((r) => !r.readAt) : allRows;

    return {
      items: filtered.map((r) => ({
        id: r.id,
        category: r.category as NotificationItemDto['category'],
        title: r.title,
        body: r.body,
        deep_link: r.deepLink,
        read_at: r.readAt ? r.readAt.toISOString() : null,
        created_at: r.createdAt.toISOString(),
      })),
      unread_count: unreadCount,
    };
  }

  async markNotificationRead(userId: string, notificationId: string, read = true): Promise<NotificationItemDto> {
    const [updated] = await this.db
      .update(schema.notifications)
      .set({ readAt: read ? new Date() : null })
      .where(and(eq(schema.notifications.id, notificationId), eq(schema.notifications.userId, userId)))
      .returning();

    if (!updated) {
      throw new NotFoundException('Notification not found.');
    }

    return {
      id: updated.id,
      category: updated.category as NotificationItemDto['category'],
      title: updated.title,
      body: updated.body,
      deep_link: updated.deepLink,
      read_at: updated.readAt ? updated.readAt.toISOString() : null,
      created_at: updated.createdAt.toISOString(),
    };
  }

  async markAllRead(userId: string): Promise<{ updated_count: number }> {
    const rows = await this.db
      .update(schema.notifications)
      .set({ readAt: new Date() })
      .where(and(eq(schema.notifications.userId, userId), isNull(schema.notifications.readAt)))
      .returning({ id: schema.notifications.id });
    return { updated_count: rows.length };
  }

  async getNotificationPreferences(userId: string): Promise<NotificationCenterPreferences> {
    const [pref] = await this.db
      .select()
      .from(schema.notificationPreferences)
      .where(eq(schema.notificationPreferences.userId, userId))
      .limit(1);

    const token = createUnsubscribeToken(userId, this.env.AUDIT_HMAC_SECRET);
    const rules = pref?.channelRules ?? { push: true, email: true, in_app: true, sms_fallback: false };

    return {
      channel_rules: rules,
      quiet_start: pref?.quietStart ?? null,
      quiet_end: pref?.quietEnd ?? null,
      timezone: pref?.timezone ?? 'UTC',
      marketing_unsubscribed: pref?.marketingUnsubscribed ?? false,
      one_click_unsubscribe_url: `${this.env.APP_PUBLIC_BASE_URL}/api/v1/unsubscribe/${encodeURIComponent(token)}`,
    };
  }

  async updateNotificationPreferences(
    userId: string,
    input: UpdateNotificationPreferencesRequest,
  ): Promise<NotificationCenterPreferences> {
    const current = await this.getNotificationPreferences(userId);
    const nextRules = input.channel_rules ?? current.channel_rules;
    const nextQuietStart = input.quiet_start !== undefined ? input.quiet_start : current.quiet_start;
    const nextQuietEnd = input.quiet_end !== undefined ? input.quiet_end : current.quiet_end;
    const nextTz = input.timezone ?? current.timezone;
    const nextUnsub =
      input.marketing_unsubscribed !== undefined ? input.marketing_unsubscribed : current.marketing_unsubscribed;

    const existing = await this.db
      .select({ userId: schema.notificationPreferences.userId })
      .from(schema.notificationPreferences)
      .where(eq(schema.notificationPreferences.userId, userId))
      .limit(1);

    if (existing.length > 0) {
      await this.db
        .update(schema.notificationPreferences)
        .set({
          channelRules: nextRules,
          quietStart: nextQuietStart,
          quietEnd: nextQuietEnd,
          timezone: nextTz,
          marketingUnsubscribed: nextUnsub,
          updatedAt: new Date(),
        })
        .where(eq(schema.notificationPreferences.userId, userId));
    } else {
      await this.db.insert(schema.notificationPreferences).values({
        userId,
        channelRules: nextRules,
        quietStart: nextQuietStart,
        quietEnd: nextQuietEnd,
        timezone: nextTz,
        marketingUnsubscribed: nextUnsub,
        updatedAt: new Date(),
      });
    }

    return this.getNotificationPreferences(userId);
  }

  async oneClickUnsubscribe(token: string): Promise<{ unsubscribed: boolean }> {
    const userId = verifyUnsubscribeToken(token, this.env.AUDIT_HMAC_SECRET);
    if (!userId) {
      throw new UnauthorizedException('Invalid RFC 8058 unsubscribe token.');
    }
    await this.updateNotificationPreferences(userId, { marketing_unsubscribed: true });
    return { unsubscribed: true };
  }

  async listPushTokens(userId: string): Promise<PushTokenRecord[]> {
    const rows = await this.db
      .select()
      .from(schema.pushTokens)
      .where(eq(schema.pushTokens.userId, userId))
      .orderBy(desc(schema.pushTokens.lastSeenAt));

    return rows.map((r) => ({
      id: r.id,
      platform: r.platform as PushTokenRecord['platform'],
      token_preview: `${r.token.slice(0, 10)}...`,
      last_seen_at: r.lastSeenAt.toISOString(),
      revoked_at: r.revokedAt ? r.revokedAt.toISOString() : null,
    }));
  }

  async registerPushToken(userId: string, input: PushTokenRegisterRequest): Promise<PushTokenRecord> {
    const existing = await this.db
      .select()
      .from(schema.pushTokens)
      .where(eq(schema.pushTokens.token, input.token))
      .limit(1);

    const now = new Date();
    let row = existing[0];
    if (row) {
      const [updated] = await this.db
        .update(schema.pushTokens)
        .set({ userId, platform: input.platform, lastSeenAt: now, revokedAt: null })
        .where(eq(schema.pushTokens.id, row.id))
        .returning();
      row = updated;
    } else {
      const [inserted] = await this.db
        .insert(schema.pushTokens)
        .values({
          id: crypto.randomUUID(),
          userId,
          platform: input.platform,
          token: input.token,
          lastSeenAt: now,
        })
        .returning();
      row = inserted;
    }

    return {
      id: row!.id,
      platform: row!.platform as PushTokenRecord['platform'],
      token_preview: `${row!.token.slice(0, 10)}...`,
      last_seen_at: row!.lastSeenAt.toISOString(),
      revoked_at: null,
    };
  }

  async revokePushToken(userId: string, tokenId: string): Promise<{ revoked: boolean }> {
    const rows = await this.db
      .update(schema.pushTokens)
      .set({ revokedAt: new Date() })
      .where(and(eq(schema.pushTokens.id, tokenId), eq(schema.pushTokens.userId, userId)))
      .returning({ id: schema.pushTokens.id });
    return { revoked: rows.length > 0 };
  }

  async revokeAllPushTokensForUser(userId: string): Promise<void> {
    await this.db
      .update(schema.pushTokens)
      .set({ revokedAt: new Date() })
      .where(and(eq(schema.pushTokens.userId, userId), isNull(schema.pushTokens.revokedAt)));
  }

  async dispatchDevPushNotification(input: {
    user_id: string;
    category: 'security' | 'workspace' | 'transactional' | 'marketing' | 'system';
    title: string;
    body: string;
    deep_link?: string;
    simulate_dead_token?: boolean;
    minute_utc_override?: number;
  }): Promise<{
    notification: NotificationItemDto;
    delivered_channels: { push: boolean; email: boolean; in_app: boolean; sms_fallback: boolean };
    pruned_tokens: number;
  }> {
    const [u] = await this.db.select().from(schema.users).where(eq(schema.users.id, input.user_id)).limit(1);
    if (!u) {
      throw new NotFoundException('Target user not found.');
    }

    const prefs = await this.getNotificationPreferences(input.user_id);
    const suppressed = await this.db
      .select({ email: schema.emailSuppressions.email })
      .from(schema.emailSuppressions)
      .where(eq(schema.emailSuppressions.email, u.email.toLowerCase()))
      .limit(1);

    const nowDate = new Date();
    const minuteUtc = input.minute_utc_override ?? nowDate.getUTCHours() * 60 + nowDate.getUTCMinutes();
    const inQuiet = isWithinQuietHours({
      minuteOfDayUtc: minuteUtc,
      quietStart: prefs.quiet_start,
      quietEnd: prefs.quiet_end,
    });

    const delivered = selectDeliveryChannels({
      category: input.category,
      inQuietHours: inQuiet,
      marketingUnsubscribed: prefs.marketing_unsubscribed,
      channelRules: prefs.channel_rules,
      emailSuppressed: suppressed.length > 0,
    });

    const notifId = crypto.randomUUID();
    const [created] = await this.db
      .insert(schema.notifications)
      .values({
        id: notifId,
        userId: input.user_id,
        category: input.category,
        title: input.title,
        body: input.body,
        deepLink: input.deep_link || '/',
      })
      .returning();

    let pruned = 0;
    const activeTokens = await this.db
      .select()
      .from(schema.pushTokens)
      .where(and(eq(schema.pushTokens.userId, input.user_id), isNull(schema.pushTokens.revokedAt)));

    if (input.simulate_dead_token && activeTokens.length > 0) {
      for (const t of activeTokens) {
        await this.db.delete(schema.pushTokens).where(eq(schema.pushTokens.id, t.id));
        pruned += 1;
      }
    } else if (delivered.push) {
      for (const t of activeTokens) {
        await this.pushProvider.sendPush({ token: t.token, title: input.title, body: input.body });
      }
    }

    if (delivered.email && prefs.one_click_unsubscribe_url) {
      await this.emailProvider.sendEmail({
        to: u.email,
        subject: input.title,
        text: `${input.body}\nUnsubscribe anytime: ${prefs.one_click_unsubscribe_url}`,
        headers: {
          'List-Unsubscribe': `<${prefs.one_click_unsubscribe_url}>`,
          'List-Unsubscribe-Post': 'List-Unsubscribe=One-Click',
        },
      });
    }

    return {
      notification: {
        id: created!.id,
        category: created!.category as NotificationItemDto['category'],
        title: created!.title,
        body: created!.body,
        deep_link: created!.deepLink,
        read_at: null,
        created_at: created!.createdAt.toISOString(),
      },
      delivered_channels: delivered,
      pruned_tokens: pruned,
    };
  }

  async processInboundEmailBounce(input: {
    event_id: string;
    email: string;
    reason: string;
    rawBody: string;
    signatureHeader?: string;
    skipSignatureCheck?: boolean;
  }): Promise<{ deduplicated: boolean; suppressed: boolean }> {
    if (!input.skipSignatureCheck) {
      if (!input.signatureHeader) {
        throw new UnauthorizedException('Missing webhook signature header.');
      }
      const verified = verifyWebhookSignature({
        payloadText: input.rawBody,
        secret: this.env.INBOUND_WEBHOOK_SECRET,
        signatureHeader: input.signatureHeader,
      });
      if (!verified.valid) {
        throw new UnauthorizedException(verified.reason || 'Invalid webhook HMAC signature.');
      }
    }

    const insertedEvent = await this.db
      .insert(schema.processedWebhookEvents)
      .values({
        provider: 'email_bounce',
        eventId: input.event_id,
      })
      .onConflictDoNothing()
      .returning({ eventId: schema.processedWebhookEvents.eventId });

    if (insertedEvent.length === 0) {
      return { deduplicated: true, suppressed: false };
    }

    await this.db
      .insert(schema.emailSuppressions)
      .values({
        email: input.email.trim().toLowerCase(),
        reason: input.reason || 'hard_bounce',
      })
      .onConflictDoNothing();

    return { deduplicated: false, suppressed: true };
  }

  async processSignedInboundWebhook(input: {
    provider: string;
    event_id: string;
    rawBody: string;
    signatureHeader: string;
  }): Promise<{ accepted: boolean; deduplicated: boolean }> {
    const verified = verifyWebhookSignature({
      payloadText: input.rawBody,
      secret: this.env.INBOUND_WEBHOOK_SECRET,
      signatureHeader: input.signatureHeader,
    });
    if (!verified.valid) {
      throw new UnauthorizedException(verified.reason || 'Invalid webhook signature.');
    }

    const inserted = await this.db
      .insert(schema.processedWebhookEvents)
      .values({
        provider: input.provider || 'generic',
        eventId: input.event_id,
      })
      .onConflictDoNothing()
      .returning({ eventId: schema.processedWebhookEvents.eventId });

    return {
      accepted: true,
      deduplicated: inserted.length === 0,
    };
  }

  async listApiKeys(userId: string, isAdmin: boolean, workspaceId: string): Promise<ApiKeySummary[]> {
    await this.assertTenantManage(userId, isAdmin, workspaceId);
    const rows = await this.db
      .select()
      .from(schema.apiKeys)
      .where(eq(schema.apiKeys.tenantId, workspaceId))
      .orderBy(desc(schema.apiKeys.createdAt));

    return rows.map((r) => ({
      id: r.id,
      tenant_id: r.tenantId,
      name: r.name,
      prefix: r.prefix,
      scopes: r.scopes as ApiKeySummary['scopes'],
      last_used_at: r.lastUsedAt ? r.lastUsedAt.toISOString() : null,
      expires_at: r.expiresAt ? r.expiresAt.toISOString() : null,
      revoked_at: r.revokedAt ? r.revokedAt.toISOString() : null,
      created_at: r.createdAt.toISOString(),
    }));
  }

  async createApiKey(
    userId: string,
    isAdmin: boolean,
    workspaceId: string,
    input: CreateApiKeyRequest,
    traceId: string,
  ): Promise<CreateApiKeyResponse> {
    await this.assertTenantManage(userId, isAdmin, workspaceId);
    const rawSecret = crypto.randomBytes(24).toString('base64url');
    const prefix = `lzh_live_${rawSecret.slice(0, 8)}`;
    const plaintextKey = `${prefix}.${rawSecret.slice(8)}`;
    const keyId = crypto.randomUUID();
    const expiresAt = input.expires_in_days
      ? new Date(Date.now() + input.expires_in_days * 24 * 60 * 60 * 1000)
      : null;

    const [row] = await this.db
      .insert(schema.apiKeys)
      .values({
        id: keyId,
        tenantId: workspaceId,
        createdBy: userId,
        name: input.name,
        prefix,
        keyHash: sha256Buf(plaintextKey),
        scopes: input.scopes,
        expiresAt,
      })
      .returning();

    await this.audit.append({
      tenantId: workspaceId,
      userId,
      action: 'api_key.created',
      targetType: 'api_key',
      targetId: keyId,
      metadata: { prefix, scopes: input.scopes },
      traceId,
    });

    return {
      api_key: {
        id: row!.id,
        tenant_id: row!.tenantId,
        name: row!.name,
        prefix: row!.prefix,
        scopes: row!.scopes as ApiKeySummary['scopes'],
        last_used_at: null,
        expires_at: row!.expiresAt ? row!.expiresAt.toISOString() : null,
        revoked_at: null,
        created_at: row!.createdAt.toISOString(),
      },
      plaintext_key: plaintextKey,
    };
  }

  async revokeApiKey(
    userId: string,
    isAdmin: boolean,
    workspaceId: string,
    keyId: string,
    traceId: string,
  ): Promise<{ revoked: boolean }> {
    await this.assertTenantManage(userId, isAdmin, workspaceId);
    const rows = await this.db
      .update(schema.apiKeys)
      .set({ revokedAt: new Date() })
      .where(and(eq(schema.apiKeys.id, keyId), eq(schema.apiKeys.tenantId, workspaceId)))
      .returning({ id: schema.apiKeys.id });

    if (rows.length === 0) {
      throw new NotFoundException('API key not found.');
    }

    await this.audit.append({
      tenantId: workspaceId,
      userId,
      action: 'api_key.revoked',
      targetType: 'api_key',
      targetId: keyId,
      traceId,
    });
    return { revoked: true };
  }

  async listWebhooks(userId: string, isAdmin: boolean, workspaceId: string): Promise<OutboundWebhookSummary[]> {
    await this.assertTenantManage(userId, isAdmin, workspaceId);
    const rows = await this.db
      .select()
      .from(schema.outboundWebhooks)
      .where(eq(schema.outboundWebhooks.tenantId, workspaceId))
      .orderBy(desc(schema.outboundWebhooks.createdAt));

    return rows.map((r) => ({
      id: r.id,
      tenant_id: r.tenantId,
      url: r.url,
      events: r.events,
      is_active: r.isActive,
      created_at: r.createdAt.toISOString(),
    }));
  }

  async createWebhook(
    userId: string,
    isAdmin: boolean,
    workspaceId: string,
    input: CreateWebhookRequest,
    traceId: string,
  ): Promise<OutboundWebhookSummary & { signing_secret_prefix: string }> {
    await this.assertTenantManage(userId, isAdmin, workspaceId);
    const urlCheck = validateOutboundWebhookUrl(input.url);
    if (!urlCheck.valid) {
      throw new BadRequestException(urlCheck.reason || 'Invalid outbound webhook URL.');
    }

    const secret = crypto.randomBytes(24).toString('base64url');
    const ciphertext = encryptColumn(secret, this.env.APP_ENCRYPTION_KEY_V1);
    const webhookId = crypto.randomUUID();

    const [row] = await this.db
      .insert(schema.outboundWebhooks)
      .values({
        id: webhookId,
        tenantId: workspaceId,
        url: input.url,
        signingSecretCiphertext: ciphertext,
        events: input.events,
        isActive: true,
      })
      .returning();

    const deliveryId = crypto.randomUUID();
    await this.db.insert(schema.webhookDeliveries).values({
      id: deliveryId,
      webhookId,
      eventId: crypto.randomUUID(),
      payload: { webhook_id: webhookId, event: 'webhook.registered' },
      status: 'queued',
    });
    await this.workers.enqueueWebhookDelivery({
      deliveryId,
      webhookId,
      eventName: 'webhook.registered',
      payload: { workspace_id: workspaceId },
    });

    await this.audit.append({
      tenantId: workspaceId,
      userId,
      action: 'webhook.created',
      targetType: 'outbound_webhook',
      targetId: webhookId,
      metadata: { url: input.url, events: input.events },
      traceId,
    });

    return {
      id: row!.id,
      tenant_id: row!.tenantId,
      url: row!.url,
      events: row!.events,
      is_active: row!.isActive,
      created_at: row!.createdAt.toISOString(),
      signing_secret_prefix: secret.slice(0, 8),
    };
  }

  async updateWebhook(
    userId: string,
    isAdmin: boolean,
    workspaceId: string,
    webhookId: string,
    input: UpdateWebhookRequest,
  ): Promise<OutboundWebhookSummary> {
    await this.assertTenantManage(userId, isAdmin, workspaceId);
    if (input.url) {
      const check = validateOutboundWebhookUrl(input.url);
      if (!check.valid) {
        throw new BadRequestException(check.reason || 'Invalid outbound webhook URL.');
      }
    }

    const [existing] = await this.db
      .select()
      .from(schema.outboundWebhooks)
      .where(and(eq(schema.outboundWebhooks.id, webhookId), eq(schema.outboundWebhooks.tenantId, workspaceId)))
      .limit(1);

    if (!existing) {
      throw new NotFoundException('Webhook not found.');
    }

    const [updated] = await this.db
      .update(schema.outboundWebhooks)
      .set({
        url: input.url ?? existing.url,
        events: input.events ?? existing.events,
        isActive: input.is_active ?? existing.isActive,
      })
      .where(eq(schema.outboundWebhooks.id, webhookId))
      .returning();

    return {
      id: updated!.id,
      tenant_id: updated!.tenantId,
      url: updated!.url,
      events: updated!.events,
      is_active: updated!.isActive,
      created_at: updated!.createdAt.toISOString(),
    };
  }

  async deleteWebhook(
    userId: string,
    isAdmin: boolean,
    workspaceId: string,
    webhookId: string,
    traceId: string,
  ): Promise<{ deleted: boolean }> {
    await this.assertTenantManage(userId, isAdmin, workspaceId);
    const rows = await this.db
      .delete(schema.outboundWebhooks)
      .where(and(eq(schema.outboundWebhooks.id, webhookId), eq(schema.outboundWebhooks.tenantId, workspaceId)))
      .returning({ id: schema.outboundWebhooks.id });
    if (rows.length === 0) {
      throw new NotFoundException('Webhook not found.');
    }
    await this.audit.append({
      tenantId: workspaceId,
      userId,
      action: 'webhook.deleted',
      targetType: 'outbound_webhook',
      targetId: webhookId,
      traceId,
    });
    return { deleted: true };
  }
}
