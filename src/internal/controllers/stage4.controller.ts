import {
  AcceptLegalRequestSchema,
  CreateApiKeyRequestSchema,
  CreateReportRequestSchema,
  CreateSupportTicketRequestSchema,
  CreateWebhookRequestSchema,
  PushTokenRegisterRequestSchema,
  ResolveReportRequestSchema,
  UpdateConsentRequestSchema,
  UpdateNotificationPreferencesRequestSchema,
  UpdateWebhookRequestSchema,
} from '@ffapp/contracts';
import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  Inject,
  Param,
  Patch,
  Post,
  Put,
  Query,
  UnauthorizedException,
} from '@nestjs/common';
import { ComplianceSupportService } from '../../adapters/compliance/compliance-support.service';
import { NotificationsAndIntegrationsService } from '../../adapters/notifications/notifications.service';
import { BL_APP_META } from './system.controller';

function requireUserId(userId?: string): string {
  if (!userId) {
    throw new UnauthorizedException('Authentication context required.');
  }
  return userId;
}

@Controller('internal/v1')
export class Stage4InternalController {
  constructor(
    @Inject(ComplianceSupportService) private readonly compliance: ComplianceSupportService,
    @Inject(NotificationsAndIntegrationsService) private readonly notif: NotificationsAndIntegrationsService,
    @Inject(BL_APP_META) private readonly appMeta: { version: string; nodeEnv: string },
  ) {}

  @Get('consent')
  getConsent(@Headers('x-auth-user-id') userId?: string, @Query('anon_subject_id') anonId?: string) {
    return this.compliance.getConsent(userId, anonId);
  }

  @Put('consent')
  upsertConsent(@Headers('x-auth-user-id') userId: string | undefined, @Body() body: unknown) {
    const parsed = UpdateConsentRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid consent payload');
    }
    return this.compliance.upsertConsent(parsed.data, userId);
  }

  @Get('legal/current')
  getLegalCurrent(@Headers('x-auth-user-id') userId?: string) {
    return this.compliance.getLegalStatus(userId);
  }

  @Post('legal/accept')
  acceptLegal(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-forwarded-for') ip: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Body() body: unknown,
  ) {
    const uid = requireUserId(userId);
    const parsed = AcceptLegalRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid legal acceptance payload');
    }
    return this.compliance.acceptLegal(uid, parsed.data, ip || '127.0.0.1', traceId || 'trace-legal');
  }

  @Get('licenses')
  getLicenses() {
    return this.compliance.listOssLicenses();
  }

  @Post('reports')
  createReport(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Body() body: unknown,
  ) {
    const uid = requireUserId(userId);
    const parsed = CreateReportRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid report payload');
    }
    return this.compliance.createReport(uid, parsed.data, traceId || 'trace-report');
  }

  @Post('users/:uid/block')
  blockUser(@Headers('x-auth-user-id') userId: string | undefined, @Param('uid') targetId: string) {
    return this.compliance.setUserBlock(requireUserId(userId), targetId, true);
  }

  @Delete('users/:uid/block')
  unblockUser(@Headers('x-auth-user-id') userId: string | undefined, @Param('uid') targetId: string) {
    return this.compliance.setUserBlock(requireUserId(userId), targetId, false);
  }

  @Post('support/tickets')
  createTicket(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Body() body: unknown,
  ) {
    const parsed = CreateSupportTicketRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid support ticket payload');
    }
    return this.compliance.createSupportTicket(parsed.data, traceId || 'trace-support', userId);
  }

  @Get('faq')
  searchFaq(@Query('q') q?: string, @Query('locale') locale?: string) {
    return this.compliance.searchFaq(q, locale || 'en');
  }

  @Get('status')
  getStatus() {
    return this.compliance.getPublicStatus(this.appMeta.version);
  }

  @Get('notifications')
  listNotifications(@Headers('x-auth-user-id') userId: string | undefined, @Query('unread_only') unreadOnly?: string) {
    return this.notif.listNotifications(requireUserId(userId), unreadOnly === 'true');
  }

  @Patch('notifications/:nid')
  markRead(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Param('nid') nid: string,
    @Body() body: { read?: boolean },
  ) {
    return this.notif.markNotificationRead(requireUserId(userId), nid, body?.read !== false);
  }

  @Post('notifications/read-all')
  markAllRead(@Headers('x-auth-user-id') userId: string | undefined) {
    return this.notif.markAllRead(requireUserId(userId));
  }

  @Get('notifications/preferences')
  getNotifPrefs(@Headers('x-auth-user-id') userId: string | undefined) {
    return this.notif.getNotificationPreferences(requireUserId(userId));
  }

  @Put('notifications/preferences')
  updateNotifPrefs(@Headers('x-auth-user-id') userId: string | undefined, @Body() body: unknown) {
    const uid = requireUserId(userId);
    const parsed = UpdateNotificationPreferencesRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid notification preferences');
    }
    return this.notif.updateNotificationPreferences(uid, parsed.data);
  }

  @Get('push-tokens/vapid-public-key')
  getVapidPublicKey() {
    return this.notif.getVapidPublicKey();
  }

  @Get('push-tokens')
  listPushTokens(@Headers('x-auth-user-id') userId: string | undefined) {
    return this.notif.listPushTokens(requireUserId(userId));
  }

  @Post('push-tokens')
  registerPushToken(@Headers('x-auth-user-id') userId: string | undefined, @Body() body: unknown) {
    const uid = requireUserId(userId);
    const parsed = PushTokenRegisterRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid push token payload');
    }
    return this.notif.registerPushToken(uid, parsed.data);
  }

  @Delete('push-tokens/:tid')
  revokePushToken(@Headers('x-auth-user-id') userId: string | undefined, @Param('tid') tid: string) {
    return this.notif.revokePushToken(requireUserId(userId), tid);
  }

  @Post('unsubscribe/:token')
  oneClickUnsubscribe(@Param('token') token: string) {
    return this.notif.oneClickUnsubscribe(token);
  }

  @Post('webhooks/email-bounce')
  emailBounceWebhook(
    @Headers('x-webhook-signature') sig: string | undefined,
    @Body() body: { event_id?: string; email?: string; reason?: string },
  ) {
    if (!body?.event_id || !body?.email) {
      throw new BadRequestException('event_id and email are required.');
    }
    return this.notif.processInboundEmailBounce({
      event_id: body.event_id,
      email: body.email,
      reason: body.reason || 'hard_bounce',
      rawBody: JSON.stringify(body),
      signatureHeader: sig,
      skipSignatureCheck: false,
    });
  }

  @Post('webhooks/inbound')
  inboundWebhook(
    @Headers('x-webhook-signature') sig: string | undefined,
    @Body() body: { provider?: string; event_id?: string },
  ) {
    if (!body?.event_id || !sig) {
      throw new BadRequestException('event_id and x-webhook-signature are required.');
    }
    return this.notif.processSignedInboundWebhook({
      provider: body.provider || 'generic',
      event_id: body.event_id,
      rawBody: JSON.stringify(body),
      signatureHeader: sig,
    });
  }

  @Post('dev/simulators/push')
  simPush(
    @Body()
    body: {
      user_id: string;
      category?: 'security' | 'workspace' | 'transactional' | 'marketing' | 'system';
      title: string;
      body: string;
      deep_link?: string;
      simulate_dead_token?: boolean;
      minute_utc_override?: number;
    },
  ) {
    if (this.appMeta.nodeEnv === 'production') {
      throw new BadRequestException('Dev simulators disabled in production.');
    }
    return this.notif.dispatchDevPushNotification({
      user_id: body.user_id,
      category: body.category || 'transactional',
      title: body.title,
      body: body.body,
      deep_link: body.deep_link,
      simulate_dead_token: body.simulate_dead_token,
      minute_utc_override: body.minute_utc_override,
    });
  }

  @Post('dev/simulators/email-bounce')
  simEmailBounce(@Body() body: { event_id?: string; email: string; reason?: string }) {
    if (this.appMeta.nodeEnv === 'production') {
      throw new BadRequestException('Dev simulators disabled in production.');
    }
    return this.notif.processInboundEmailBounce({
      event_id: body.event_id || `bounce-${Date.now()}`,
      email: body.email,
      reason: body.reason || 'hard_bounce',
      rawBody: JSON.stringify(body),
      skipSignatureCheck: true,
    });
  }

  @Get('workspaces/:wid/api-keys')
  listApiKeys(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.notif.listApiKeys(requireUserId(userId), isAdmin === 'true', wid);
  }

  @Post('workspaces/:wid/api-keys')
  createApiKey(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Body() body: unknown,
  ) {
    const uid = requireUserId(userId);
    const parsed = CreateApiKeyRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid API key payload');
    }
    return this.notif.createApiKey(uid, isAdmin === 'true', wid, parsed.data, traceId || 'trace-apikey');
  }

  @Delete('workspaces/:wid/api-keys/:kid')
  revokeApiKey(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('kid') kid: string,
  ) {
    return this.notif.revokeApiKey(requireUserId(userId), isAdmin === 'true', wid, kid, traceId || 'trace-apikey');
  }

  @Get('workspaces/:wid/webhooks')
  listWebhooks(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
  ) {
    return this.notif.listWebhooks(requireUserId(userId), isAdmin === 'true', wid);
  }

  @Post('workspaces/:wid/webhooks')
  createWebhook(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Body() body: unknown,
  ) {
    const uid = requireUserId(userId);
    const parsed = CreateWebhookRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid webhook payload');
    }
    return this.notif.createWebhook(uid, isAdmin === 'true', wid, parsed.data, traceId || 'trace-webhook');
  }

  @Patch('workspaces/:wid/webhooks/:whid')
  updateWebhook(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Param('wid') wid: string,
    @Param('whid') whid: string,
    @Body() body: unknown,
  ) {
    const uid = requireUserId(userId);
    const parsed = UpdateWebhookRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid webhook update payload');
    }
    return this.notif.updateWebhook(uid, isAdmin === 'true', wid, whid, parsed.data);
  }

  @Delete('workspaces/:wid/webhooks/:whid')
  deleteWebhook(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('wid') wid: string,
    @Param('whid') whid: string,
  ) {
    return this.notif.deleteWebhook(requireUserId(userId), isAdmin === 'true', wid, whid, traceId || 'trace-webhook');
  }

  @Get('admin/moderation')
  adminModeration(@Headers('x-auth-is-admin') isAdmin?: string) {
    return this.compliance.adminListModeration(isAdmin === 'true');
  }

  @Post('admin/moderation/:id/resolve')
  adminResolveModeration(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('id') id: string,
    @Body() body: unknown,
  ) {
    const uid = requireUserId(userId);
    const parsed = ResolveReportRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid resolution payload');
    }
    return this.compliance.adminResolveModeration(isAdmin === 'true', uid, id, parsed.data, traceId || 'trace-mod');
  }

  @Get('admin/dlq')
  adminDlq(@Headers('x-auth-is-admin') isAdmin?: string) {
    return this.compliance.adminListDlq(isAdmin === 'true');
  }

  @Post('admin/dlq/:id/replay')
  adminReplayDlq(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('id') id: string,
  ) {
    return this.compliance.adminReplayDlq(isAdmin === 'true', requireUserId(userId), id, traceId || 'trace-dlq');
  }
}
