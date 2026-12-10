import {
  CreateSessionReplayRequestSchema,
  MinClientVersionsSchema,
  TrackAnalyticsEventRequestSchema,
  UpdateFeatureFlagRequestSchema,
} from '@ffapp/contracts';
import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Header,
  Headers,
  HttpCode,
  Inject,
  Param,
  Patch,
  Post,
  Put,
  UnauthorizedException,
} from '@nestjs/common';
import { BlMetricsService } from '../../adapters/observability/metrics.service';
import { OpsObservabilityService } from '../../adapters/ops/ops-observability.service';

function requireUserId(userId?: string): string {
  if (!userId) {
    throw new UnauthorizedException('Authentication context required.');
  }
  return userId;
}

@Controller()
export class OpsInternalController {
  constructor(
    @Inject(BlMetricsService) private readonly metrics: BlMetricsService,
    @Inject(OpsObservabilityService) private readonly ops: OpsObservabilityService,
  ) {}

  @Get('metrics')
  @Header('content-type', 'text/plain; version=0.0.4; charset=utf-8')
  getMetrics(): string {
    return this.metrics.renderPrometheusMetrics();
  }

  @Post('internal/v1/analytics/events')
  trackAnalytics(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Body() body: unknown,
  ) {
    const parsed = TrackAnalyticsEventRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid analytics payload');
    }
    return this.ops.trackAnalyticsEvent(userId, parsed.data, traceId || 'trace-analytics');
  }

  @Post('internal/v1/replays')
  recordReplay(@Headers('x-auth-user-id') userId: string | undefined, @Body() body: unknown) {
    const parsed = CreateSessionReplayRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid session replay payload');
    }
    return this.ops.recordSessionReplay(userId, parsed.data);
  }

  @Get('internal/v1/admin/flags')
  listFlags(@Headers('x-auth-is-admin') isAdmin?: string) {
    return this.ops.listFeatureFlags(isAdmin === 'true');
  }

  @Patch('internal/v1/admin/flags/:key')
  updateFlag(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Param('key') key: string,
    @Body() body: unknown,
  ) {
    const parsed = UpdateFeatureFlagRequestSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid feature flag payload');
    }
    return this.ops.updateFeatureFlag(isAdmin === 'true', requireUserId(userId), key, parsed.data, traceId || 'trace-flag');
  }

  @Put('internal/v1/admin/min-versions')
  updateMinVersions(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
    @Body() body: unknown,
  ) {
    const parsed = MinClientVersionsSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.issues[0]?.message ?? 'Invalid minimum client versions payload');
    }
    return this.ops.updateMinClientVersions(isAdmin === 'true', requireUserId(userId), parsed.data, traceId || 'trace-minver');
  }

  @Get('internal/v1/admin/analytics/summary')
  getAnalyticsSummary(@Headers('x-auth-is-admin') isAdmin?: string) {
    return this.ops.getAnalyticsSummary(isAdmin === 'true');
  }

  @Get('internal/v1/admin/replays')
  listReplays(@Headers('x-auth-is-admin') isAdmin?: string) {
    return this.ops.listSessionReplays(isAdmin === 'true');
  }

  @Post('internal/v1/admin/retention/run')
  @HttpCode(200)
  runRetention(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Headers('x-auth-is-admin') isAdmin: string | undefined,
    @Headers('x-request-id') traceId: string | undefined,
  ) {
    return this.ops.runRetentionPurge(isAdmin === 'true', requireUserId(userId), traceId || 'trace-retention');
  }
}
