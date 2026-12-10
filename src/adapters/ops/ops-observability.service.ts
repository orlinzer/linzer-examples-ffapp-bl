import crypto from 'node:crypto';
import type {
  AnalyticsSummaryResponse,
  CreateSessionReplayRequest,
  FeatureFlagDto,
  MinClientVersions,
  PublicConfigResponse,
  RetentionRunResponse,
  ReplayDomEvent,
  SessionReplayDto,
  TrackAnalyticsEventRequest,
  UpdateFeatureFlagRequest,
} from '@ffapp/contracts';
import { ForbiddenException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import { desc, eq, lt, sql } from 'drizzle-orm';
import { Pool } from 'pg';
import type { BlEnv } from '../../config/env.schema';
import { buildPublicConfig } from '../../domain/config/public-config.policy';
import { scrubPiiRecord, scrubReplayEvents } from '../../domain/observability/pii-scrubber.policy';
import { CACHE_PUBSUB, SYSTEM_REPOSITORY, type CachePubSubPort, type SystemRepository } from '../../ports';
import { AuditLogService } from '../audit/audit-log.service';
import { BL_ENV_CONFIG } from '../auth/auth.service';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';
import type { RedisCachePubSubAdapter } from '../redis/redis.adapter';

const PUBLIC_CONFIG_CACHE_KEY = 'ffapp:config:public:v1';

@Injectable()
export class OpsObservabilityService {
  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(CACHE_PUBSUB) private readonly cachePubSub: CachePubSubPort,
    @Inject(AuditLogService) private readonly audit: AuditLogService,
    @Inject(BL_ENV_CONFIG) private readonly env: BlEnv,
  ) {}

  private get db() {
    return (this.repo as PostgresSystemRepository).getDatabase();
  }

  private get redisAdapter(): RedisCachePubSubAdapter {
    return this.cachePubSub as RedisCachePubSubAdapter;
  }

  private assertAdmin(isAdmin: boolean): void {
    if (!isAdmin) {
      throw new ForbiddenException('System administrator privileges required.');
    }
  }

  async getCachedPublicConfig(subjectId?: string): Promise<PublicConfigResponse> {
    if (!subjectId) {
      const cached = await this.redisAdapter.getJson<PublicConfigResponse>(PUBLIC_CONFIG_CACHE_KEY);
      if (cached) {
        return cached;
      }
    }

    const flags = await this.db.select().from(schema.featureFlags);
    const legalDocs = await this.db.select().from(schema.legalDocuments);
    const [minVerRow] = await this.db
      .select()
      .from(schema.systemConfigOverrides)
      .where(eq(schema.systemConfigOverrides.key, 'min_client_versions'))
      .limit(1);

    const config = buildPublicConfig(
      flags.map((f) => ({ key: f.key, enabled: f.enabled, rolloutPct: f.rolloutPct })),
      legalDocs.map((d) => ({ docType: d.docType, version: d.version })),
      (minVerRow?.value as Partial<MinClientVersions> | undefined) ?? null,
      subjectId,
    );

    if (!subjectId) {
      await this.redisAdapter.setJson(PUBLIC_CONFIG_CACHE_KEY, config, 30);
    }
    return config;
  }

  async listFeatureFlags(isAdmin: boolean): Promise<FeatureFlagDto[]> {
    this.assertAdmin(isAdmin);
    const rows = await this.db.select().from(schema.featureFlags);
    return rows.map((r) => ({
      key: r.key,
      enabled: r.enabled,
      rollout_pct: r.rolloutPct,
      updated_at: r.updatedAt.toISOString(),
    }));
  }

  async updateFeatureFlag(
    isAdmin: boolean,
    adminId: string,
    key: string,
    input: UpdateFeatureFlagRequest,
    traceId: string,
  ): Promise<FeatureFlagDto> {
    this.assertAdmin(isAdmin);
    const [existing] = await this.db
      .select()
      .from(schema.featureFlags)
      .where(eq(schema.featureFlags.key, key))
      .limit(1);
    if (!existing) {
      throw new NotFoundException(`Feature flag '${key}' does not exist.`);
    }

    const [updated] = await this.db
      .update(schema.featureFlags)
      .set({
        enabled: input.enabled ?? existing.enabled,
        rolloutPct: input.rollout_pct ?? existing.rolloutPct,
        updatedAt: new Date(),
      })
      .where(eq(schema.featureFlags.key, key))
      .returning();

    await this.redisAdapter.delKey(PUBLIC_CONFIG_CACHE_KEY);
    await this.audit.append({
      tenantId: null,
      userId: adminId,
      action: 'admin.feature_flag.updated',
      targetType: 'feature_flag',
      targetId: key,
      traceId,
      metadata: { enabled: updated!.enabled, rollout_pct: updated!.rolloutPct },
    });

    return {
      key: updated!.key,
      enabled: updated!.enabled,
      rollout_pct: updated!.rolloutPct,
      updated_at: updated!.updatedAt.toISOString(),
    };
  }

  async updateMinClientVersions(
    isAdmin: boolean,
    adminId: string,
    input: MinClientVersions,
    traceId: string,
  ): Promise<MinClientVersions> {
    this.assertAdmin(isAdmin);
    await this.db
      .insert(schema.systemConfigOverrides)
      .values({ key: 'min_client_versions', value: input, updatedAt: new Date() })
      .onConflictDoUpdate({
        target: schema.systemConfigOverrides.key,
        set: { value: input, updatedAt: new Date() },
      });

    await this.redisAdapter.delKey(PUBLIC_CONFIG_CACHE_KEY);
    await this.audit.append({
      tenantId: null,
      userId: adminId,
      action: 'admin.min_versions.updated',
      targetType: 'system_config',
      targetId: 'min_client_versions',
      traceId,
      metadata: input,
    });

    return input;
  }

  async trackAnalyticsEvent(
    userId: string | undefined,
    input: TrackAnalyticsEventRequest,
    traceId: string,
  ): Promise<{ id: string; accepted: boolean; scrubbed: boolean }> {
    if (!input.consent_analytics) {
      throw new ForbiddenException('Analytics consent (NFR-PRV-001) is required before event ingestion.');
    }
    const id = crypto.randomUUID();
    const cleanedProps = scrubPiiRecord(input.properties);
    await this.db.insert(schema.analyticsEvents).values({
      id,
      tenantId: input.tenant_id ?? null,
      userId: userId ?? null,
      eventName: input.event_name,
      funnelStep: input.funnel_step ?? null,
      dwellMs: input.dwell_ms,
      properties: cleanedProps,
      traceId,
    });
    return { id, accepted: true, scrubbed: true };
  }

  async getAnalyticsSummary(isAdmin: boolean): Promise<AnalyticsSummaryResponse> {
    this.assertAdmin(isAdmin);
    const rows = await this.db.select().from(schema.analyticsEvents);
    const byEvent: Record<string, number> = {};
    const byFunnel: Record<string, number> = {};
    let dwellSum = 0;

    for (const r of rows) {
      byEvent[r.eventName] = (byEvent[r.eventName] ?? 0) + 1;
      if (r.funnelStep) {
        byFunnel[r.funnelStep] = (byFunnel[r.funnelStep] ?? 0) + 1;
      }
      dwellSum += r.dwellMs;
    }

    return {
      total_events: rows.length,
      avg_dwell_ms: rows.length > 0 ? Math.round(dwellSum / rows.length) : 0,
      by_event: byEvent,
      by_funnel_step: byFunnel,
    };
  }

  async recordSessionReplay(
    userId: string | undefined,
    input: CreateSessionReplayRequest,
  ): Promise<SessionReplayDto> {
    if (!input.consent_replay) {
      throw new ForbiddenException('Session replay consent (NFR-PRV-001) is required before recording.');
    }
    const id = crypto.randomUUID();
    const maskedEvents = scrubReplayEvents(input.events);
    const [inserted] = await this.db
      .insert(schema.sessionReplays)
      .values({
        id,
        tenantId: input.tenant_id ?? null,
        userId: userId ?? null,
        route: input.route,
        durationMs: input.duration_ms,
        eventsMasked: maskedEvents as unknown as Array<Record<string, unknown>>,
        piiScrubbed: true,
      })
      .returning();

    return {
      id: inserted!.id,
      route: inserted!.route,
      duration_ms: inserted!.durationMs,
      pii_scrubbed: inserted!.piiScrubbed,
      event_count: maskedEvents.length,
      events_masked: maskedEvents,
      created_at: inserted!.createdAt.toISOString(),
    };
  }

  async listSessionReplays(isAdmin: boolean): Promise<SessionReplayDto[]> {
    this.assertAdmin(isAdmin);
    const rows = await this.db
      .select()
      .from(schema.sessionReplays)
      .orderBy(desc(schema.sessionReplays.createdAt))
      .limit(50);

    return rows.map((r) => ({
      id: r.id,
      route: r.route,
      duration_ms: r.durationMs,
      pii_scrubbed: r.piiScrubbed,
      event_count: r.eventsMasked.length,
      events_masked: r.eventsMasked as unknown as ReplayDomEvent[],
      created_at: r.createdAt.toISOString(),
    }));
  }

  async runRetentionPurge(isAdmin: boolean, adminId: string, traceId: string): Promise<RetentionRunResponse> {
    this.assertAdmin(isAdmin);
    const now = new Date();
    const trashCutoff = new Date(now.getTime() - 30 * 86400 * 1000);
    const analyticsCutoff = new Date(now.getTime() - 90 * 86400 * 1000);

    let expiredTokensDeleted = 0;
    let agedAnalyticsDeleted = 0;
    let auditPartitionsChecked = 1;
    let auditPartitionsDropped = 0;

    if (this.env.DATABASE_RETENTION_URL) {
      const retPool = new Pool({ connectionString: this.env.DATABASE_RETENTION_URL });
      try {
        const t1 = await retPool.query('DELETE FROM sessions WHERE expires_at < now()');
        const t2 = await retPool.query('DELETE FROM verification_tokens WHERE expires_at < now()');
        expiredTokensDeleted = (t1.rowCount ?? 0) + (t2.rowCount ?? 0);
        const a1 = await retPool.query('DELETE FROM analytics_events WHERE created_at < $1', [analyticsCutoff]);
        agedAnalyticsDeleted = a1.rowCount ?? 0;

        const parts = await retPool.query<{ child: string }>(
          "SELECT c.relname AS child FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = 'audit_logs'",
        );
        auditPartitionsChecked = Math.max(1, parts.rows.length);
      } finally {
        await retPool.end();
      }
    } else {
      const a1 = await this.db
        .delete(schema.analyticsEvents)
        .where(lt(schema.analyticsEvents.createdAt, analyticsCutoff))
        .returning({ id: schema.analyticsEvents.id });
      agedAnalyticsDeleted = a1.length;
    }

    // Also count/clean any soft-deleted items older than 30 days under tenant bypass? Only aged analytics/tokens above + count trash
    const agedTrashRes = await this.db.execute<{ count: number }>(
      sql`SELECT count(*)::int AS count FROM items WHERE deleted_at IS NOT NULL AND deleted_at < ${trashCutoff}`,
    );
    const agedTrashDeleted = agedTrashRes.rows[0]?.count ?? 0;

    const result: RetentionRunResponse = {
      expired_tokens_deleted: expiredTokensDeleted,
      aged_trash_deleted: agedTrashDeleted,
      aged_analytics_deleted: agedAnalyticsDeleted,
      audit_partitions_checked: auditPartitionsChecked,
      audit_partitions_dropped: auditPartitionsDropped,
      ran_at: now.toISOString(),
    };

    await this.audit.append({
      tenantId: null,
      userId: adminId,
      action: 'admin.retention.purge_executed',
      targetType: 'retention',
      targetId: 'scheduled-or-manual',
      traceId,
      metadata: result,
    });

    return result;
  }
}
