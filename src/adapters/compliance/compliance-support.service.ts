import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AcceptLegalRequest,
  CreateReportRequest,
  CreateSupportTicketRequest,
  DlqJobDto,
  FaqArticleDto,
  LegalStatusResponse,
  OssLicenseEntry,
  PublicStatusResponse,
  ResolveReportRequest,
  SupportTicketDto,
  UgcReportDto,
  UpdateConsentRequest,
  UserConsentRecord,
} from '@ffapp/contracts';
import { BadRequestException, ForbiddenException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import { and, asc, desc, eq, sql } from 'drizzle-orm';
import { SYSTEM_REPOSITORY, type SystemRepository } from '../../ports';
import { AuditLogService } from '../audit/audit-log.service';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';
import { Stage4WorkersAdapter } from '../queue/stage4-workers.adapter';

function hashIp(ip: string): string {
  return crypto.createHash('sha256').update(ip || '127.0.0.1', 'utf8').digest('hex').slice(0, 24);
}

@Injectable()
export class ComplianceSupportService {
  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(AuditLogService) private readonly audit: AuditLogService,
    @Inject(Stage4WorkersAdapter) private readonly workers: Stage4WorkersAdapter,
  ) {}

  private get db() {
    return (this.repo as PostgresSystemRepository).getDatabase();
  }

  async getConsent(userId?: string, anonSubjectId?: string): Promise<UserConsentRecord> {
    const [row] = userId
      ? await this.db.select().from(schema.userConsents).where(eq(schema.userConsents.userId, userId)).limit(1)
      : anonSubjectId
        ? await this.db
            .select()
            .from(schema.userConsents)
            .where(eq(schema.userConsents.anonSubjectId, anonSubjectId))
            .limit(1)
        : [];

    return {
      id: row?.id,
      anon_subject_id: row?.anonSubjectId ?? anonSubjectId ?? null,
      essential: true,
      analytics: row?.analytics ?? false,
      replay: row?.replay ?? false,
      advertising: row?.advertising ?? false,
      att_status: row?.attStatus ?? null,
      updated_at: row?.updatedAt.toISOString(),
    };
  }

  async upsertConsent(
    input: UpdateConsentRequest,
    userId?: string,
  ): Promise<UserConsentRecord> {
    if (!userId && !input.anon_subject_id) {
      throw new BadRequestException('Either authenticated user or anon_subject_id is required.');
    }

    const existing = userId
      ? await this.db.select().from(schema.userConsents).where(eq(schema.userConsents.userId, userId)).limit(1)
      : await this.db
          .select()
          .from(schema.userConsents)
          .where(eq(schema.userConsents.anonSubjectId, input.anon_subject_id!))
          .limit(1);

    const now = new Date();
    let row = existing[0];
    if (row) {
      const [updated] = await this.db
        .update(schema.userConsents)
        .set({
          analytics: input.analytics,
          replay: input.replay,
          advertising: input.advertising,
          attStatus: input.att_status ?? row.attStatus,
          updatedAt: now,
        })
        .where(eq(schema.userConsents.id, row.id))
        .returning();
      row = updated;
    } else {
      const [inserted] = await this.db
        .insert(schema.userConsents)
        .values({
          id: crypto.randomUUID(),
          userId: userId ?? null,
          anonSubjectId: userId ? null : input.anon_subject_id ?? null,
          essential: true,
          analytics: input.analytics,
          replay: input.replay,
          advertising: input.advertising,
          attStatus: input.att_status ?? null,
          updatedAt: now,
        })
        .returning();
      row = inserted;
    }

    if (userId) {
      await this.audit.append({
        tenantId: null,
        userId,
        action: 'consent.updated',
        targetType: 'user_consent',
        targetId: row!.id,
        metadata: {
          analytics: row!.analytics,
          replay: row!.replay,
          advertising: row!.advertising,
        },
      });
    }

    return {
      id: row!.id,
      anon_subject_id: row!.anonSubjectId ?? null,
      essential: true,
      analytics: row!.analytics,
      replay: row!.replay,
      advertising: row!.advertising,
      att_status: row!.attStatus ?? null,
      updated_at: row!.updatedAt.toISOString(),
    };
  }

  async getLegalStatus(userId?: string): Promise<LegalStatusResponse> {
    const docs = await this.db
      .select()
      .from(schema.legalDocuments)
      .orderBy(desc(schema.legalDocuments.effectiveAt));

    const latestByType = new Map<string, typeof schema.legalDocuments.$inferSelect>();
    for (const d of docs) {
      if (!latestByType.has(d.docType)) {
        latestByType.set(d.docType, d);
      }
    }

    const acceptances = userId
      ? await this.db
          .select()
          .from(schema.userLegalAcceptances)
          .where(eq(schema.userLegalAcceptances.userId, userId))
      : [];
    const accMap = new Map(acceptances.map((a) => [a.documentId, a.acceptedAt]));

    const resultDocs = Array.from(latestByType.values()).map((d) => ({
      id: d.id,
      doc_type: d.docType as 'terms' | 'privacy',
      version: d.version,
      title: d.docType === 'terms' ? 'Linzer Hub Terms of Service' : 'Linzer Hub Privacy Policy',
      content_md: d.contentMd,
      effective_at: d.effectiveAt.toISOString(),
      requires_reacceptance: d.requiresReacceptance,
      accepted_at: accMap.get(d.id)?.toISOString() ?? null,
    }));

    const pending = userId
      ? resultDocs
          .filter((d) => d.requires_reacceptance && !d.accepted_at)
          .map((d) => d.doc_type)
      : [];

    return {
      documents: resultDocs,
      pending_reacceptance: pending,
    };
  }

  async acceptLegal(
    userId: string,
    input: AcceptLegalRequest,
    ipAddress: string,
    traceId: string,
  ): Promise<LegalStatusResponse> {
    const current = await this.getLegalStatus(userId);
    const ipH = hashIp(ipAddress);

    for (const docType of input.doc_types) {
      const doc = current.documents.find((d) => d.doc_type === docType);
      if (!doc) continue;

      await this.db
        .insert(schema.userLegalAcceptances)
        .values({
          userId,
          documentId: doc.id,
          ipHash: ipH,
        })
        .onConflictDoNothing();

      await this.audit.append({
        tenantId: null,
        userId,
        action: 'legal.accepted',
        targetType: 'legal_document',
        targetId: doc.id,
        metadata: { doc_type: doc.doc_type, version: doc.version },
        traceId,
      });
    }

    return this.getLegalStatus(userId);
  }

  async listOssLicenses(): Promise<OssLicenseEntry[]> {
    const entries: OssLicenseEntry[] = [
      { name: 'nestjs (@nestjs/core, platform-fastify)', version: '11.x', license: 'MIT', scope: 'Backend & Gateway' },
      { name: 'drizzle-orm', version: '0.44.x', license: 'Apache-2.0', scope: 'PostgreSQL ORM (-bl)' },
      { name: 'pg', version: '8.x', license: 'MIT', scope: 'PostgreSQL Driver (-bl)' },
      { name: 'bullmq', version: '5.x', license: 'MIT', scope: 'Background Worker Queue (-bl)' },
      { name: 'ioredis', version: '5.x', license: 'MIT', scope: 'Redis Pub/Sub & Cache' },
      { name: '@node-rs/argon2', version: '2.x', license: 'MIT/Apache-2.0', scope: 'Password Hashing (-bl)' },
      { name: 'jose', version: '6.x', license: 'MIT', scope: 'Ed25519 JWT / JWKS' },
      { name: 'next', version: '15.x', license: 'MIT', scope: 'Web SSR & PWA (-web)' },
      { name: 'react', version: '19.x', license: 'MIT', scope: 'UI Rendering (-web/-desktop/-mobile)' },
      { name: 'zod', version: '3.x', license: 'MIT', scope: 'Schema Contracts (@ffapp/contracts)' },
      { name: 'zustand', version: '5.x', license: 'MIT', scope: 'Client State (@ffapp/core)' },
      { name: 'i18next', version: '25.x', license: 'MIT', scope: 'EN/HE Localization (@ffapp/core)' },
      { name: 'lucide-react', version: '0.5x', license: 'ISC', scope: 'Iconography (@ffapp/ui-web)' },
    ];

    try {
      const pkgPath = path.resolve(process.cwd(), 'package.json');
      if (fs.existsSync(pkgPath)) {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { dependencies?: Record<string, string> };
        for (const [dep, ver] of Object.entries(pkg.dependencies ?? {})) {
          if (!entries.some((e) => e.name.includes(dep))) {
            entries.push({ name: dep, version: String(ver), license: 'MIT/Apache-2.0', scope: 'Runtime Dependency' });
          }
        }
      }
    } catch {
      // Fall back safely to curated SBOM list
    }

    return entries;
  }

  async createReport(reporterId: string, input: CreateReportRequest, traceId: string): Promise<UgcReportDto> {
    const id = crypto.randomUUID();
    const [row] = await this.db
      .insert(schema.ugcReports)
      .values({
        id,
        tenantId: input.tenant_id ?? null,
        reporterId,
        targetType: input.target_type,
        targetId: input.target_id,
        reason: input.reason,
        status: 'open',
      })
      .returning();

    await this.audit.append({
      tenantId: input.tenant_id ?? null,
      userId: reporterId,
      action: 'moderation.report_created',
      targetType: input.target_type,
      targetId: input.target_id,
      metadata: { report_id: id },
      traceId,
    });

    return {
      id: row!.id,
      tenant_id: row!.tenantId ?? null,
      reporter_id: row!.reporterId,
      target_type: row!.targetType as UgcReportDto['target_type'],
      target_id: row!.targetId,
      reason: row!.reason,
      status: row!.status as UgcReportDto['status'],
      moderator_id: row!.moderatorId ?? null,
      resolution_note: row!.resolutionNote ?? null,
      created_at: row!.createdAt.toISOString(),
    };
  }

  async setUserBlock(blockerId: string, blockedId: string, blocked: boolean): Promise<{ blocked: boolean }> {
    if (blockerId === blockedId) {
      throw new BadRequestException('Users cannot block themselves.');
    }
    if (blocked) {
      await this.db
        .insert(schema.userBlocks)
        .values({ blockerId, blockedId })
        .onConflictDoNothing();
      return { blocked: true };
    }
    await this.db
      .delete(schema.userBlocks)
      .where(and(eq(schema.userBlocks.blockerId, blockerId), eq(schema.userBlocks.blockedId, blockedId)));
    return { blocked: false };
  }

  async createSupportTicket(
    input: CreateSupportTicketRequest,
    traceId: string,
    userId?: string,
  ): Promise<SupportTicketDto> {
    let email = 'anonymous@linzerhub.local';
    if (userId) {
      const [u] = await this.db
        .select({ email: schema.users.email })
        .from(schema.users)
        .where(eq(schema.users.id, userId))
        .limit(1);
      if (u?.email) email = u.email;
    }

    const id = crypto.randomUUID();
    const [row] = await this.db
      .insert(schema.supportTickets)
      .values({
        id,
        userId: userId ?? null,
        email,
        subject: input.subject,
        body: input.body,
        appVersion: input.app_version || '0.4.0',
        osInfo: input.os_info || 'web',
        traceId,
        status: 'open',
      })
      .returning();

    return {
      id: row!.id,
      subject: row!.subject,
      body: row!.body,
      app_version: row!.appVersion,
      os_info: row!.osInfo,
      trace_id: row!.traceId,
      status: row!.status as SupportTicketDto['status'],
      created_at: row!.createdAt.toISOString(),
    };
  }

  async searchFaq(q?: string, locale: string = 'en'): Promise<FaqArticleDto[]> {
    const normalizedLocale = locale.startsWith('he') ? 'he' : 'en';
    const trimmed = q?.trim();
    const rows = trimmed
      ? await this.db
          .select()
          .from(schema.faqArticles)
          .where(
            sql`locale = ${normalizedLocale} AND search_vector @@ plainto_tsquery('simple', ${trimmed})`,
          )
          .orderBy(asc(schema.faqArticles.title))
      : await this.db
          .select()
          .from(schema.faqArticles)
          .where(eq(schema.faqArticles.locale, normalizedLocale))
          .orderBy(asc(schema.faqArticles.category), asc(schema.faqArticles.title));

    return rows.map((r) => ({
      id: r.id,
      slug: r.slug,
      locale: r.locale,
      category: r.category,
      title: r.title,
      body_md: r.bodyMd,
    }));
  }

  async getPublicStatus(version: string): Promise<PublicStatusResponse> {
    const dbCheck = await this.repo.ping();
    const snap = await this.repo.getSystemSnapshot().catch(() => ({ flags: [] as Array<{ key: string; enabled: boolean }> }));
    const maintFlag = snap.flags.find((f) => f.key === 'maintenance_mode');
    const maintenanceMode = Boolean(maintFlag?.enabled);

    const incidents = await this.db
      .select()
      .from(schema.statusIncidents)
      .orderBy(desc(schema.statusIncidents.createdAt))
      .limit(10);

    const hasActiveCritical = incidents.some((i) => i.status !== 'resolved' && i.severity === 'critical');
    const overall = dbCheck.status === 'down' || hasActiveCritical ? 'down' : maintenanceMode ? 'degraded' : 'ok';

    return {
      overall,
      maintenance_mode: maintenanceMode,
      version,
      timestamp: new Date().toISOString(),
      incidents: incidents.map((i) => ({
        id: i.id,
        title: i.title,
        severity: i.severity as 'minor' | 'major' | 'critical',
        status: i.status as 'investigating' | 'identified' | 'monitoring' | 'resolved',
        message: i.message,
        created_at: i.createdAt.toISOString(),
        updated_at: i.updatedAt.toISOString(),
      })),
    };
  }

  async adminListModeration(isAdmin: boolean): Promise<UgcReportDto[]> {
    if (!isAdmin) {
      throw new ForbiddenException('System administrator privilege required.');
    }
    const rows = await this.db
      .select()
      .from(schema.ugcReports)
      .orderBy(asc(schema.ugcReports.status), desc(schema.ugcReports.createdAt))
      .limit(50);

    return rows.map((r) => ({
      id: r.id,
      tenant_id: r.tenantId ?? null,
      reporter_id: r.reporterId,
      target_type: r.targetType as UgcReportDto['target_type'],
      target_id: r.targetId,
      reason: r.reason,
      status: r.status as UgcReportDto['status'],
      moderator_id: r.moderatorId ?? null,
      resolution_note: r.resolutionNote ?? null,
      created_at: r.createdAt.toISOString(),
    }));
  }

  async adminResolveModeration(
    isAdmin: boolean,
    moderatorId: string,
    reportId: string,
    input: ResolveReportRequest,
    traceId: string,
  ): Promise<UgcReportDto> {
    if (!isAdmin) {
      throw new ForbiddenException('System administrator privilege required.');
    }
    const [updated] = await this.db
      .update(schema.ugcReports)
      .set({
        status: input.status,
        moderatorId,
        resolutionNote: input.resolution_note,
      })
      .where(eq(schema.ugcReports.id, reportId))
      .returning();

    if (!updated) {
      throw new NotFoundException('Moderation report not found.');
    }

    await this.audit.append({
      tenantId: updated.tenantId ?? null,
      userId: moderatorId,
      action: `moderation.${input.status}`,
      targetType: 'ugc_report',
      targetId: reportId,
      metadata: { resolution_note: input.resolution_note },
      traceId,
    });

    return {
      id: updated.id,
      tenant_id: updated.tenantId ?? null,
      reporter_id: updated.reporterId,
      target_type: updated.targetType as UgcReportDto['target_type'],
      target_id: updated.targetId,
      reason: updated.reason,
      status: updated.status as UgcReportDto['status'],
      moderator_id: updated.moderatorId ?? null,
      resolution_note: updated.resolutionNote ?? null,
      created_at: updated.createdAt.toISOString(),
    };
  }

  async adminListDlq(isAdmin: boolean): Promise<DlqJobDto[]> {
    if (!isAdmin) {
      throw new ForbiddenException('System administrator privilege required.');
    }
    const rows = await this.db
      .select()
      .from(schema.dlqJobs)
      .orderBy(desc(schema.dlqJobs.createdAt))
      .limit(50);

    return rows.map((r) => ({
      id: r.id,
      queue_name: r.queueName,
      job_type: r.jobType,
      payload: r.payload,
      error_message: r.errorMessage,
      attempts: r.attempts,
      status: r.status as DlqJobDto['status'],
      created_at: r.createdAt.toISOString(),
      replayed_at: r.replayedAt ? r.replayedAt.toISOString() : null,
    }));
  }

  async adminReplayDlq(isAdmin: boolean, adminId: string, dlqId: string, traceId: string): Promise<DlqJobDto> {
    if (!isAdmin) {
      throw new ForbiddenException('System administrator privilege required.');
    }

    const [job] = await this.db.select().from(schema.dlqJobs).where(eq(schema.dlqJobs.id, dlqId)).limit(1);
    if (!job) {
      throw new NotFoundException('DLQ job not found.');
    }

    const [updated] = await this.db
      .update(schema.dlqJobs)
      .set({
        status: 'replayed',
        replayedAt: new Date(),
      })
      .where(eq(schema.dlqJobs.id, dlqId))
      .returning();

    if (job.jobType === 'webhook.deliver' && typeof job.payload['webhookId'] === 'string') {
      await this.workers.enqueueWebhookDelivery({
        deliveryId: typeof job.payload['deliveryId'] === 'string' ? job.payload['deliveryId'] : crypto.randomUUID(),
        webhookId: job.payload['webhookId'],
        eventName: typeof job.payload['eventName'] === 'string' ? job.payload['eventName'] : 'dlq.replay',
        payload: (job.payload['payload'] as Record<string, unknown>) ?? {},
      });
    }

    await this.audit.append({
      tenantId: null,
      userId: adminId,
      action: 'admin.dlq_replayed',
      targetType: 'dlq_job',
      targetId: dlqId,
      metadata: { queue_name: job.queueName, job_type: job.jobType },
      traceId,
    });

    return {
      id: updated!.id,
      queue_name: updated!.queueName,
      job_type: updated!.jobType,
      payload: updated!.payload,
      error_message: updated!.errorMessage,
      attempts: updated!.attempts,
      status: updated!.status as DlqJobDto['status'],
      created_at: updated!.createdAt.toISOString(),
      replayed_at: updated!.replayedAt ? updated!.replayedAt.toISOString() : null,
    };
  }
}
