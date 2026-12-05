import { Inject, Injectable, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Queue, Worker } from 'bullmq';
import { eq } from 'drizzle-orm';
import type { Pool } from 'pg';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import { serializeUserExportCsv, type GdprExportDocument } from '../../domain/auth/export.policy';
import * as schema from '../db/schema';
import type { MinioObjectStoreAdapter } from '../storage/minio.adapter';

export const EXPORT_QUEUE_CONFIG = Symbol('EXPORT_QUEUE_CONFIG');

export interface ExportQueueConfig {
  redisUrl: string;
  nodeEnv: string;
}

/**
 * Core BullMQ async worker queue processing GDPR portability exports (FR-ACCT-005, ARC-009).
 */
@Injectable()
export class ExportWorkerAdapter implements OnModuleInit, OnModuleDestroy {
  private queue: Queue<{ jobId: string; userId: string }> | null = null;
  private worker: Worker<{ jobId: string; userId: string }> | null = null;
  private db: NodePgDatabase<typeof schema> | null = null;
  private objectStore: MinioObjectStoreAdapter | null = null;

  constructor(@Inject(EXPORT_QUEUE_CONFIG) private readonly config: ExportQueueConfig) {}

  attachPersistence(
    db: NodePgDatabase<typeof schema>,
    _pool: Pool,
    objectStore: MinioObjectStoreAdapter,
  ): void {
    this.db = db;
    this.objectStore = objectStore;
  }

  onModuleInit(): void {
    if (this.config.nodeEnv === 'test') {
      return;
    }
    const u = new URL(this.config.redisUrl);
    const connection = {
      host: u.hostname,
      port: Number(u.port || 6379),
      maxRetriesPerRequest: null as number | null,
    };

    this.queue = new Queue('exports', {
      connection,
      defaultJobOptions: {
        attempts: 5,
        backoff: { type: 'exponential', delay: 2000 },
        removeOnComplete: 100,
        removeOnFail: 100,
      },
    });

    this.worker = new Worker(
      'exports',
      async (job) => {
        await this.processExportJob(job.data.jobId, job.data.userId);
      },
      { connection },
    );
  }

  async enqueueExport(jobId: string, userId: string): Promise<void> {
    if (this.queue) {
      await this.queue.add('gdpr-export', { jobId, userId }, { jobId });
      return;
    }
    await this.processExportJob(jobId, userId);
  }

  async processExportJob(jobId: string, userId: string): Promise<void> {
    if (!this.db) {
      return;
    }
    await this.db
      .update(schema.importExportJobs)
      .set({ status: 'processing', progressPct: 25 })
      .where(eq(schema.importExportJobs.id, jobId));

    try {
      const [user] = await this.db.select().from(schema.users).where(eq(schema.users.id, userId)).limit(1);
      if (!user) {
        throw new Error('User not found during GDPR export');
      }

      const memberships = await this.db
        .select({
          id: schema.workspaces.id,
          slug: schema.workspaces.slug,
          name: schema.workspaces.name,
          role: schema.workspaceMembers.role,
        })
        .from(schema.workspaceMembers)
        .innerJoin(schema.workspaces, eq(schema.workspaceMembers.workspaceId, schema.workspaces.id))
        .where(eq(schema.workspaceMembers.userId, userId));

      const userSessions = await this.db
        .select({
          id: schema.sessions.id,
          deviceName: schema.sessions.deviceName,
          ipAddress: schema.sessions.ipAddress,
          lastActiveAt: schema.sessions.lastActiveAt,
        })
        .from(schema.sessions)
        .where(eq(schema.sessions.userId, userId));

      const identities = await this.db
        .select({
          provider: schema.authIdentities.provider,
          providerSubject: schema.authIdentities.providerSubject,
          providerEmail: schema.authIdentities.providerEmail,
        })
        .from(schema.authIdentities)
        .where(eq(schema.authIdentities.userId, userId));

      const doc: GdprExportDocument = {
        exported_at: new Date().toISOString(),
        user: {
          id: user.id,
          email: user.email,
          display_name: user.displayName,
          locale: user.locale,
          timezone: user.timezone,
          is_guest: user.isGuest,
          created_at: user.createdAt.toISOString(),
        },
        workspaces: memberships,
        sessions: userSessions.map((s) => ({
          id: s.id,
          device_name: s.deviceName,
          ip_address: s.ipAddress,
          last_active_at: s.lastActiveAt.toISOString(),
        })),
        linked_identities: identities.map((ident) => ({
          provider: ident.provider,
          provider_subject: ident.providerSubject,
          provider_email: ident.providerEmail,
        })),
      };

      const csvPayload = serializeUserExportCsv(doc);
      const objectKey = `exports/${userId}/${jobId}.json`;

      if (this.objectStore && this.config.nodeEnv !== 'test') {
        try {
          await this.objectStore.putObjectText('ffapp-exports', objectKey, JSON.stringify(doc, null, 2), 'application/json');
          await this.objectStore.putObjectText('ffapp-exports', `exports/${userId}/${jobId}.csv`, csvPayload, 'text/csv');
        } catch {
          // Keep DB payload persisted even if object store is offline
        }
      }

      await this.db
        .update(schema.importExportJobs)
        .set({
          status: 'completed',
          progressPct: 100,
          resultObjectKey: objectKey,
          resultJson: doc as unknown as Record<string, unknown>,
          resultCsv: csvPayload,
          completedAt: new Date(),
        })
        .where(eq(schema.importExportJobs.id, jobId));
    } catch (err) {
      await this.db
        .update(schema.importExportJobs)
        .set({
          status: 'failed',
          errorDetail: err instanceof Error ? err.message : 'Export failed',
          completedAt: new Date(),
        })
        .where(eq(schema.importExportJobs.id, jobId));
    }
  }

  async onModuleDestroy(): Promise<void> {
    await this.worker?.close().catch(() => undefined);
    await this.queue?.close().catch(() => undefined);
  }
}
