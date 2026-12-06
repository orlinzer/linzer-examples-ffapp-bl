import { Inject, Injectable, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Queue, Worker } from 'bullmq';
import crypto from 'node:crypto';
import { eq, sql } from 'drizzle-orm';
import {
  CACHE_PUBSUB,
  MALWARE_SCANNER,
  OBJECT_STORE,
  SYSTEM_REPOSITORY,
  type CachePubSubPort,
  type MalwareScanner,
  type ObjectStore,
  type SystemRepository,
} from '../../ports';
import { renderSafeMarkdown } from '../../domain/items/markdown.policy';
import { parseImportPayload } from '../../domain/items/cursor.policy';
import {
  computeDeterministicBlurHash,
  detectMagicMime,
  stripImageMetadata,
} from '../../domain/items/media.policy';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';
import type { MinioObjectStoreAdapter } from '../storage/minio.adapter';

export const STAGE3_QUEUE_CONFIG = Symbol('STAGE3_QUEUE_CONFIG');

@Injectable()
export class Stage3WorkersAdapter implements OnModuleInit, OnModuleDestroy {
  private mediaQueue: Queue<{ assetId: string }> | null = null;
  private mediaWorker: Worker<{ assetId: string }> | null = null;
  private importQueue: Queue<{ jobId: string; tenantId: string; userId: string; format: 'csv' | 'json'; payload: string }> | null =
    null;
  private importWorker: Worker<{ jobId: string; tenantId: string; userId: string; format: 'csv' | 'json'; payload: string }> | null =
    null;

  constructor(
    @Inject(STAGE3_QUEUE_CONFIG) private readonly config: { redisUrl: string; nodeEnv: string },
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(OBJECT_STORE) private readonly objectStore: ObjectStore,
    @Inject(MALWARE_SCANNER) private readonly scanner: MalwareScanner,
    @Inject(CACHE_PUBSUB) private readonly pubsub: CachePubSubPort,
  ) {}

  private get db() {
    return (this.repo as PostgresSystemRepository).getDatabase();
  }

  private get minio() {
    return this.objectStore as MinioObjectStoreAdapter;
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

    this.mediaQueue = new Queue('media-scan', {
      connection,
      defaultJobOptions: { attempts: 3, backoff: { type: 'exponential', delay: 1000 }, removeOnComplete: 100 },
    });
    this.mediaWorker = new Worker(
      'media-scan',
      async (job) => {
        await this.processMediaAsset(job.data.assetId);
      },
      { connection },
    );

    this.importQueue = new Queue('imports', {
      connection,
      defaultJobOptions: { attempts: 3, backoff: { type: 'exponential', delay: 1000 }, removeOnComplete: 100 },
    });
    this.importWorker = new Worker(
      'imports',
      async (job) => {
        await this.processImportJob(job.data);
      },
      { connection },
    );
  }

  async enqueueOrProcessMedia(assetId: string): Promise<void> {
    if (this.mediaQueue) {
      await this.mediaQueue.add('scan-media', { assetId }, { jobId: `media-${assetId}` });
      // Also await immediate execution helper or let worker run concurrently? Wait up to 2.5s so sync upload/complete callers get scan outcome quickly while worker remains durable!
      const job = await this.mediaQueue.getJob(`media-${assetId}`);
      if (job) {
        for (let i = 0; i < 30; i += 1) {
          const [row] = await this.db
            .select({ scanStatus: schema.mediaAssets.scanStatus })
            .from(schema.mediaAssets)
            .where(eq(schema.mediaAssets.id, assetId))
            .limit(1);
          if (row && row.scanStatus !== 'quarantined' && row.scanStatus !== 'scanning') {
            return;
          }
          await new Promise((r) => setTimeout(r, 100));
        }
      }
      return;
    }
    await this.processMediaAsset(assetId);
  }

  async processMediaAsset(assetId: string): Promise<void> {
    const [asset] = await this.db
      .select()
      .from(schema.mediaAssets)
      .where(eq(schema.mediaAssets.id, assetId))
      .limit(1);
    if (!asset) {
      return;
    }

    await this.db
      .update(schema.mediaAssets)
      .set({ scanStatus: 'scanning' })
      .where(eq(schema.mediaAssets.id, assetId));

    try {
      const rawBytes = await this.minio.getObjectBuffer('ffapp-quarantine', asset.objectKey);
      const scan = await this.scanner.scanBuffer(rawBytes);
      if (!scan.clean) {
        await this.db
          .update(schema.mediaAssets)
          .set({ scanStatus: 'infected' })
          .where(eq(schema.mediaAssets.id, assetId));
        await this.minio.deleteObject('ffapp-quarantine', asset.objectKey).catch(() => undefined);
        await this.pubsub.publishTenantEvent({
          event_id: crypto.randomUUID(),
          type: 'media.infected',
          tenant_id: asset.tenantId,
          timestamp: new Date().toISOString(),
          payload: { asset_id: asset.id, signature: scan.signature ?? 'infected' },
        });
        return;
      }

      const detected = detectMagicMime(rawBytes);
      if (!detected) {
        await this.db
          .update(schema.mediaAssets)
          .set({ scanStatus: 'rejected' })
          .where(eq(schema.mediaAssets.id, assetId));
        await this.minio.deleteObject('ffapp-quarantine', asset.objectKey).catch(() => undefined);
        return;
      }

      const { cleanBytes, stripped } = stripImageMetadata(rawBytes, detected);
      const blurhash = detected.startsWith('image/') ? computeDeterministicBlurHash(cleanBytes) : null;

      await this.minio.putObjectBuffer('ffapp-media', asset.objectKey, Buffer.from(cleanBytes), detected);
      await this.minio.deleteObject('ffapp-quarantine', asset.objectKey).catch(() => undefined);

      await this.db
        .update(schema.mediaAssets)
        .set({
          mimeType: detected,
          sizeBytes: cleanBytes.length,
          blurhash,
          exifStripped: stripped,
          scanStatus: 'available',
        })
        .where(eq(schema.mediaAssets.id, assetId));

      await this.pubsub.publishTenantEvent({
        event_id: crypto.randomUUID(),
        type: 'media.ready',
        tenant_id: asset.tenantId,
        timestamp: new Date().toISOString(),
        payload: { asset_id: asset.id, blurhash, exif_stripped: stripped },
      });
    } catch {
      await this.db
        .update(schema.mediaAssets)
        .set({ scanStatus: 'rejected' })
        .where(eq(schema.mediaAssets.id, assetId));
    }
  }

  async enqueueImport(input: {
    jobId: string;
    tenantId: string;
    userId: string;
    format: 'csv' | 'json';
    payload: string;
  }): Promise<void> {
    if (this.importQueue) {
      await this.importQueue.add('bulk-import', input, { jobId: input.jobId });
      return;
    }
    await this.processImportJob(input);
  }

  async processImportJob(input: {
    jobId: string;
    tenantId: string;
    userId: string;
    format: 'csv' | 'json';
    payload: string;
  }): Promise<void> {
    await this.db
      .update(schema.importExportJobs)
      .set({ status: 'processing', progressPct: 20 })
      .where(eq(schema.importExportJobs.id, input.jobId));

    try {
      const rows = parseImportPayload(input.format, input.payload);
      await this.db.transaction(async (tx) => {
        await tx.execute(sql`SELECT set_config('app.current_tenant_id', ${input.tenantId}, true)`);
        for (const r of rows) {
          await tx.insert(schema.items).values({
            id: crypto.randomUUID(),
            tenantId: input.tenantId,
            authorId: input.userId,
            kind: r.kind,
            title: r.title,
            bodyMarkdown: r.body_markdown,
            bodyHtmlSanitized: renderSafeMarkdown(r.body_markdown),
            visibility: r.visibility,
            status: 'open',
            tags: ['imported'],
          });
        }
      });

      await this.db
        .update(schema.importExportJobs)
        .set({
          status: 'completed',
          progressPct: 100,
          createdItems: rows.length,
          completedAt: new Date(),
        })
        .where(eq(schema.importExportJobs.id, input.jobId));

      await this.pubsub.publishTenantEvent({
        event_id: crypto.randomUUID(),
        type: 'job.progress',
        tenant_id: input.tenantId,
        timestamp: new Date().toISOString(),
        payload: { job_id: input.jobId, status: 'completed', created_items: rows.length },
      });
    } catch (error) {
      await this.db
        .update(schema.importExportJobs)
        .set({
          status: 'failed',
          errorDetail: error instanceof Error ? error.message : 'Bulk import failed',
          completedAt: new Date(),
        })
        .where(eq(schema.importExportJobs.id, input.jobId));
    }
  }

  async onModuleDestroy(): Promise<void> {
    await this.mediaWorker?.close();
    await this.mediaQueue?.close();
    await this.importWorker?.close();
    await this.importQueue?.close();
  }
}
