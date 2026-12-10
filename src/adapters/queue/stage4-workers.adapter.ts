import { Inject, Injectable, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Queue, Worker } from 'bullmq';
import crypto from 'node:crypto';
import Redis from 'ioredis';
import { eq } from 'drizzle-orm';
import type { DlqJobDto } from '@ffapp/contracts';
import type { BlEnv } from '../../config/env.schema';
import { SYSTEM_REPOSITORY, type SystemRepository } from '../../ports';
import { signWebhookPayload } from '../../domain/security/hmac-webhook.policy';
import { decryptColumn } from '../crypto/column-crypto';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';

export const STAGE4_QUEUE_CONFIG = Symbol('STAGE4_QUEUE_CONFIG');

export interface WebhookDeliveryJobPayload {
  deliveryId: string;
  webhookId: string;
  eventName: string;
  payload: Record<string, unknown>;
}

/**
 * BullMQ Stage 4 webhook delivery worker with DLQ persistence and Redis distributed locks (ARC-009, NFR-REL-001).
 */
@Injectable()
export class Stage4WorkersAdapter implements OnModuleInit, OnModuleDestroy {
  private webhookQueue: Queue<WebhookDeliveryJobPayload> | null = null;
  private webhookWorker: Worker<WebhookDeliveryJobPayload> | null = null;
  private lockRedis: Redis | null = null;

  constructor(
    @Inject(STAGE4_QUEUE_CONFIG) private readonly config: Pick<BlEnv, 'REDIS_URL' | 'NODE_ENV' | 'APP_ENCRYPTION_KEY_V1'>,
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
  ) {}

  private get db() {
    return (this.repo as PostgresSystemRepository).getDatabase();
  }

  onModuleInit(): void {
    if (this.config.NODE_ENV === 'test') {
      return;
    }

    this.lockRedis = new Redis(this.config.REDIS_URL, {
      maxRetriesPerRequest: 2,
      lazyConnect: true,
    });

    const u = new URL(this.config.REDIS_URL);
    const connection = {
      host: u.hostname,
      port: Number(u.port || 6379),
      maxRetriesPerRequest: null as number | null,
    };

    this.webhookQueue = new Queue('webhooks', {
      connection,
      defaultJobOptions: {
        attempts: 2,
        backoff: { type: 'exponential', delay: 500 },
        removeOnComplete: 50,
        removeOnFail: 50,
      },
    });

    this.webhookWorker = new Worker<WebhookDeliveryJobPayload>(
      'webhooks',
      async (job) => {
        await this.deliverWebhookAttempt(job.data, (job.attemptsMade ?? 0) + 1);
      },
      { connection, concurrency: 2 },
    );
  }

  async onModuleDestroy(): Promise<void> {
    await this.webhookWorker?.close().catch(() => undefined);
    await this.webhookQueue?.close().catch(() => undefined);
    await this.lockRedis?.quit().catch(() => {
      this.lockRedis?.disconnect();
    });
  }

  async acquireDistributedLock(key: string, ttlMs: number): Promise<boolean> {
    if (!this.lockRedis || this.config.NODE_ENV === 'test') {
      return true;
    }
    if (this.lockRedis.status === 'wait') {
      await this.lockRedis.connect();
    }
    const res = await this.lockRedis.set(`lock:${key}`, '1', 'PX', ttlMs, 'NX');
    return res === 'OK';
  }

  async enqueueWebhookDelivery(data: WebhookDeliveryJobPayload): Promise<void> {
    if (!this.webhookQueue || this.config.NODE_ENV === 'test') {
      return;
    }
    await this.webhookQueue.add('webhook.deliver', data, { jobId: data.deliveryId });
  }

  private async deliverWebhookAttempt(data: WebhookDeliveryJobPayload, attemptNumber: number): Promise<void> {
    const [hook] = await this.db
      .select()
      .from(schema.outboundWebhooks)
      .where(eq(schema.outboundWebhooks.id, data.webhookId))
      .limit(1);

    if (!hook || !hook.isActive) {
      return;
    }

    const secret = decryptColumn(hook.signingSecretCiphertext, this.config.APP_ENCRYPTION_KEY_V1);
    const bodyText = JSON.stringify({
      event: data.eventName,
      delivery_id: data.deliveryId,
      data: data.payload,
      sent_at: new Date().toISOString(),
    });
    const ts = Math.floor(Date.now() / 1000);
    const sig = signWebhookPayload(bodyText, secret, ts);

    try {
      const res = await fetch(hook.url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-linzer-signature': sig,
          'x-linzer-delivery-id': data.deliveryId,
        },
        body: bodyText,
        signal: AbortSignal.timeout(4000),
      });

      await this.db
        .update(schema.webhookDeliveries)
        .set({
          status: res.ok ? 'delivered' : 'failed',
          attemptCount: attemptNumber,
          responseStatus: res.status,
        })
        .where(eq(schema.webhookDeliveries.id, data.deliveryId));

      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : 'Webhook delivery error';
      await this.db
        .update(schema.webhookDeliveries)
        .set({
          status: 'failed',
          attemptCount: attemptNumber,
          nextRetryAt: new Date(Date.now() + 60_000),
        })
        .where(eq(schema.webhookDeliveries.id, data.deliveryId));

      if (attemptNumber >= 2) {
        await this.recordDlqJob({
          queueName: 'webhooks',
          jobType: 'webhook.deliver',
          payload: data as unknown as Record<string, unknown>,
          errorMessage,
          attempts: attemptNumber,
        });
      }
      throw err;
    }
  }

  async recordDlqJob(input: {
    queueName: string;
    jobType: string;
    payload: Record<string, unknown>;
    errorMessage: string;
    attempts: number;
  }): Promise<DlqJobDto> {
    const id = crypto.randomUUID();
    const [row] = await this.db
      .insert(schema.dlqJobs)
      .values({
        id,
        queueName: input.queueName,
        jobType: input.jobType,
        payload: input.payload,
        errorMessage: input.errorMessage,
        attempts: input.attempts,
        status: 'failed',
      })
      .returning();

    return {
      id: row!.id,
      queue_name: row!.queueName,
      job_type: row!.jobType,
      payload: row!.payload,
      error_message: row!.errorMessage,
      attempts: row!.attempts,
      status: row!.status as DlqJobDto['status'],
      created_at: row!.createdAt.toISOString(),
      replayed_at: row!.replayedAt ? row!.replayedAt.toISOString() : null,
    };
  }
}
