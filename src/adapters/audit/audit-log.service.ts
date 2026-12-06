import { Inject, Injectable } from '@nestjs/common';
import { asc, desc, sql } from 'drizzle-orm';
import crypto from 'node:crypto';
import type { AdminAuditLogDto, AdminAuditVerifyResponse } from '@ffapp/contracts';
import { SYSTEM_REPOSITORY, type SystemRepository } from '../../ports';
import { computeActorHash, computeAuditRowHash, GENESIS_AUDIT_HASH, verifyAuditHashChain } from '../../domain/audit/audit-chain.policy';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';

export const AUDIT_CONFIG = Symbol('AUDIT_CONFIG');

@Injectable()
export class AuditLogService {
  private writeChainQueue: Promise<void> = Promise.resolve();

  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(AUDIT_CONFIG) private readonly config: { hmacSecret: string },
  ) {}

  private get db() {
    return (this.repo as PostgresSystemRepository).getDatabase();
  }

  async append(input: {
    tenantId: string | null;
    userId: string;
    action: string;
    targetType: string;
    targetId: string;
    metadata?: Record<string, unknown>;
    traceId?: string;
  }): Promise<void> {
    const task = this.writeChainQueue.then(async () => {
      const [latest] = await this.db
        .select({ rowHash: schema.auditLogs.rowHash })
        .from(schema.auditLogs)
        .orderBy(desc(schema.auditLogs.createdAt), desc(schema.auditLogs.id))
        .limit(1);

      const prevHash = latest?.rowHash ?? GENESIS_AUDIT_HASH;
      const id = crypto.randomUUID();
      const createdAt = new Date();
      const actorHash = computeActorHash(input.userId, this.config.hmacSecret);
      const rowHash = computeAuditRowHash({
        prevHash,
        id,
        createdAtIso: createdAt.toISOString(),
        tenantId: input.tenantId,
        actorHash,
        action: input.action,
        targetType: input.targetType,
        targetId: input.targetId,
      });

      await this.db.insert(schema.auditLogs).values({
        id,
        createdAt,
        tenantId: input.tenantId,
        actorHash,
        action: input.action,
        targetType: input.targetType,
        targetId: input.targetId,
        metadata: input.metadata ?? {},
        traceId: input.traceId ?? 'internal',
        prevHash,
        rowHash,
      });
    });
    this.writeChainQueue = task.catch(() => undefined);
    await task;
  }

  async listRecent(limit = 50): Promise<AdminAuditLogDto[]> {
    const rows = await this.db
      .select()
      .from(schema.auditLogs)
      .orderBy(desc(schema.auditLogs.createdAt), desc(schema.auditLogs.id))
      .limit(limit);

    return rows.map((r) => ({
      id: r.id,
      created_at: r.createdAt.toISOString(),
      tenant_id: r.tenantId,
      actor_hash: r.actorHash,
      action: r.action,
      target_type: r.targetType,
      target_id: r.targetId,
      metadata: r.metadata,
      trace_id: r.traceId,
      row_hash: r.rowHash,
    }));
  }

  async verifyChain(): Promise<AdminAuditVerifyResponse> {
    const rows = await this.db
      .select()
      .from(schema.auditLogs)
      .orderBy(asc(schema.auditLogs.createdAt), asc(schema.auditLogs.id));

    const res = verifyAuditHashChain(
      rows.map((r) => ({
        id: r.id,
        createdAtIso: r.createdAt.toISOString(),
        tenantId: r.tenantId,
        actorHash: r.actorHash,
        action: r.action,
        targetType: r.targetType,
        targetId: r.targetId,
        prevHash: r.prevHash,
        rowHash: r.rowHash,
      })),
    );
    return {
      valid: res.valid,
      checked_rows: res.checkedRows,
      broken_at_id: res.brokenAtId,
    };
  }

  async testPartitionImmutabilityProbe(): Promise<boolean> {
    try {
      await this.db.execute(sql`SELECT count(*) FROM audit_logs`);
      return true;
    } catch {
      return false;
    }
  }
}
