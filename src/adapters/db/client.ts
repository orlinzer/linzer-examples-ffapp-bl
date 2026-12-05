import { Injectable, OnModuleDestroy } from '@nestjs/common';
import type { DependencyCheck } from '@ffapp/contracts';
import { count, isNull } from 'drizzle-orm';
import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import type { SystemRepository, SystemSnapshot } from '../../ports';
import * as schema from './schema';

@Injectable()
export class PostgresSystemRepository implements SystemRepository, OnModuleDestroy {
  private readonly pool: Pool;
  private readonly db: NodePgDatabase<typeof schema>;

  constructor(databaseUrl: string) {
    this.pool = new Pool({
      connectionString: databaseUrl,
      max: 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 5000,
      query_timeout: 10000,
    });
    this.db = drizzle(this.pool, { schema });
  }

  async ping(): Promise<DependencyCheck> {
    const start = Date.now();
    try {
      await this.pool.query('SELECT 1');
      return { status: 'ok', latency_ms: Date.now() - start };
    } catch (error) {
      return {
        status: 'down',
        latency_ms: Date.now() - start,
        detail: error instanceof Error ? error.message : 'PostgreSQL connection failed',
      };
    }
  }

  async getSystemSnapshot(): Promise<SystemSnapshot> {
    const [usersRes, wsRes, flags, legalDocs] = await Promise.all([
      this.db.select({ value: count() }).from(schema.users).where(isNull(schema.users.deletedAt)),
      this.db.select({ value: count() }).from(schema.workspaces).where(isNull(schema.workspaces.deletedAt)),
      this.db.select({ key: schema.featureFlags.key, enabled: schema.featureFlags.enabled }).from(schema.featureFlags),
      this.db
        .select({ docType: schema.legalDocuments.docType, version: schema.legalDocuments.version })
        .from(schema.legalDocuments),
    ]);

    return {
      seededPersonas: Number(usersRes[0]?.value ?? 0),
      seededWorkspaces: Number(wsRes[0]?.value ?? 0),
      flags,
      legalDocs,
    };
  }

  getDatabase(): NodePgDatabase<typeof schema> {
    return this.db;
  }

  getPool(): Pool {
    return this.pool;
  }

  async onModuleDestroy(): Promise<void> {
    await this.pool.end();
  }
}
