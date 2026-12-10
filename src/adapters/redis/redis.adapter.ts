import { Injectable, OnModuleDestroy } from '@nestjs/common';
import type { DependencyCheck, WsEventEnvelope } from '@ffapp/contracts';
import Redis from 'ioredis';
import type { CachePubSubPort } from '../../ports';

@Injectable()
export class RedisCachePubSubAdapter implements CachePubSubPort, OnModuleDestroy {
  private readonly redis: Redis;

  constructor(redisUrl: string) {
    this.redis = new Redis(redisUrl, {
      maxRetriesPerRequest: 2,
      enableReadyCheck: true,
      lazyConnect: true,
    });
  }

  async ping(): Promise<DependencyCheck> {
    const start = Date.now();
    try {
      if (this.redis.status === 'wait') {
        await this.redis.connect();
      }
      const pong = await this.redis.ping();
      return {
        status: pong === 'PONG' ? 'ok' : 'degraded',
        latency_ms: Date.now() - start,
      };
    } catch (error) {
      return {
        status: 'down',
        latency_ms: Date.now() - start,
        detail: error instanceof Error ? error.message : 'Redis connection failed',
      };
    }
  }

  async publishTenantEvent(event: WsEventEnvelope): Promise<void> {
    if (this.redis.status === 'wait') {
      await this.redis.connect();
    }
    await this.redis.publish(`pubsub:tenant:${event.tenant_id}`, JSON.stringify(event));
  }

  async getJson<T>(key: string): Promise<T | null> {
    try {
      if (this.redis.status === 'wait') {
        await this.redis.connect();
      }
      const raw = await this.redis.get(key);
      return raw ? (JSON.parse(raw) as T) : null;
    } catch {
      return null;
    }
  }

  async setJson(key: string, value: unknown, ttlSec: number): Promise<void> {
    try {
      if (this.redis.status === 'wait') {
        await this.redis.connect();
      }
      await this.redis.set(key, JSON.stringify(value), 'EX', Math.max(1, ttlSec));
    } catch {
      // Cache write failure degrades gracefully
    }
  }

  async delKey(key: string): Promise<void> {
    try {
      if (this.redis.status === 'wait') {
        await this.redis.connect();
      }
      await this.redis.del(key);
    } catch {
      // Cache delete failure degrades gracefully
    }
  }

  async onModuleDestroy(): Promise<void> {
    await this.redis.quit().catch(() => {
      this.redis.disconnect();
    });
  }
}
