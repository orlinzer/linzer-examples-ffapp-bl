import { Controller, Get, Inject, Optional, Query, Res } from '@nestjs/common';
import type {
  HealthResponse,
  PublicConfigResponse,
  ReadinessResponse,
  SystemMetaResponse,
} from '@ffapp/contracts';
import type { FastifyReply } from 'fastify';
import { OpsObservabilityService } from '../../adapters/ops/ops-observability.service';
import { buildPublicConfig } from '../../domain/config/public-config.policy';
import { evaluateOverallReadiness } from '../../domain/system/readiness.policy';
import {
  CACHE_PUBSUB,
  OBJECT_STORE,
  SYSTEM_REPOSITORY,
  type CachePubSubPort,
  type ObjectStore,
  type SystemRepository,
} from '../../ports';

export const BL_APP_META = Symbol('BL_APP_META');

@Controller('internal/v1')
export class InternalSystemController {
  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly systemRepo: SystemRepository,
    @Inject(CACHE_PUBSUB) private readonly cachePubSub: CachePubSubPort,
    @Inject(OBJECT_STORE) private readonly objectStore: ObjectStore,
    @Inject(BL_APP_META) private readonly appMeta: { version: string; nodeEnv: string },
    @Optional() @Inject(OpsObservabilityService) private readonly ops?: OpsObservabilityService,
  ) {}

  @Get('healthz')
  healthz(): HealthResponse {
    return {
      status: 'ok',
      service: 'linzer-examples-ffapp-bl',
      version: this.appMeta.version,
      timestamp: new Date().toISOString(),
    };
  }

  @Get('readyz')
  async readyz(@Res({ passthrough: true }) reply: FastifyReply): Promise<ReadinessResponse> {
    const [postgres, redis, minio] = await Promise.all([
      this.systemRepo.ping(),
      this.cachePubSub.ping(),
      this.objectStore.ping(),
    ]);

    const checks = { postgres, redis, minio };
    const status = evaluateOverallReadiness(checks);
    if (status === 'down') {
      reply.status(503);
    }

    return {
      status,
      service: 'linzer-examples-ffapp-bl',
      version: this.appMeta.version,
      timestamp: new Date().toISOString(),
      checks,
    };
  }

  @Get('meta')
  async meta(): Promise<SystemMetaResponse> {
    let seededPersonas = 0;
    let seededWorkspaces = 0;
    try {
      const snap = await this.systemRepo.getSystemSnapshot();
      seededPersonas = snap.seededPersonas;
      seededWorkspaces = snap.seededWorkspaces;
    } catch {
      // Tables may not exist yet before first migration/seed
    }

    return {
      product: 'Linzer Hub',
      service: 'linzer-examples-ffapp-bl',
      version: this.appMeta.version,
      stage: 'stage-7a',
      environment: this.appMeta.nodeEnv,
      architecture: {
        gateway: 'linzer-examples-ffapp-gw',
        business_logic: 'linzer-examples-ffapp-bl',
        shared: 'linzer-examples-ffapp-shared',
        edge_proxy: 'nginx',
      },
      seeded_personas: seededPersonas,
      seeded_workspaces: seededWorkspaces,
      timestamp: new Date().toISOString(),
    };
  }

  @Get('config')
  async config(@Query('subject_id') subjectId?: string): Promise<PublicConfigResponse> {
    try {
      if (this.ops) {
        return await this.ops.getCachedPublicConfig(subjectId);
      }
      const snap = await this.systemRepo.getSystemSnapshot();
      return buildPublicConfig(snap.flags, snap.legalDocs);
    } catch {
      return buildPublicConfig([], []);
    }
  }
}
