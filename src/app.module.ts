import { Module } from '@nestjs/common';
import { APP_FILTER, APP_GUARD } from '@nestjs/core';
import { LoggerModule } from 'nestjs-pino';
import { PostgresSystemRepository } from './adapters/db/client';
import {
  DeterministicCiLlmMock,
  DevMockOidcAdapter,
  EicarDeterministicScanner,
  HashCiEmbedMock,
  LocalMockAttestationAdapter,
  LocalPushDevSinkAdapter,
  LocalSmsDevSinkAdapter,
  LocalStoreBillingSimAdapter,
  MailpitEmailAdapter,
  TestAdPolicyAdapter,
} from './adapters/providers/stage1-default.adapters';
import { RedisCachePubSubAdapter } from './adapters/redis/redis.adapter';
import { MinioObjectStoreAdapter } from './adapters/storage/minio.adapter';
import { parseBlEnv } from './config/env.schema';
import { BL_APP_META, InternalSystemController } from './internal/controllers/system.controller';
import { BlProblemDetailsFilter } from './internal/filters/problem-details.filter';
import { INTERNAL_TOKEN_CONFIG, InternalServiceTokenGuard } from './internal/guards/internal-token.guard';
import {
  AD_PROVIDER,
  ATTESTATION_PROVIDER,
  AUTH_OIDC_PROVIDER,
  BILLING_PROVIDER,
  CACHE_PUBSUB,
  EMAIL_PROVIDER,
  EMBEDDING_PROVIDER,
  LLM_PROVIDER,
  MALWARE_SCANNER,
  OBJECT_STORE,
  PUSH_PROVIDER,
  SMS_PROVIDER,
  SYSTEM_REPOSITORY,
} from './ports';

const env = parseBlEnv(process.env);

@Module({
  imports: [
    LoggerModule.forRoot({
      pinoHttp: {
        level: env.LOG_LEVEL,
        redact: [
          'req.headers.authorization',
          'req.headers.cookie',
          "req.headers['x-internal-service-token']",
          '*.password',
          '*.secret',
          '*.token',
        ],
      },
    }),
  ],
  controllers: [InternalSystemController],
  providers: [
    {
      provide: INTERNAL_TOKEN_CONFIG,
      useValue: env.INTERNAL_SERVICE_TOKEN,
    },
    {
      provide: BL_APP_META,
      useValue: { version: env.APP_VERSION, nodeEnv: env.NODE_ENV },
    },
    {
      provide: SYSTEM_REPOSITORY,
      useFactory: () => new PostgresSystemRepository(env.DATABASE_URL),
    },
    {
      provide: CACHE_PUBSUB,
      useFactory: () => new RedisCachePubSubAdapter(env.REDIS_URL),
    },
    {
      provide: OBJECT_STORE,
      useFactory: () => new MinioObjectStoreAdapter(env.MINIO_ENDPOINT, env.MINIO_ACCESS_KEY, env.MINIO_SECRET_KEY),
    },
    { provide: BILLING_PROVIDER, useClass: LocalStoreBillingSimAdapter },
    { provide: AUTH_OIDC_PROVIDER, useClass: DevMockOidcAdapter },
    { provide: EMAIL_PROVIDER, useClass: MailpitEmailAdapter },
    { provide: PUSH_PROVIDER, useClass: LocalPushDevSinkAdapter },
    { provide: SMS_PROVIDER, useClass: LocalSmsDevSinkAdapter },
    { provide: AD_PROVIDER, useClass: TestAdPolicyAdapter },
    { provide: ATTESTATION_PROVIDER, useClass: LocalMockAttestationAdapter },
    { provide: MALWARE_SCANNER, useClass: EicarDeterministicScanner },
    { provide: LLM_PROVIDER, useClass: DeterministicCiLlmMock },
    { provide: EMBEDDING_PROVIDER, useClass: HashCiEmbedMock },
    { provide: APP_GUARD, useClass: InternalServiceTokenGuard },
    { provide: APP_FILTER, useClass: BlProblemDetailsFilter },
  ],
})
export class AppModule {}
