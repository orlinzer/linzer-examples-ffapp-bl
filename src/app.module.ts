import { Module } from '@nestjs/common';
import { APP_FILTER, APP_GUARD, APP_INTERCEPTOR } from '@nestjs/core';
import { LoggerModule } from 'nestjs-pino';
import { AuthService, BL_ENV_CONFIG } from './adapters/auth/auth.service';
import { AUDIT_CONFIG, AuditLogService } from './adapters/audit/audit-log.service';
import { AiRagService } from './adapters/ai/ai-rag.service';
import { OllamaEmbeddingAdapter, OllamaLlmAdapter } from './adapters/ai/ollama-providers.adapter';
import { VerifiedAdPolicyAdapter } from './adapters/billing/ad-policy.adapter';
import { StripeOrLocalBillingAdapter } from './adapters/billing/billing-provider.adapter';
import { BillingService } from './adapters/billing/billing.service';
import { ComplianceSupportService } from './adapters/compliance/compliance-support.service';
import { JwksService } from './adapters/crypto/jwks.service';
import { PasskeyAdapter } from './adapters/crypto/passkey.adapter';
import { PostgresSystemRepository } from './adapters/db/client';
import { MailpitSmtpAdapter } from './adapters/email/mailpit-smtp.adapter';
import { ExtensionsService } from './adapters/extensions/extensions.service';
import { NotificationsAndIntegrationsService } from './adapters/notifications/notifications.service';
import { BlMetricsInterceptor, BlMetricsService } from './adapters/observability/metrics.service';
import { MockOidcAdapter } from './adapters/oidc/mock-oidc.adapter';
import { OpsObservabilityService } from './adapters/ops/ops-observability.service';
import { ApnsFcmPushAdapter } from './adapters/push/apns-fcm-push.adapter';
import {
  LocalStoreBillingSimAdapter,
  TestAdPolicyAdapter,
} from './adapters/providers/stage1-default.adapters';
import { EXPORT_QUEUE_CONFIG, ExportWorkerAdapter } from './adapters/queue/export-worker.adapter';
import { STAGE3_QUEUE_CONFIG, Stage3WorkersAdapter } from './adapters/queue/stage3-workers.adapter';
import { STAGE4_QUEUE_CONFIG, Stage4WorkersAdapter } from './adapters/queue/stage4-workers.adapter';
import { RedisCachePubSubAdapter } from './adapters/redis/redis.adapter';
import { RtcService } from './adapters/rtc/rtc.service';
import { TurnstileAttestationAdapter } from './adapters/security/attestation.adapter';
import { MalwareScannerAdapter } from './adapters/security/malware-scanner.adapter';
import { DevSmsAdapter } from './adapters/sms/dev-sms.adapter';
import { MinioObjectStoreAdapter } from './adapters/storage/minio.adapter';
import { WorkspaceService } from './adapters/workspace/workspace.service';
import { parseBlEnv } from './config/env.schema';
import { AccountInternalController } from './internal/controllers/account.controller';
import { AdminInternalController } from './internal/controllers/admin.controller';
import { AiInternalController } from './internal/controllers/ai.controller';
import { AuthInternalController } from './internal/controllers/auth.controller';
import { BillingInternalController } from './internal/controllers/billing.controller';
import { ExtensionsInternalController } from './internal/controllers/extensions.controller';
import { OpsInternalController } from './internal/controllers/ops.controller';
import { RtcInternalController } from './internal/controllers/rtc.controller';
import { Stage4InternalController } from './internal/controllers/stage4.controller';
import { BL_APP_META, InternalSystemController } from './internal/controllers/system.controller';
import { WorkspaceInternalController } from './internal/controllers/workspace.controller';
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
          '*.new_password',
          '*.secret',
          '*.token',
          '*.refresh_token',
          '*.access_token',
        ],
      },
    }),
  ],
  controllers: [
    InternalSystemController,
    AuthInternalController,
    AccountInternalController,
    WorkspaceInternalController,
    AdminInternalController,
    Stage4InternalController,
    BillingInternalController,
    OpsInternalController,
    AiInternalController,
    RtcInternalController,
    ExtensionsInternalController,
  ],
  providers: [
    {
      provide: BL_ENV_CONFIG,
      useValue: env,
    },
    {
      provide: INTERNAL_TOKEN_CONFIG,
      useValue: env.INTERNAL_SERVICE_TOKEN,
    },
    {
      provide: BL_APP_META,
      useValue: { version: env.APP_VERSION, nodeEnv: env.NODE_ENV },
    },
    {
      provide: EXPORT_QUEUE_CONFIG,
      useValue: { redisUrl: env.REDIS_URL, nodeEnv: env.NODE_ENV },
    },
    {
      provide: STAGE3_QUEUE_CONFIG,
      useValue: { redisUrl: env.REDIS_URL, nodeEnv: env.NODE_ENV },
    },
    {
      provide: STAGE4_QUEUE_CONFIG,
      useValue: {
        REDIS_URL: env.REDIS_URL,
        NODE_ENV: env.NODE_ENV,
        APP_ENCRYPTION_KEY_V1: env.APP_ENCRYPTION_KEY_V1,
      },
    },
    {
      provide: AUDIT_CONFIG,
      useValue: { hmacSecret: env.AUDIT_HMAC_SECRET },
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
    {
      provide: BILLING_PROVIDER,
      useFactory: () => new StripeOrLocalBillingAdapter(env.APP_PUBLIC_BASE_URL, env.STRIPE_TEST_SECRET_KEY),
    },
    {
      provide: MockOidcAdapter,
      useFactory: () => new MockOidcAdapter(env.INTERNAL_SERVICE_TOKEN, env.APP_PUBLIC_BASE_URL, env.NODE_ENV),
    },
    { provide: AUTH_OIDC_PROVIDER, useExisting: MockOidcAdapter },
    {
      provide: MailpitSmtpAdapter,
      useFactory: () =>
        new MailpitSmtpAdapter({
          host: env.SMTP_HOST,
          port: env.SMTP_PORT,
          from: env.SMTP_FROM,
          nodeEnv: env.NODE_ENV,
        }),
    },
    { provide: EMAIL_PROVIDER, useExisting: MailpitSmtpAdapter },
    {
      provide: ApnsFcmPushAdapter,
      useFactory: () => new ApnsFcmPushAdapter(env.NODE_ENV),
    },
    { provide: PUSH_PROVIDER, useExisting: ApnsFcmPushAdapter },
    {
      provide: DevSmsAdapter,
      useFactory: () =>
        new DevSmsAdapter({
          redisUrl: env.REDIS_URL,
          allowedCountries: env.SMS_ALLOWED_COUNTRIES.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean),
          nodeEnv: env.NODE_ENV,
        }),
    },
    { provide: SMS_PROVIDER, useExisting: DevSmsAdapter },
    {
      provide: AD_PROVIDER,
      useFactory: () =>
        new VerifiedAdPolicyAdapter(env.AD_SSV_SECRET, env.AD_UNIT_ID_WEB, env.AD_UNIT_ID_MOBILE, env.NODE_ENV),
    },
    {
      provide: ATTESTATION_PROVIDER,
      useFactory: () => new TurnstileAttestationAdapter(env.TURNSTILE_SECRET_KEY, env.NODE_ENV),
    },
    {
      provide: MALWARE_SCANNER,
      useFactory: () => new MalwareScannerAdapter({ clamavHost: env.CLAMAV_HOST, clamavPort: env.CLAMAV_PORT }),
    },
    {
      provide: LLM_PROVIDER,
      useFactory: () => new OllamaLlmAdapter(env.OLLAMA_BASE_URL, env.OLLAMA_CHAT_MODEL, env.OUTBOUND_HTTP_TIMEOUT_MS),
    },
    {
      provide: EMBEDDING_PROVIDER,
      useFactory: () => new OllamaEmbeddingAdapter(env.OLLAMA_BASE_URL, env.OLLAMA_EMBED_MODEL, env.OUTBOUND_HTTP_TIMEOUT_MS),
    },
    JwksService,
    PasskeyAdapter,
    ExportWorkerAdapter,
    AuditLogService,
    Stage3WorkersAdapter,
    Stage4WorkersAdapter,
    ComplianceSupportService,
    NotificationsAndIntegrationsService,
    BillingService,
    AiRagService,
    RtcService,
    ExtensionsService,
    BlMetricsService,
    OpsObservabilityService,
    AuthService,
    WorkspaceService,
    { provide: APP_GUARD, useClass: InternalServiceTokenGuard },
    { provide: APP_INTERCEPTOR, useClass: BlMetricsInterceptor },
    { provide: APP_FILTER, useClass: BlProblemDetailsFilter },
  ],
})
export class AppModule {}
