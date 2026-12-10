import { z } from 'zod';

export const EnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1024).max(65535).default(4100),
  APP_VERSION: z.string().min(1).default('0.1.0'),
  DATABASE_URL: z.string().url(),
  DATABASE_ADMIN_URL: z.string().url().optional(),
  REDIS_URL: z.string().min(1),
  MINIO_ENDPOINT: z.string().url(),
  MINIO_ACCESS_KEY: z.string().min(1),
  MINIO_SECRET_KEY: z.string().min(8),
  INTERNAL_SERVICE_TOKEN: z.string().min(16),
  SMTP_HOST: z.string().min(1).default('mailpit'),
  SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(1025),
  SMTP_FROM: z.string().email().default('no-reply@linzerhub.local'),
  APP_ENCRYPTION_KEY_V1: z
    .string()
    .regex(/^[0-9a-fA-F]{64}$/)
    .default('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'),
  APP_PUBLIC_BASE_URL: z.string().url().default('https://localhost:8443'),
  ACCESS_TOKEN_TTL_SEC: z.coerce.number().int().min(60).max(3600).default(900),
  REFRESH_TOKEN_TTL_SEC: z.coerce.number().int().min(3600).default(2592000),
  SMS_ALLOWED_COUNTRIES: z.string().default('US,IL,GB,DE,CA,FR,AU'),
  AUDIT_HMAC_SECRET: z.string().min(16).default('linzer-ffapp-audit-hmac-dev-only'),
  INBOUND_WEBHOOK_SECRET: z.string().min(16).default('linzer-ffapp-inbound-webhook-dev-only'),
  MIN_AGE_COPPA: z.coerce.number().int().min(13).max(21).default(13),
  MIN_AGE_GDPR_K: z.coerce.number().int().min(13).max(21).default(16),
  TURNSTILE_SECRET_KEY: z.string().optional(),
  CLAMAV_HOST: z.string().optional(),
  CLAMAV_PORT: z.coerce.number().int().min(1).max(65535).default(3310),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),
});

export type BlEnv = z.infer<typeof EnvSchema>;

export function parseBlEnv(rawEnv: Record<string, string | undefined>): BlEnv {
  const result = EnvSchema.safeParse(rawEnv);
  if (!result.success) {
    const details = result.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Invalid linzer-examples-ffapp-bl environment configuration: ${details}`);
  }
  return result.data;
}
