import { describe, expect, it } from 'vitest';
import { parseBlEnv } from '../src/config/env.schema';

describe('-bl fail-fast environment validation', () => {
  it('throws diagnostic error when required env vars are missing', () => {
    expect(() => parseBlEnv({})).toThrow(/Invalid linzer-examples-ffapp-bl environment configuration/);
  });

  it('parses valid Stage 1 configuration cleanly', () => {
    const parsed = parseBlEnv({
      NODE_ENV: 'test',
      PORT: '4100',
      APP_VERSION: '0.1.0',
      DATABASE_URL: 'postgres://ffapp_app:secret@127.0.0.1:6432/ffapp',
      REDIS_URL: 'redis://127.0.0.1:6379',
      MINIO_ENDPOINT: 'http://127.0.0.1:9000',
      MINIO_ACCESS_KEY: 'minioadmin',
      MINIO_SECRET_KEY: 'minioadmin_secret',
      INTERNAL_SERVICE_TOKEN: '0123456789abcdef0123456789abcdef',
      LOG_LEVEL: 'info',
    });
    expect(parsed.PORT).toBe(4100);
  });

  it('rejects non-test production ad unit IDs in non-production environments (FR-BILL-011)', () => {
    expect(() =>
      parseBlEnv({
        NODE_ENV: 'development',
        PORT: '4100',
        DATABASE_URL: 'postgres://ffapp_app:secret@127.0.0.1:6432/ffapp',
        REDIS_URL: 'redis://127.0.0.1:6379',
        MINIO_ENDPOINT: 'http://127.0.0.1:9000',
        MINIO_ACCESS_KEY: 'minioadmin',
        MINIO_SECRET_KEY: 'minioadmin_secret',
        INTERNAL_SERVICE_TOKEN: '0123456789abcdef0123456789abcdef',
        AD_UNIT_ID_MOBILE: 'ca-app-pub-1234567890123456/9999999999',
      }),
    ).toThrow(/FR-BILL-011/);
  });
});
