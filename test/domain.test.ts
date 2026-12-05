import { describe, expect, it } from 'vitest';
import { validatePasswordStrength } from '../src/domain/auth/password.policy';
import { buildPublicConfig } from '../src/domain/config/public-config.policy';
import { evaluateOverallReadiness } from '../src/domain/system/readiness.policy';

describe('-bl pure domain policies', () => {
  it('evaluates overall readiness status accurately', () => {
    expect(
      evaluateOverallReadiness({
        postgres: { status: 'ok' },
        redis: { status: 'ok' },
      }),
    ).toBe('ok');

    expect(
      evaluateOverallReadiness({
        postgres: { status: 'ok' },
        minio: { status: 'degraded' },
      }),
    ).toBe('degraded');

    expect(
      evaluateOverallReadiness({
        postgres: { status: 'down' },
        redis: { status: 'ok' },
      }),
    ).toBe('down');
  });

  it('rejects short and compromised passwords', () => {
    expect(validatePasswordStrength('short').valid).toBe(false);
    expect(validatePasswordStrength('password123').valid).toBe(false);
    expect(validatePasswordStrength('StrongPass!2026').valid).toBe(true);
  });

  it('builds public config from feature flags and legal docs', () => {
    const cfg = buildPublicConfig(
      [
        { key: 'maintenance_mode', enabled: false },
        { key: 'billing_enabled', enabled: true },
      ],
      [
        { docType: 'terms', version: '2.0.0' },
        { docType: 'privacy', version: '1.1.0' },
      ],
    );
    expect(cfg.maintenance_mode).toBe(false);
    expect(cfg.feature_flags['billing_enabled']).toBe(true);
    expect(cfg.legal_versions).toEqual({ terms: '2.0.0', privacy: '1.1.0' });
  });
});
