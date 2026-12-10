import { describe, expect, it, vi } from 'vitest';
import { buildPublicConfig, evaluateFeatureFlagRollout } from '../src/domain/config/public-config.policy';
import { scrubPiiRecord, scrubPiiValue, scrubReplayEvents } from '../src/domain/observability/pii-scrubber.policy';
import { CircuitBreaker, executeWithResilientRetry } from '../src/domain/resilience/circuit-breaker.policy';

describe('Stage 6 Ops, Observability, Resilience & Control-Plane Policies', () => {
  it('scrubs PII, tokens, and password inputs across analytics, logs, and session replays (NFR-PRV-003)', () => {
    expect(scrubPiiValue('User alice@linzerhub.local sent Bearer secretjwt123 to +14155552671')).toBe(
      'User [REDACTED_EMAIL] sent Bearer [REDACTED_TOKEN] to [REDACTED_PHONE]',
    );

    const rec = scrubPiiRecord({
      email: 'alice@linzerhub.local',
      nested: { note: 'key lzh_live_1234567890', password: 'Password123!' },
    });
    expect(rec).toEqual({
      email: '[REDACTED]',
      nested: { note: 'key [REDACTED_API_KEY]', password: '[REDACTED]' },
    });

    const replay = scrubReplayEvents([
      { type: 'input', timestamp: 100, selector: '#email', value: 'user@example.com' },
      { type: 'input', timestamp: 200, selector: '#password', value: 'SuperSecret123' },
    ]);
    expect(replay[0]?.value).toBe('[REDACTED_EMAIL]');
    expect(replay[1]?.value).toBe('[REDACTED]');
  });

  it('transitions circuit breaker open after threshold failures and recovers via half_open probe (NFR-REL-002)', async () => {
    let now = 1000;
    const breaker = new CircuitBreaker({ failureThreshold: 3, resetTimeoutMs: 5000, now: () => now });
    expect(breaker.getState()).toBe('closed');

    breaker.recordFailure();
    breaker.recordFailure();
    breaker.recordFailure();
    expect(breaker.getState()).toBe('open');
    expect(breaker.canRequest()).toBe(false);

    now += 5001;
    expect(breaker.getState()).toBe('half_open');
    expect(breaker.canRequest()).toBe(true);

    breaker.recordSuccess();
    expect(breaker.getState()).toBe('closed');

    const flaky = vi
      .fn<() => Promise<string>>()
      .mockRejectedValueOnce(new Error('transient'))
      .mockResolvedValueOnce('recovered');
    await expect(executeWithResilientRetry(flaky, { maxAttempts: 2, baseDelayMs: 5, timeoutMs: 200 })).resolves.toBe(
      'recovered',
    );
  });

  it('evaluates deterministic percentage rollouts and applies min_client_versions overrides (ARC-016, FR-SUP-006)', () => {
    const a1 = evaluateFeatureFlagRollout('exp_ui', true, 50, 'user-alpha');
    const a2 = evaluateFeatureFlagRollout('exp_ui', true, 50, 'user-alpha');
    expect(a1).toBe(a2);

    const cfg = buildPublicConfig(
      [{ key: 'observability_enabled', enabled: true, rolloutPct: 100 }],
      [{ docType: 'terms', version: '1.0.0' }],
      { web: '0.5.0', desktop: '0.4.0' },
      'user-alpha',
    );
    expect(cfg.feature_flags['observability_enabled']).toBe(true);
    expect(cfg.min_client_versions.web).toBe('0.5.0');
    expect(cfg.min_client_versions.desktop).toBe('0.4.0');
  });
});
