export type CircuitState = 'closed' | 'open' | 'half_open';

export interface CircuitBreakerOptions {
  failureThreshold?: number;
  resetTimeoutMs?: number;
  now?: () => number;
}

/**
 * Pure circuit breaker state machine protecting outbound HTTP calls (NFR-REL-002).
 */
export class CircuitBreaker {
  private state: CircuitState = 'closed';
  private consecutiveFailures = 0;
  private openedAtMs = 0;
  private readonly failureThreshold: number;
  private readonly resetTimeoutMs: number;
  private readonly now: () => number;

  constructor(opts: CircuitBreakerOptions = {}) {
    this.failureThreshold = opts.failureThreshold ?? 5;
    this.resetTimeoutMs = opts.resetTimeoutMs ?? 30_000;
    this.now = opts.now ?? (() => Date.now());
  }

  getState(): CircuitState {
    if (this.state === 'open' && this.now() - this.openedAtMs >= this.resetTimeoutMs) {
      this.state = 'half_open';
    }
    return this.state;
  }

  canRequest(): boolean {
    const s = this.getState();
    return s === 'closed' || s === 'half_open';
  }

  recordSuccess(): void {
    this.consecutiveFailures = 0;
    this.state = 'closed';
  }

  recordFailure(): void {
    this.consecutiveFailures += 1;
    if (this.state === 'half_open' || this.consecutiveFailures >= this.failureThreshold) {
      this.state = 'open';
      this.openedAtMs = this.now();
    }
  }
}

export async function executeWithResilientRetry<T>(
  op: () => Promise<T>,
  opts: {
    timeoutMs?: number;
    maxAttempts?: number;
    baseDelayMs?: number;
    breaker?: CircuitBreaker;
  } = {},
): Promise<T> {
  const breaker = opts.breaker;
  if (breaker && !breaker.canRequest()) {
    throw new Error('Circuit breaker is OPEN for outbound operation.');
  }

  const maxAttempts = Math.max(1, opts.maxAttempts ?? 2);
  const timeoutMs = Math.max(100, opts.timeoutMs ?? 5000);
  const baseDelayMs = opts.baseDelayMs ?? 50;

  let lastError: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      const result = await new Promise<T>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`Outbound timeout after ${timeoutMs}ms`)), timeoutMs);
        op().then(
          (val) => {
            clearTimeout(timer);
            resolve(val);
          },
          (err) => {
            clearTimeout(timer);
            reject(err);
          },
        );
      });
      breaker?.recordSuccess();
      return result;
    } catch (err) {
      lastError = err;
      breaker?.recordFailure();
      if (attempt < maxAttempts) {
        const jitter = Math.floor(Math.random() * 25);
        await new Promise((r) => setTimeout(r, baseDelayMs * attempt + jitter));
      }
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Outbound operation failed.');
}
