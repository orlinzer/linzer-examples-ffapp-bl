import type { DependencyCheck, DependencyStatus } from '@ffapp/contracts';

/**
 * Pure domain policy computing aggregate service readiness from dependency checks.
 */
export function evaluateOverallReadiness(checks: Record<string, DependencyCheck>): DependencyStatus {
  const statuses = Object.values(checks).map((c) => c.status);
  if (statuses.some((s) => s === 'down')) {
    return 'down';
  }
  if (statuses.some((s) => s === 'degraded')) {
    return 'degraded';
  }
  return 'ok';
}
