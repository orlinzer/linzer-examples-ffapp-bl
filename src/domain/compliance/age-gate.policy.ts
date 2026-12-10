const EU_REGIONS = new Set(['EU', 'EEA', 'DE', 'FR', 'NL', 'ES', 'IT', 'PL', 'SE', 'AT', 'BE', 'IE', 'IL']);

/**
 * Evaluates regional COPPA / GDPR-K minimum age compliance during signup (FR-COMP-004).
 */
export function evaluateAgeGate(input: {
  birthYear: number;
  region?: string;
  currentYear?: number;
  minAgeCoppa?: number;
  minAgeGdprK?: number;
}): { allowed: boolean; minimumAge: number; estimatedAge: number; reason?: string } {
  const year = input.currentYear ?? new Date().getUTCFullYear();
  const regionCode = (input.region || 'US').trim().toUpperCase();
  const minAge = EU_REGIONS.has(regionCode) ? (input.minAgeGdprK ?? 16) : (input.minAgeCoppa ?? 13);
  const estimatedAge = year - input.birthYear;

  if (estimatedAge < minAge) {
    return {
      allowed: false,
      minimumAge: minAge,
      estimatedAge,
      reason: `Minimum age requirement (${minAge}+ in ${regionCode}) is not met.`,
    };
  }

  return { allowed: true, minimumAge: minAge, estimatedAge };
}
