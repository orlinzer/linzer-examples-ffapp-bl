import type { MinClientVersions, PublicConfigResponse } from '@ffapp/contracts';

export function evaluateFeatureFlagRollout(
  key: string,
  enabled: boolean,
  rolloutPct: number,
  subjectId?: string,
): boolean {
  if (!enabled || rolloutPct <= 0) return false;
  if (rolloutPct >= 100 || !subjectId) return true;
  const seed = `${key}:${subjectId}`;
  let hash = 2166136261;
  for (let i = 0; i < seed.length; i += 1) {
    hash ^= seed.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return ((hash >>> 0) % 100) < rolloutPct;
}

export function buildPublicConfig(
  flags: Array<{ key: string; enabled: boolean; rolloutPct?: number }>,
  legalDocs: Array<{ docType: string; version: string }>,
  minVersionsOverride?: Partial<MinClientVersions> | null,
  subjectId?: string,
): PublicConfigResponse {
  const featureFlags: Record<string, boolean> = {};
  for (const flag of flags) {
    featureFlags[flag.key] = evaluateFeatureFlagRollout(
      flag.key,
      flag.enabled,
      flag.rolloutPct ?? 100,
      subjectId,
    );
  }

  const terms = legalDocs.find((d) => d.docType === 'terms')?.version ?? '1.0.0';
  const privacy = legalDocs.find((d) => d.docType === 'privacy')?.version ?? '1.0.0';

  return {
    maintenance_mode: Boolean(featureFlags['maintenance_mode']),
    min_client_versions: {
      web: minVersionsOverride?.web ?? '0.1.0',
      desktop: minVersionsOverride?.desktop ?? '0.1.0',
      ios: minVersionsOverride?.ios ?? '0.1.0',
      android: minVersionsOverride?.android ?? '0.1.0',
    },
    legal_versions: { terms, privacy },
    feature_flags: featureFlags,
  };
}
