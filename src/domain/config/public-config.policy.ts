import type { PublicConfigResponse } from '@ffapp/contracts';

export function buildPublicConfig(
  flags: Array<{ key: string; enabled: boolean }>,
  legalDocs: Array<{ docType: string; version: string }>,
): PublicConfigResponse {
  const featureFlags: Record<string, boolean> = {};
  for (const flag of flags) {
    featureFlags[flag.key] = flag.enabled;
  }

  const terms = legalDocs.find((d) => d.docType === 'terms')?.version ?? '1.0.0';
  const privacy = legalDocs.find((d) => d.docType === 'privacy')?.version ?? '1.0.0';

  return {
    maintenance_mode: Boolean(featureFlags['maintenance_mode']),
    min_client_versions: {
      web: '0.1.0',
      desktop: '0.1.0',
      ios: '0.1.0',
      android: '0.1.0',
    },
    legal_versions: { terms, privacy },
    feature_flags: featureFlags,
  };
}
