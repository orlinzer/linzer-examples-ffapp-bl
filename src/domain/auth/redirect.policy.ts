/**
 * Pure domain safe redirect sanitizer (FR-AUTH-009).
 */
export function sanitizeRedirectTarget(target?: string | null, fallback = '/'): string {
  if (!target) {
    return fallback;
  }
  const trimmed = target.trim();
  if (!trimmed) {
    return fallback;
  }
  if (trimmed.startsWith('linzerhub://')) {
    return /^linzerhub:\/\/[a-zA-Z0-9._~/?#&=-]+$/.test(trimmed) ? trimmed : fallback;
  }
  if (trimmed.startsWith('/') && !trimmed.startsWith('//') && !trimmed.startsWith('/\\')) {
    if (/[\r\n\0]/.test(trimmed)) {
      return fallback;
    }
    return trimmed;
  }
  return fallback;
}
