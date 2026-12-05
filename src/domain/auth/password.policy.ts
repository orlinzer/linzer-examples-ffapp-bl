/**
 * Pure domain password policy & Argon2id baseline parameters (NFR-SEC-001).
 */
export const ARGON2ID_PARAMS = {
  memoryCost: 19456, // 19 MiB
  timeCost: 2,
  parallelism: 1,
} as const;

export const LOCKOUT_POLICY = {
  maxConsecutiveFailures: 5,
  lockoutMinutes: 15,
} as const;

const COMMON_COMPROMISED_PASSWORDS = new Set([
  'password',
  'password123',
  '12345678',
  'qwerty123',
  'letmein123',
  'admin12345',
]);

export const MAX_FAILED_LOGIN_ATTEMPTS = 5;
export const LOCKOUT_DURATION_MS = 15 * 60 * 1000;

export function isCommonCompromisedPassword(password: string): boolean {
  return COMMON_COMPROMISED_PASSWORDS.has(password.toLowerCase());
}

export function computeLockoutState(
  failedCount: number,
  nowMs = Date.now(),
): { nextCount: number; lockedUntil: Date | null; isLocked: boolean } {
  const nextCount = failedCount + 1;
  if (nextCount >= MAX_FAILED_LOGIN_ATTEMPTS) {
    return {
      nextCount,
      lockedUntil: new Date(nowMs + LOCKOUT_DURATION_MS),
      isLocked: true,
    };
  }
  return { nextCount, lockedUntil: null, isLocked: false };
}

export function validatePasswordStrength(password: string): { valid: boolean; reason?: string } {
  if (password.length < 10) {
    return { valid: false, reason: 'Password must be at least 10 characters long.' };
  }
  if (isCommonCompromisedPassword(password)) {
    return { valid: false, reason: 'Password appears in known compromised password lists.' };
  }
  return { valid: true };
}
