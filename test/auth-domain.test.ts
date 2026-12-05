import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { decryptColumn, encryptColumn } from '../src/adapters/crypto/column-crypto';
import { JwksService } from '../src/adapters/crypto/jwks.service';
import { PasskeyAdapter } from '../src/adapters/crypto/passkey.adapter';
import { createTotpSecret, generateTotpCode, verifyTotpCode } from '../src/adapters/crypto/totp.adapter';
import { DevSmsAdapter } from '../src/adapters/sms/dev-sms.adapter';
import { MockOidcAdapter } from '../src/adapters/oidc/mock-oidc.adapter';
import { serializeUserExportCsv } from '../src/domain/auth/export.policy';
import { computeLockoutState } from '../src/domain/auth/password.policy';
import { evaluateRbacPermission } from '../src/domain/auth/rbac.policy';
import { sanitizeRedirectTarget } from '../src/domain/auth/redirect.policy';

describe('-bl Stage 2 identity, crypto, RBAC & compliance policies', () => {
  it('enforces lockout after 5 consecutive failures for 15 minutes', () => {
    for (let i = 0; i < 4; i += 1) {
      const s = computeLockoutState(i, 1_000_000);
      expect(s.isLocked).toBe(false);
      expect(s.lockedUntil).toBeNull();
    }
    const locked = computeLockoutState(4, 1_000_000);
    expect(locked.isLocked).toBe(true);
    expect(locked.nextCount).toBe(5);
    expect(locked.lockedUntil?.getTime()).toBe(1_000_000 + 15 * 60 * 1000);
  });

  it('evaluates server-side RBAC/ABAC matrix accurately (FR-AUTH-003)', () => {
    expect(evaluateRbacPermission({ isSystemAdmin: true, workspaceRole: null, action: 'admin:access' }).allowed).toBe(
      true,
    );
    expect(evaluateRbacPermission({ isSystemAdmin: false, workspaceRole: 'owner', action: 'admin:access' }).allowed).toBe(
      false,
    );
    expect(
      evaluateRbacPermission({ isSystemAdmin: false, workspaceRole: 'viewer', action: 'workspace:manage' }).allowed,
    ).toBe(false);
    expect(
      evaluateRbacPermission({ isSystemAdmin: false, workspaceRole: 'member', action: 'item:write', isResourceOwner: true })
        .allowed,
    ).toBe(true);
    expect(evaluateRbacPermission({ isSystemAdmin: false, workspaceRole: null, action: 'workspace:read' }).allowed).toBe(
      false,
    );
  });

  it('blocks open redirects while allowing safe internal and deep-link paths (FR-AUTH-009)', () => {
    expect(sanitizeRedirectTarget('/w/team')).toBe('/w/team');
    expect(sanitizeRedirectTarget('linzerhub://invite/abc')).toBe('linzerhub://invite/abc');
    expect(sanitizeRedirectTarget('//evil.com')).toBe('/');
    expect(sanitizeRedirectTarget('https://evil.com')).toBe('/');
  });

  it('supports Ed25519 JWT signing and zero-downtime JWKS key rotation (NFR-SEC-004)', () => {
    const jwks = new JwksService();
    const t1 = jwks.signAccessToken({ sub: 'u1', sid: 's1', is_admin: false, is_guest: false });
    expect(jwks.verifyAccessToken(t1.token)?.sub).toBe('u1');

    const rotated = jwks.rotateKey();
    expect(rotated.kid).not.toBe(t1.kid);
    expect(jwks.getPublicJwks().keys).toHaveLength(2);

    const t2 = jwks.signAccessToken({ sub: 'u2', sid: 's2', is_admin: true, is_guest: false });
    expect(jwks.verifyAccessToken(t1.token)?.sub).toBe('u1');
    expect(jwks.verifyAccessToken(t2.token)?.is_admin).toBe(true);
  });

  it('encrypts/decrypts AES-256-GCM envelopes and verifies RFC 6238 TOTP codes', () => {
    const keyHex = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const totp = createTotpSecret('alice@linzerhub.local');
    expect(totp.recoveryCodes).toHaveLength(8);
    expect(totp.otpauthUri).toContain('otpauth://totp/');

    const cipher = encryptColumn(totp.secret, keyHex);
    expect(cipher.startsWith('v1:')).toBe(true);
    expect(decryptColumn(cipher, keyHex)).toBe(totp.secret);

    const now = Date.now();
    const code = generateTotpCode(totp.secret, now);
    expect(verifyTotpCode(totp.secret, code, now)).toBe(true);
    expect(verifyTotpCode(totp.secret, '000000', now)).toBe(
      code === '000000' ? true : false,
    );
  });

  it('verifies Passkey Ed25519 challenge-response assertions', () => {
    const adapter = new PasskeyAdapter();
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const spkiB64 = (publicKey.export({ format: 'der', type: 'spki' }) as Buffer).toString('base64');

    const challenge = adapter.issueChallenge('login', 'u-1');
    const sig = crypto.sign(null, Buffer.from(challenge, 'utf8'), privateKey).toString('base64');
    expect(adapter.consumeChallenge(challenge, 'login', 'u-1')).toBe(true);
    expect(adapter.consumeChallenge(challenge, 'login', 'u-1')).toBe(false);
    expect(adapter.verifyAssertionSignature({ publicKeySpkiB64: spkiB64, challenge, signatureB64: sig })).toBe(true);
  });

  it('normalizes phone numbers to E.164 and enforces country allowlist + velocity caps', async () => {
    const sms = new DevSmsAdapter({
      redisUrl: 'redis://127.0.0.1:6379',
      allowedCountries: ['US', 'IL'],
      nodeEnv: 'test',
    });

    const parsed = sms.normalizePhone('+1 (415) 555-2671');
    expect(parsed.phoneE164).toBe('+14155552671');
    expect(() => sms.normalizePhone('+44 20 7946 0958')).toThrow();

    await sms.enforceVelocityAndIssueOtp('+14155552671', '127.0.0.1');
    await sms.enforceVelocityAndIssueOtp('+14155552671', '127.0.0.1');
    await sms.enforceVelocityAndIssueOtp('+14155552671', '127.0.0.1');
    await expect(sms.enforceVelocityAndIssueOtp('+14155552671', '127.0.0.1')).rejects.toThrow(/Too many/);
  });

  it('verifies Mock OIDC PKCE state and serializes GDPR portability CSV cleanly', async () => {
    const oidc = new MockOidcAdapter('dev-secret-123456', 'https://localhost:8443', 'test');
    const started = await oidc.createStartChallenge('mock_oidc', '/w/linzer-public-showcase');
    expect(started.devCodeVerifier).toBeTruthy();

    const verified = oidc.verifyCallbackState({
      provider: 'mock_oidc',
      state: started.state,
      codeVerifier: started.devCodeVerifier!,
    });
    expect(verified.redirectTo).toBe('/w/linzer-public-showcase');

    const csv = serializeUserExportCsv({
      exported_at: '2026-12-06T00:00:00.000Z',
      user: {
        id: 'u1',
        email: 'a@b.com',
        display_name: 'Alice, "Pro"',
        locale: 'en',
        timezone: 'UTC',
        is_guest: false,
        created_at: '2026-12-06T00:00:00.000Z',
      },
      workspaces: [],
      sessions: [],
      linked_identities: [],
    });
    expect(csv).toContain('"Alice, ""Pro"""');
  });
});
