import crypto from 'node:crypto';
import { hash, verify } from '@node-rs/argon2';
import type {
  AccountDeletionRequestResponse,
  AuthTokenResponse,
  GdprExportJob,
  LinkedIdentity,
  OAuthProvider,
  OAuthStartResponse,
  PasswordResetRequestResponse,
  PasskeyLoginOptionsResponse,
  PasskeyRegisterOptionsResponse,
  RbacAction,
  RbacCheckResponse,
  RecoveryCodesResponse,
  SessionSummary,
  SmsOtpRequestResponse,
  TotpSetupResponse,
  UserProfile,
  WorkspaceRole,
} from '@ffapp/contracts';
import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { and, desc, eq, isNull } from 'drizzle-orm';
import type { BlEnv } from '../../config/env.schema';
import { evaluateRbacPermission } from '../../domain/auth/rbac.policy';
import { sanitizeRedirectTarget } from '../../domain/auth/redirect.policy';
import { evaluateAgeGate } from '../../domain/compliance/age-gate.policy';
import {
  ARGON2ID_PARAMS,
  computeLockoutState,
  validatePasswordStrength,
} from '../../domain/auth/password.policy';
import { ATTESTATION_PROVIDER, EMAIL_PROVIDER, OBJECT_STORE, SYSTEM_REPOSITORY, type AttestationProvider } from '../../ports';
import { decryptColumn, encryptColumn } from '../crypto/column-crypto';
import { JwksService } from '../crypto/jwks.service';
import { PasskeyAdapter } from '../crypto/passkey.adapter';
import { createTotpSecret, verifyTotpCode } from '../crypto/totp.adapter';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';
import type { MailpitSmtpAdapter } from '../email/mailpit-smtp.adapter';
import { MockOidcAdapter } from '../oidc/mock-oidc.adapter';
import { ExportWorkerAdapter } from '../queue/export-worker.adapter';
import { DevSmsAdapter } from '../sms/dev-sms.adapter';
import type { MinioObjectStoreAdapter } from '../storage/minio.adapter';

export const BL_ENV_CONFIG = Symbol('BL_ENV_CONFIG');

function sha256Buf(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

@Injectable()
export class AuthService {
  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly systemRepo: PostgresSystemRepository,
    @Inject(JwksService) private readonly jwks: JwksService,
    @Inject(PasskeyAdapter) private readonly passkey: PasskeyAdapter,
    @Inject(EMAIL_PROVIDER) private readonly emailProvider: MailpitSmtpAdapter,
    @Inject(DevSmsAdapter) private readonly smsAdapter: DevSmsAdapter,
    @Inject(MockOidcAdapter) private readonly oidcAdapter: MockOidcAdapter,
    @Inject(ExportWorkerAdapter) private readonly exportWorker: ExportWorkerAdapter,
    @Inject(OBJECT_STORE) private readonly objectStore: MinioObjectStoreAdapter,
    @Inject(ATTESTATION_PROVIDER) private readonly attestation: AttestationProvider,
    @Inject(BL_ENV_CONFIG) private readonly env: BlEnv,
  ) {
    this.exportWorker.attachPersistence(
      this.systemRepo.getDatabase(),
      this.systemRepo.getPool(),
      this.objectStore,
    );
  }

  private get db() {
    return this.systemRepo.getDatabase();
  }

  private async hashPassword(password: string): Promise<string> {
    return hash(password, {
      algorithm: 2,
      memoryCost: ARGON2ID_PARAMS.memoryCost,
      timeCost: ARGON2ID_PARAMS.timeCost,
      parallelism: ARGON2ID_PARAMS.parallelism,
    });
  }

  private async buildUserProfile(userId: string): Promise<UserProfile> {
    const [user] = await this.db
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.id, userId), isNull(schema.users.deletedAt)))
      .limit(1);

    if (!user) {
      throw new NotFoundException('User account not found.');
    }

    const memberships = await this.db
      .select({
        id: schema.workspaces.id,
        slug: schema.workspaces.slug,
        name: schema.workspaces.name,
        role: schema.workspaceMembers.role,
      })
      .from(schema.workspaceMembers)
      .innerJoin(schema.workspaces, eq(schema.workspaceMembers.workspaceId, schema.workspaces.id))
      .where(and(eq(schema.workspaceMembers.userId, userId), isNull(schema.workspaces.deletedAt)));

    const activeTotp = await this.db
      .select({ id: schema.mfaCredentials.id })
      .from(schema.mfaCredentials)
      .where(
        and(
          eq(schema.mfaCredentials.userId, userId),
          eq(schema.mfaCredentials.type, 'totp'),
          isNull(schema.mfaCredentials.usedAt),
        ),
      )
      .limit(1);

    const passkeys = await this.db
      .select({ id: schema.webauthnCredentials.id })
      .from(schema.webauthnCredentials)
      .where(eq(schema.webauthnCredentials.userId, userId));

    const reg = user.regionalPrefs ?? {};
    const notif = user.notificationPrefs ?? { security_alerts: true, transactional: true, marketing: false };

    return {
      id: user.id,
      email: user.email,
      email_verified: Boolean(user.emailVerifiedAt),
      phone_e164: user.phoneE164 ?? null,
      display_name: user.displayName,
      locale: user.locale,
      timezone: user.timezone,
      regional_prefs: {
        unit_system: reg['unit_system'] === 'imperial' ? 'imperial' : 'metric',
        clock: reg['clock'] === '12h' ? '12h' : '24h',
        week_start: reg['week_start'] === 'sun' ? 'sun' : 'mon',
        currency: typeof reg['currency'] === 'string' && reg['currency'].length === 3 ? reg['currency'] : 'USD',
      },
      notification_prefs: {
        security_alerts: true,
        transactional: notif.transactional ?? true,
        marketing: notif.marketing ?? false,
      },
      is_guest: user.isGuest,
      is_system_admin: user.isSystemAdmin,
      mfa_enabled: activeTotp.length > 0,
      passkey_count: passkeys.length,
      workspaces: memberships.map((m) => ({
        id: m.id,
        slug: m.slug,
        name: m.name,
        role: (m.role as WorkspaceRole) || 'member',
      })),
      created_at: user.createdAt.toISOString(),
    };
  }

  private async issueSessionBundle(input: {
    userId: string;
    isSystemAdmin: boolean;
    isGuest: boolean;
    deviceName?: string;
    userAgent?: string;
    ipAddress?: string;
    redirectTo?: string;
    familyId?: string;
    parentTokenHash?: Buffer | null;
    devVerificationToken?: string;
  }): Promise<AuthTokenResponse> {
    const rawRefresh = crypto.randomBytes(32).toString('base64url');
    const refreshHash = sha256Buf(rawRefresh);
    const sessionId = crypto.randomUUID();
    const familyId = input.familyId ?? crypto.randomUUID();
    const expiresAt = new Date(Date.now() + this.env.REFRESH_TOKEN_TTL_SEC * 1000);

    await this.db.insert(schema.sessions).values({
      id: sessionId,
      userId: input.userId,
      familyId,
      refreshTokenHash: refreshHash,
      parentTokenHash: input.parentTokenHash ?? null,
      deviceName: input.deviceName || 'Web Browser',
      userAgent: input.userAgent || 'unknown',
      ipAddress: input.ipAddress || '127.0.0.1',
      expiresAt,
    });

    const signed = this.jwks.signAccessToken(
      {
        sub: input.userId,
        sid: sessionId,
        is_admin: input.isSystemAdmin,
        is_guest: input.isGuest,
      },
      this.env.ACCESS_TOKEN_TTL_SEC,
    );

    const userProfile = await this.buildUserProfile(input.userId);
    const csrfToken = crypto.randomBytes(24).toString('base64url');

    return {
      access_token: signed.token,
      expires_in: signed.expiresIn,
      refresh_token: rawRefresh,
      csrf_token: csrfToken,
      user: userProfile,
      redirect_to: input.redirectTo ? sanitizeRedirectTarget(input.redirectTo) : undefined,
      ...(this.env.NODE_ENV !== 'production' && input.devVerificationToken
        ? { dev_verification_token: input.devVerificationToken }
        : {}),
    };
  }

  private async createVerificationToken(userId: string, purpose: string, ttlMs: number, targetValue?: string): Promise<string> {
    const rawToken = crypto.randomBytes(24).toString('base64url');
    await this.db.insert(schema.verificationTokens).values({
      id: crypto.randomUUID(),
      userId,
      purpose,
      tokenHash: sha256Buf(rawToken),
      targetValue: targetValue ?? null,
      expiresAt: new Date(Date.now() + ttlMs),
    });
    return rawToken;
  }

  async register(
    body: {
      email: string;
      password: string;
      display_name: string;
      redirect_to?: string;
      device_name?: string;
      birth_year?: number;
      region?: string;
      attestation_token?: string;
    },
    ctx: { userAgent: string; ipAddress: string },
  ): Promise<AuthTokenResponse> {
    if (body.attestation_token !== undefined) {
      const ok = await this.attestation.verifyToken(body.attestation_token, ctx.ipAddress);
      if (!ok) {
        throw new ForbiddenException('Client attestation challenge failed.');
      }
    }
    if (body.birth_year !== undefined) {
      const gate = evaluateAgeGate({
        birthYear: body.birth_year,
        region: body.region,
        minAgeCoppa: this.env.MIN_AGE_COPPA,
        minAgeGdprK: this.env.MIN_AGE_GDPR_K,
      });
      if (!gate.allowed) {
        throw new ForbiddenException(gate.reason || 'Minimum age requirement not met.');
      }
    }

    const strength = validatePasswordStrength(body.password);
    if (!strength.valid) {
      throw new HttpException(strength.reason ?? 'Weak password', HttpStatus.UNPROCESSABLE_ENTITY);
    }

    const email = body.email.trim().toLowerCase();
    const existing = await this.db
      .select({ id: schema.users.id })
      .from(schema.users)
      .where(and(eq(schema.users.email, email), isNull(schema.users.deletedAt)))
      .limit(1);
    if (existing.length > 0) {
      throw new ConflictException('An account with this email already exists.');
    }

    const userId = crypto.randomUUID();
    const passwordHash = await this.hashPassword(body.password);

    await this.db.insert(schema.users).values({
      id: userId,
      email,
      passwordHash,
      displayName: body.display_name.trim(),
      regionalPrefs: { unit_system: 'metric', clock: '24h', week_start: 'mon', currency: 'USD' },
      notificationPrefs: { security_alerts: true, transactional: true, marketing: false },
    });

    const verifyToken = await this.createVerificationToken(userId, 'email_verify', 24 * 60 * 60 * 1000, email);
    await this.emailProvider.sendEmail({
      to: email,
      subject: 'Verify your Linzer Hub email address',
      text: `Welcome to Linzer Hub! Verify your email within 24h using token: ${verifyToken}\nURL: ${this.env.APP_PUBLIC_BASE_URL}/verify-email?token=${encodeURIComponent(verifyToken)}`,
    });

    return this.issueSessionBundle({
      userId,
      isSystemAdmin: false,
      isGuest: false,
      deviceName: body.device_name,
      userAgent: ctx.userAgent,
      ipAddress: ctx.ipAddress,
      redirectTo: body.redirect_to,
      devVerificationToken: verifyToken,
    });
  }

  async login(
    body: {
      email: string;
      password: string;
      totp_code?: string;
      recovery_code?: string;
      redirect_to?: string;
      device_name?: string;
    },
    ctx: { userAgent: string; ipAddress: string },
  ): Promise<AuthTokenResponse> {
    const email = body.email.trim().toLowerCase();
    const [user] = await this.db
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.email, email), isNull(schema.users.deletedAt)))
      .limit(1);

    if (!user || !user.passwordHash) {
      throw new UnauthorizedException('Invalid email or password.');
    }

    if (user.lockedUntil && user.lockedUntil.getTime() > Date.now()) {
      const retryAfterSec = Math.max(1, Math.ceil((user.lockedUntil.getTime() - Date.now()) / 1000));
      throw new HttpException(
        {
          message: 'Account temporarily locked due to consecutive failed login attempts.',
          retry_after: retryAfterSec,
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    const ok = await verify(user.passwordHash, body.password);
    if (!ok) {
      const nextLock = computeLockoutState(user.failedLoginCount);
      await this.db
        .update(schema.users)
        .set({
          failedLoginCount: nextLock.nextCount,
          lockedUntil: nextLock.lockedUntil,
        })
        .where(eq(schema.users.id, user.id));

      if (nextLock.isLocked) {
        throw new HttpException(
          {
            message: 'Account locked for 15 minutes after 5 failed attempts.',
            retry_after: 900,
          },
          HttpStatus.TOO_MANY_REQUESTS,
        );
      }
      throw new UnauthorizedException('Invalid email or password.');
    }

    const [totpRow] = await this.db
      .select()
      .from(schema.mfaCredentials)
      .where(
        and(
          eq(schema.mfaCredentials.userId, user.id),
          eq(schema.mfaCredentials.type, 'totp'),
          isNull(schema.mfaCredentials.usedAt),
        ),
      )
      .limit(1);

    if (totpRow && totpRow.secretCiphertext) {
      let mfaVerified = false;
      if (body.totp_code) {
        const secret = decryptColumn(totpRow.secretCiphertext, this.env.APP_ENCRYPTION_KEY_V1);
        mfaVerified = verifyTotpCode(secret, body.totp_code);
      } else if (body.recovery_code) {
        const codeHash = sha256Buf(body.recovery_code.trim().toUpperCase());
        const [consumed] = await this.db
          .update(schema.mfaCredentials)
          .set({ usedAt: new Date() })
          .where(
            and(
              eq(schema.mfaCredentials.userId, user.id),
              eq(schema.mfaCredentials.type, 'recovery_code'),
              eq(schema.mfaCredentials.codeHash, codeHash),
              isNull(schema.mfaCredentials.usedAt),
            ),
          )
          .returning({ id: schema.mfaCredentials.id });
        mfaVerified = Boolean(consumed);
      }

      if (!mfaVerified) {
        throw new UnauthorizedException('MFA verification code required or invalid.');
      }
    }

    await this.db
      .update(schema.users)
      .set({ failedLoginCount: 0, lockedUntil: null })
      .where(eq(schema.users.id, user.id));

    await this.emailProvider.sendEmail({
      to: user.email,
      subject: 'Security alert: New sign-in to your Linzer Hub account',
      text: `A sign-in occurred on ${body.device_name || ctx.userAgent} from ${ctx.ipAddress}. Review active devices anytime in Account Settings.`,
    });

    return this.issueSessionBundle({
      userId: user.id,
      isSystemAdmin: user.isSystemAdmin,
      isGuest: user.isGuest,
      deviceName: body.device_name,
      userAgent: ctx.userAgent,
      ipAddress: ctx.ipAddress,
      redirectTo: body.redirect_to,
    });
  }

  async refresh(refreshToken: string, ctx: { userAgent: string; ipAddress: string }): Promise<AuthTokenResponse> {
    if (!refreshToken || refreshToken.length < 16) {
      throw new UnauthorizedException('Refresh token is missing or invalid.');
    }

    const presentedHash = sha256Buf(refreshToken);
    const [existing] = await this.db
      .select()
      .from(schema.sessions)
      .where(eq(schema.sessions.refreshTokenHash, presentedHash))
      .limit(1);

    if (!existing) {
      throw new UnauthorizedException('Session not found.');
    }

    // Detect refresh token reuse -> revoke entire token family (NFR-SEC-002 / FR-ACCT-001)
    if (existing.revokedAt) {
      await this.db
        .update(schema.sessions)
        .set({
          revokedAt: new Date(),
          revocationReason: 'reuse_detected',
        })
        .where(and(eq(schema.sessions.familyId, existing.familyId), isNull(schema.sessions.revokedAt)));
      throw new UnauthorizedException('Refresh token reuse detected; entire session family revoked.');
    }

    if (existing.expiresAt.getTime() <= Date.now()) {
      throw new UnauthorizedException('Refresh token expired.');
    }

    await this.db
      .update(schema.sessions)
      .set({ revokedAt: new Date(), revocationReason: 'rotated', lastActiveAt: new Date() })
      .where(eq(schema.sessions.id, existing.id));

    const [user] = await this.db
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.id, existing.userId), isNull(schema.users.deletedAt)))
      .limit(1);
    if (!user) {
      throw new UnauthorizedException('User account no longer active.');
    }

    return this.issueSessionBundle({
      userId: user.id,
      isSystemAdmin: user.isSystemAdmin,
      isGuest: user.isGuest,
      deviceName: existing.deviceName,
      userAgent: ctx.userAgent,
      ipAddress: ctx.ipAddress,
      familyId: existing.familyId,
      parentTokenHash: presentedHash,
    });
  }

  async logout(sessionId?: string, refreshToken?: string, userId?: string): Promise<{ logged_out: true }> {
    const now = new Date();
    let resolvedUserId = userId;
    if (sessionId) {
      const updated = await this.db
        .update(schema.sessions)
        .set({ revokedAt: now, revocationReason: 'user_logout' })
        .where(and(eq(schema.sessions.id, sessionId), isNull(schema.sessions.revokedAt)))
        .returning({ userId: schema.sessions.userId });
      resolvedUserId ??= updated[0]?.userId;
    }
    if (refreshToken) {
      const updated = await this.db
        .update(schema.sessions)
        .set({ revokedAt: now, revocationReason: 'user_logout' })
        .where(and(eq(schema.sessions.refreshTokenHash, sha256Buf(refreshToken)), isNull(schema.sessions.revokedAt)))
        .returning({ userId: schema.sessions.userId });
      resolvedUserId ??= updated[0]?.userId;
    }
    if (resolvedUserId) {
      await this.db
        .update(schema.pushTokens)
        .set({ revokedAt: now })
        .where(and(eq(schema.pushTokens.userId, resolvedUserId), isNull(schema.pushTokens.revokedAt)));
    }
    return { logged_out: true };
  }

  async createGuest(
    body: { display_name?: string; device_name?: string },
    ctx: { userAgent: string; ipAddress: string },
  ): Promise<AuthTokenResponse> {
    const userId = crypto.randomUUID();
    const guestEmail = `guest+${userId.slice(0, 8)}@guest.linzerhub.local`;
    await this.db.insert(schema.users).values({
      id: userId,
      email: guestEmail,
      displayName: body.display_name?.trim() || 'Guest Explorer',
      isGuest: true,
      regionalPrefs: { unit_system: 'metric', clock: '24h', week_start: 'mon', currency: 'USD' },
      notificationPrefs: { security_alerts: true, transactional: true, marketing: false },
    });

    return this.issueSessionBundle({
      userId,
      isSystemAdmin: false,
      isGuest: true,
      deviceName: body.device_name || 'Guest Session',
      userAgent: ctx.userAgent,
      ipAddress: ctx.ipAddress,
    });
  }

  async migrateGuest(
    userId: string,
    body: { email: string; password: string; display_name: string },
    ctx: { userAgent: string; ipAddress: string },
  ): Promise<AuthTokenResponse> {
    const [guest] = await this.db
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.id, userId), isNull(schema.users.deletedAt)))
      .limit(1);
    if (!guest || !guest.isGuest) {
      throw new BadRequestException('Only active guest accounts can migrate.');
    }

    const strength = validatePasswordStrength(body.password);
    if (!strength.valid) {
      throw new HttpException(strength.reason ?? 'Weak password', HttpStatus.UNPROCESSABLE_ENTITY);
    }

    const email = body.email.trim().toLowerCase();
    const conflict = await this.db
      .select({ id: schema.users.id })
      .from(schema.users)
      .where(and(eq(schema.users.email, email), isNull(schema.users.deletedAt)))
      .limit(1);
    if (conflict.length > 0) {
      throw new ConflictException('Email is already registered.');
    }

    const passwordHash = await this.hashPassword(body.password);
    await this.db
      .update(schema.users)
      .set({
        email,
        passwordHash,
        displayName: body.display_name.trim(),
        isGuest: false,
      })
      .where(eq(schema.users.id, userId));

    const verifyToken = await this.createVerificationToken(userId, 'email_verify', 24 * 60 * 60 * 1000, email);
    await this.emailProvider.sendEmail({
      to: email,
      subject: 'Welcome to Linzer Hub — verify your upgraded account',
      text: `Verify your email with token: ${verifyToken}`,
    });

    return this.issueSessionBundle({
      userId,
      isSystemAdmin: guest.isSystemAdmin,
      isGuest: false,
      deviceName: 'Migrated Account',
      userAgent: ctx.userAgent,
      ipAddress: ctx.ipAddress,
      devVerificationToken: verifyToken,
    });
  }

  async verifyEmail(token: string): Promise<{ verified: true; user: UserProfile }> {
    const [row] = await this.db
      .update(schema.verificationTokens)
      .set({ consumedAt: new Date() })
      .where(
        and(
          eq(schema.verificationTokens.tokenHash, sha256Buf(token)),
          isNull(schema.verificationTokens.consumedAt),
        ),
      )
      .returning();

    if (!row || (row.purpose !== 'email_verify' && row.purpose !== 'email_change')) {
      throw new BadRequestException('Invalid or already used verification token.');
    }
    if (row.expiresAt.getTime() <= Date.now()) {
      throw new BadRequestException('Verification token expired.');
    }

    await this.db
      .update(schema.users)
      .set({
        emailVerifiedAt: new Date(),
        ...(row.purpose === 'email_change' && row.targetValue ? { email: row.targetValue } : {}),
      })
      .where(eq(schema.users.id, row.userId));

    return { verified: true, user: await this.buildUserProfile(row.userId) };
  }

  async requestPasswordReset(emailInput: string): Promise<PasswordResetRequestResponse> {
    const email = emailInput.trim().toLowerCase();
    const [user] = await this.db
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.email, email), isNull(schema.users.deletedAt)))
      .limit(1);

    if (!user) {
      return { accepted: true };
    }

    const token = await this.createVerificationToken(user.id, 'password_reset', 15 * 60 * 1000, email);
    await this.emailProvider.sendEmail({
      to: email,
      subject: 'Reset your Linzer Hub password (valid 15 min)',
      text: `Use reset token: ${token}\nURL: ${this.env.APP_PUBLIC_BASE_URL}/reset-password?token=${encodeURIComponent(token)}`,
    });

    return {
      accepted: true,
      ...(this.env.NODE_ENV !== 'production' ? { dev_reset_token: token } : {}),
    };
  }

  async confirmPasswordReset(token: string, newPassword: string): Promise<{ reset: true }> {
    const strength = validatePasswordStrength(newPassword);
    if (!strength.valid) {
      throw new HttpException(strength.reason ?? 'Weak password', HttpStatus.UNPROCESSABLE_ENTITY);
    }

    const [row] = await this.db
      .update(schema.verificationTokens)
      .set({ consumedAt: new Date() })
      .where(
        and(
          eq(schema.verificationTokens.tokenHash, sha256Buf(token)),
          eq(schema.verificationTokens.purpose, 'password_reset'),
          isNull(schema.verificationTokens.consumedAt),
        ),
      )
      .returning();

    if (!row || row.expiresAt.getTime() <= Date.now()) {
      throw new BadRequestException('Invalid or expired password reset token.');
    }

    const passwordHash = await this.hashPassword(newPassword);
    await this.db
      .update(schema.users)
      .set({ passwordHash, failedLoginCount: 0, lockedUntil: null })
      .where(eq(schema.users.id, row.userId));

    // Invalidate all existing sessions upon password change (FR-ACCT-003)
    await this.db
      .update(schema.sessions)
      .set({ revokedAt: new Date(), revocationReason: 'password_reset' })
      .where(and(eq(schema.sessions.userId, row.userId), isNull(schema.sessions.revokedAt)));

    const [user] = await this.db.select().from(schema.users).where(eq(schema.users.id, row.userId)).limit(1);
    if (user) {
      await this.emailProvider.sendEmail({
        to: user.email,
        subject: 'Security alert: Your Linzer Hub password was changed',
        text: 'Your password was updated and all existing sessions have been signed out.',
      });
    }

    return { reset: true };
  }

  async requestSmsOtp(phone: string, countryCode: string | undefined, clientIp: string): Promise<SmsOtpRequestResponse> {
    const { phoneE164 } = this.smsAdapter.normalizePhone(phone, countryCode);
    const { code, expiresIn } = await this.smsAdapter.enforceVelocityAndIssueOtp(phoneE164, clientIp);
    return {
      accepted: true,
      phone_e164: phoneE164,
      expires_in: expiresIn,
      ...(this.env.NODE_ENV !== 'production' ? { dev_otp_code: code } : {}),
    };
  }

  async verifySmsOtp(userId: string, phoneE164: string, code: string): Promise<{ verified: true }> {
    const ok = await this.smsAdapter.verifyOtp(phoneE164, code);
    if (!ok) {
      throw new BadRequestException('Invalid or expired SMS verification code.');
    }
    await this.db
      .update(schema.users)
      .set({ phoneE164, phoneVerifiedAt: new Date() })
      .where(eq(schema.users.id, userId));
    return { verified: true };
  }

  async setupTotp(userId: string): Promise<TotpSetupResponse> {
    const profile = await this.buildUserProfile(userId);
    const { secret, otpauthUri, recoveryCodes } = createTotpSecret(profile.email);
    const encryptedSecret = encryptColumn(secret, this.env.APP_ENCRYPTION_KEY_V1);

    await this.db
      .update(schema.mfaCredentials)
      .set({ usedAt: new Date() })
      .where(and(eq(schema.mfaCredentials.userId, userId), isNull(schema.mfaCredentials.usedAt)));

    await this.db.insert(schema.mfaCredentials).values({
      id: crypto.randomUUID(),
      userId,
      type: 'totp_pending',
      secretCiphertext: encryptedSecret,
    });

    for (const rc of recoveryCodes) {
      await this.db.insert(schema.mfaCredentials).values({
        id: crypto.randomUUID(),
        userId,
        type: 'recovery_code',
        codeHash: sha256Buf(rc),
      });
    }

    return { secret, otpauth_uri: otpauthUri, recovery_codes: recoveryCodes };
  }

  async verifyTotpEnrollment(userId: string, code: string): Promise<{ mfa_enabled: true }> {
    const [pending] = await this.db
      .select()
      .from(schema.mfaCredentials)
      .where(
        and(
          eq(schema.mfaCredentials.userId, userId),
          eq(schema.mfaCredentials.type, 'totp_pending'),
          isNull(schema.mfaCredentials.usedAt),
        ),
      )
      .orderBy(desc(schema.mfaCredentials.createdAt))
      .limit(1);

    if (!pending || !pending.secretCiphertext) {
      throw new BadRequestException('No pending TOTP setup found.');
    }

    const secret = decryptColumn(pending.secretCiphertext, this.env.APP_ENCRYPTION_KEY_V1);
    if (!verifyTotpCode(secret, code)) {
      throw new BadRequestException('Invalid 6-digit TOTP code.');
    }

    await this.db
      .update(schema.mfaCredentials)
      .set({ type: 'totp' })
      .where(eq(schema.mfaCredentials.id, pending.id));

    const user = await this.buildUserProfile(userId);
    await this.emailProvider.sendEmail({
      to: user.email,
      subject: 'Security alert: Two-factor authentication enabled',
      text: 'TOTP two-factor authentication is now active on your Linzer Hub account.',
    });

    return { mfa_enabled: true };
  }

  async disableTotp(userId: string, code: string): Promise<{ mfa_enabled: false }> {
    const [active] = await this.db
      .select()
      .from(schema.mfaCredentials)
      .where(
        and(
          eq(schema.mfaCredentials.userId, userId),
          eq(schema.mfaCredentials.type, 'totp'),
          isNull(schema.mfaCredentials.usedAt),
        ),
      )
      .limit(1);
    if (!active || !active.secretCiphertext) {
      throw new BadRequestException('TOTP MFA is not enabled.');
    }
    const secret = decryptColumn(active.secretCiphertext, this.env.APP_ENCRYPTION_KEY_V1);
    if (!verifyTotpCode(secret, code)) {
      throw new UnauthorizedException('Invalid TOTP code.');
    }
    await this.db
      .update(schema.mfaCredentials)
      .set({ usedAt: new Date() })
      .where(and(eq(schema.mfaCredentials.userId, userId), isNull(schema.mfaCredentials.usedAt)));
    return { mfa_enabled: false };
  }

  async regenerateRecoveryCodes(userId: string): Promise<RecoveryCodesResponse> {
    const profile = await this.buildUserProfile(userId);
    const { recoveryCodes } = createTotpSecret(profile.email);

    await this.db
      .update(schema.mfaCredentials)
      .set({ usedAt: new Date() })
      .where(
        and(
          eq(schema.mfaCredentials.userId, userId),
          eq(schema.mfaCredentials.type, 'recovery_code'),
          isNull(schema.mfaCredentials.usedAt),
        ),
      );

    for (const rc of recoveryCodes) {
      await this.db.insert(schema.mfaCredentials).values({
        id: crypto.randomUUID(),
        userId,
        type: 'recovery_code',
        codeHash: sha256Buf(rc),
      });
    }
    return { recovery_codes: recoveryCodes };
  }

  async getPasskeyRegisterOptions(userId: string): Promise<PasskeyRegisterOptionsResponse> {
    const profile = await this.buildUserProfile(userId);
    const challenge = this.passkey.issueChallenge('register', userId);
    const url = new URL(this.env.APP_PUBLIC_BASE_URL);
    return {
      challenge,
      rp_id: url.hostname,
      rp_name: 'Linzer Hub',
      user_id: userId,
      user_name: profile.email,
    };
  }

  async verifyPasskeyRegistration(
    userId: string,
    body: { challenge: string; credential_id: string; public_key_spki_b64: string; label?: string; transports?: string[] },
  ): Promise<{ registered: true; credential_id: string }> {
    if (!this.passkey.consumeChallenge(body.challenge, 'register', userId)) {
      throw new BadRequestException('Invalid or expired passkey registration challenge.');
    }

    await this.db.insert(schema.webauthnCredentials).values({
      id: crypto.randomUUID(),
      userId,
      credentialId: body.credential_id,
      publicKeySpkiB64: body.public_key_spki_b64,
      transports: body.transports ?? ['internal'],
      label: body.label ?? 'Passkey',
    });

    return { registered: true, credential_id: body.credential_id };
  }

  async getPasskeyLoginOptions(emailInput: string): Promise<PasskeyLoginOptionsResponse> {
    const email = emailInput.trim().toLowerCase();
    const [user] = await this.db
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.email, email), isNull(schema.users.deletedAt)))
      .limit(1);

    const creds = user
      ? await this.db
          .select({ credentialId: schema.webauthnCredentials.credentialId })
          .from(schema.webauthnCredentials)
          .where(eq(schema.webauthnCredentials.userId, user.id))
      : [];

    const url = new URL(this.env.APP_PUBLIC_BASE_URL);
    return {
      challenge: this.passkey.issueChallenge('login', user?.id ?? null),
      rp_id: url.hostname,
      allow_credentials: creds.map((c) => c.credentialId),
    };
  }

  async verifyPasskeyLogin(
    body: { challenge: string; credential_id: string; signature_b64: string; device_name?: string },
    ctx: { userAgent: string; ipAddress: string },
  ): Promise<AuthTokenResponse> {
    const [cred] = await this.db
      .select()
      .from(schema.webauthnCredentials)
      .where(eq(schema.webauthnCredentials.credentialId, body.credential_id))
      .limit(1);

    if (!cred) {
      throw new UnauthorizedException('Unknown passkey credential.');
    }
    if (!this.passkey.consumeChallenge(body.challenge, 'login', cred.userId)) {
      throw new BadRequestException('Invalid or expired passkey login challenge.');
    }

    const ok = this.passkey.verifyAssertionSignature({
      publicKeySpkiB64: cred.publicKeySpkiB64,
      challenge: body.challenge,
      signatureB64: body.signature_b64,
    });
    if (!ok) {
      throw new UnauthorizedException('Passkey signature verification failed.');
    }

    await this.db
      .update(schema.webauthnCredentials)
      .set({ counter: cred.counter + 1, lastUsedAt: new Date() })
      .where(eq(schema.webauthnCredentials.id, cred.id));

    const [user] = await this.db
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.id, cred.userId), isNull(schema.users.deletedAt)))
      .limit(1);
    if (!user) {
      throw new UnauthorizedException('User account unavailable.');
    }

    return this.issueSessionBundle({
      userId: user.id,
      isSystemAdmin: user.isSystemAdmin,
      isGuest: user.isGuest,
      deviceName: body.device_name || `Passkey (${cred.label})`,
      userAgent: ctx.userAgent,
      ipAddress: ctx.ipAddress,
    });
  }

  async startOAuth(provider: OAuthProvider, redirectTo?: string, codeChallenge?: string): Promise<OAuthStartResponse> {
    const start = await this.oidcAdapter.createStartChallenge(provider, redirectTo, codeChallenge);
    return {
      provider,
      authorization_url: start.authorizationUrl,
      state: start.state,
      ...(start.devCodeVerifier ? { dev_code_verifier: start.devCodeVerifier } : {}),
      ...(start.devCode ? { dev_code: start.devCode } : {}),
    };
  }

  async completeOAuthCallback(
    provider: OAuthProvider,
    body: {
      code: string;
      state: string;
      code_verifier: string;
      email?: string;
      display_name?: string;
      redirect_to?: string;
      device_name?: string;
    },
    ctx: { userAgent: string; ipAddress: string },
  ): Promise<AuthTokenResponse> {
    const { redirectTo } = this.oidcAdapter.verifyCallbackState({
      provider,
      state: body.state,
      codeVerifier: body.code_verifier,
    });

    const email = (body.email || `${provider}-user@linzerhub.local`).trim().toLowerCase();
    const subject = `${provider}:${email}`;

    const [linked] = await this.db
      .select()
      .from(schema.authIdentities)
      .where(and(eq(schema.authIdentities.provider, provider), eq(schema.authIdentities.providerSubject, subject)))
      .limit(1);

    let userId: string;
    let isSystemAdmin = false;
    let isGuest = false;

    if (linked) {
      userId = linked.userId;
      const [u] = await this.db.select().from(schema.users).where(eq(schema.users.id, userId)).limit(1);
      isSystemAdmin = u?.isSystemAdmin ?? false;
      isGuest = u?.isGuest ?? false;
    } else {
      const [byEmail] = await this.db
        .select()
        .from(schema.users)
        .where(and(eq(schema.users.email, email), isNull(schema.users.deletedAt)))
        .limit(1);

      if (byEmail) {
        userId = byEmail.id;
        isSystemAdmin = byEmail.isSystemAdmin;
        isGuest = byEmail.isGuest;
      } else {
        userId = crypto.randomUUID();
        await this.db.insert(schema.users).values({
          id: userId,
          email,
          emailVerifiedAt: new Date(),
          displayName: body.display_name || `${provider} User`,
          regionalPrefs: { unit_system: 'metric', clock: '24h', week_start: 'mon', currency: 'USD' },
          notificationPrefs: { security_alerts: true, transactional: true, marketing: false },
        });
      }

      await this.db.insert(schema.authIdentities).values({
        id: crypto.randomUUID(),
        userId,
        provider,
        providerSubject: subject,
        providerEmail: email,
      });
    }

    return this.issueSessionBundle({
      userId,
      isSystemAdmin,
      isGuest,
      deviceName: body.device_name || `OAuth (${provider})`,
      userAgent: ctx.userAgent,
      ipAddress: ctx.ipAddress,
      redirectTo: body.redirect_to || redirectTo,
    });
  }

  async getMe(userId: string): Promise<UserProfile> {
    return this.buildUserProfile(userId);
  }

  async updateMe(
    userId: string,
    body: {
      display_name?: string;
      locale?: 'en' | 'he';
      timezone?: string;
      regional_prefs?: Record<string, unknown>;
      notification_prefs?: { transactional?: boolean; marketing?: boolean };
      new_email?: string;
    },
  ): Promise<{ user: UserProfile; dev_email_change_token?: string }> {
    const current = await this.buildUserProfile(userId);
    let devToken: string | undefined;

    await this.db
      .update(schema.users)
      .set({
        ...(body.display_name ? { displayName: body.display_name.trim() } : {}),
        ...(body.locale ? { locale: body.locale } : {}),
        ...(body.timezone ? { timezone: body.timezone } : {}),
        ...(body.regional_prefs ? { regionalPrefs: { ...current.regional_prefs, ...body.regional_prefs } } : {}),
        ...(body.notification_prefs
          ? {
              notificationPrefs: {
                security_alerts: true,
                transactional: body.notification_prefs.transactional ?? current.notification_prefs.transactional,
                marketing: body.notification_prefs.marketing ?? current.notification_prefs.marketing,
              },
            }
          : {}),
      })
      .where(eq(schema.users.id, userId));

    if (body.new_email && body.new_email.trim().toLowerCase() !== current.email) {
      const nextEmail = body.new_email.trim().toLowerCase();
      devToken = await this.createVerificationToken(userId, 'email_change', 24 * 60 * 60 * 1000, nextEmail);
      await this.emailProvider.sendEmail({
        to: nextEmail,
        subject: 'Confirm your new Linzer Hub email address',
        text: `Verify email change using token: ${devToken}`,
      });
    }

    return {
      user: await this.buildUserProfile(userId),
      ...(this.env.NODE_ENV !== 'production' && devToken ? { dev_email_change_token: devToken } : {}),
    };
  }

  async listSessions(userId: string, currentSessionId?: string): Promise<SessionSummary[]> {
    const rows = await this.db
      .select()
      .from(schema.sessions)
      .where(and(eq(schema.sessions.userId, userId), isNull(schema.sessions.revokedAt)))
      .orderBy(desc(schema.sessions.lastActiveAt));

    return rows.map((r) => ({
      id: r.id,
      family_id: r.familyId,
      device_name: r.deviceName,
      user_agent: r.userAgent,
      ip_address: r.ipAddress,
      current: r.id === currentSessionId,
      last_active_at: r.lastActiveAt.toISOString(),
      expires_at: r.expiresAt.toISOString(),
      created_at: r.createdAt.toISOString(),
    }));
  }

  async revokeSession(userId: string, targetSessionId: string): Promise<{ revoked: true }> {
    await this.db
      .update(schema.sessions)
      .set({ revokedAt: new Date(), revocationReason: 'user_revoked_device' })
      .where(and(eq(schema.sessions.id, targetSessionId), eq(schema.sessions.userId, userId), isNull(schema.sessions.revokedAt)));
    return { revoked: true };
  }

  async revokeAllSessions(userId: string): Promise<{ revoked_all: true }> {
    await this.db
      .update(schema.sessions)
      .set({ revokedAt: new Date(), revocationReason: 'sign_out_everywhere' })
      .where(and(eq(schema.sessions.userId, userId), isNull(schema.sessions.revokedAt)));
    return { revoked_all: true };
  }

  async listIdentities(userId: string): Promise<LinkedIdentity[]> {
    const rows = await this.db
      .select()
      .from(schema.authIdentities)
      .where(eq(schema.authIdentities.userId, userId));
    return rows.map((r) => ({
      id: r.id,
      provider: r.provider as OAuthProvider,
      provider_subject: r.providerSubject,
      provider_email: r.providerEmail ?? null,
      created_at: r.createdAt.toISOString(),
    }));
  }

  async linkIdentity(
    userId: string,
    body: { provider: OAuthProvider; provider_subject: string; provider_email: string },
  ): Promise<LinkedIdentity> {
    const id = crypto.randomUUID();
    await this.db
      .insert(schema.authIdentities)
      .values({
        id,
        userId,
        provider: body.provider,
        providerSubject: body.provider_subject,
        providerEmail: body.provider_email.toLowerCase(),
      })
      .onConflictDoNothing();

    const [saved] = await this.db
      .select()
      .from(schema.authIdentities)
      .where(and(eq(schema.authIdentities.provider, body.provider), eq(schema.authIdentities.providerSubject, body.provider_subject)))
      .limit(1);

    if (!saved || saved.userId !== userId) {
      throw new ConflictException('This external identity is already linked to another user.');
    }

    return {
      id: saved.id,
      provider: saved.provider as OAuthProvider,
      provider_subject: saved.providerSubject,
      provider_email: saved.providerEmail ?? null,
      created_at: saved.createdAt.toISOString(),
    };
  }

  async unlinkIdentity(userId: string, identityId: string): Promise<{ unlinked: true }> {
    const [user] = await this.db.select().from(schema.users).where(eq(schema.users.id, userId)).limit(1);
    const identities = await this.db.select().from(schema.authIdentities).where(eq(schema.authIdentities.userId, userId));
    const hasPassword = Boolean(user?.passwordHash);
    if (!hasPassword && identities.length <= 1) {
      throw new BadRequestException('Cannot unlink your only remaining authentication method.');
    }

    await this.db
      .delete(schema.authIdentities)
      .where(and(eq(schema.authIdentities.id, identityId), eq(schema.authIdentities.userId, userId)));
    return { unlinked: true };
  }

  async startGdprExport(userId: string): Promise<GdprExportJob> {
    const jobId = crypto.randomUUID();
    await this.db.insert(schema.importExportJobs).values({
      id: jobId,
      userId,
      kind: 'gdpr_export',
      status: 'queued',
      progressPct: 0,
    });
    await this.exportWorker.enqueueExport(jobId, userId);
    return this.getGdprExportJob(userId, jobId);
  }

  async getGdprExportJob(userId: string, jobId: string): Promise<GdprExportJob> {
    const [job] = await this.db
      .select()
      .from(schema.importExportJobs)
      .where(and(eq(schema.importExportJobs.id, jobId), eq(schema.importExportJobs.userId, userId)))
      .limit(1);

    if (!job) {
      throw new NotFoundException('GDPR export job not found.');
    }

    return {
      id: job.id,
      status: job.status as GdprExportJob['status'],
      progress_pct: job.progressPct,
      object_key: job.resultObjectKey ?? null,
      json_payload: job.resultJson ?? null,
      csv_payload: job.resultCsv ?? null,
      created_at: job.createdAt.toISOString(),
      completed_at: job.completedAt ? job.completedAt.toISOString() : null,
    };
  }

  async deleteAccountSelfService(userId: string): Promise<{ deleted: true }> {
    await this.revokeAllSessions(userId);
    await this.db.delete(schema.pushTokens).where(eq(schema.pushTokens.userId, userId));
    await this.db.delete(schema.authIdentities).where(eq(schema.authIdentities.userId, userId));
    await this.db.delete(schema.mfaCredentials).where(eq(schema.mfaCredentials.userId, userId));
    await this.db.delete(schema.webauthnCredentials).where(eq(schema.webauthnCredentials.userId, userId));
    await this.db
      .update(schema.users)
      .set({
        email: `deleted+${userId}@redacted.local`,
        phoneE164: null,
        passwordHash: null,
        displayName: 'Deleted User',
        deletedAt: new Date(),
      })
      .where(eq(schema.users.id, userId));
    return { deleted: true };
  }

  async requestPublicDeletion(emailInput: string): Promise<AccountDeletionRequestResponse> {
    const email = emailInput.trim().toLowerCase();
    const [user] = await this.db
      .select()
      .from(schema.users)
      .where(and(eq(schema.users.email, email), isNull(schema.users.deletedAt)))
      .limit(1);
    if (!user) {
      return { accepted: true };
    }
    const token = await this.createVerificationToken(user.id, 'account_delete', 60 * 60 * 1000, email);
    await this.emailProvider.sendEmail({
      to: email,
      subject: 'Confirm account deletion — Linzer Hub',
      text: `Confirm account deletion with token: ${token}\nURL: ${this.env.APP_PUBLIC_BASE_URL}/account-deletion?token=${encodeURIComponent(token)}`,
    });
    return {
      accepted: true,
      ...(this.env.NODE_ENV !== 'production' ? { dev_deletion_token: token } : {}),
    };
  }

  async confirmPublicDeletion(token: string): Promise<{ deleted: true }> {
    const [row] = await this.db
      .update(schema.verificationTokens)
      .set({ consumedAt: new Date() })
      .where(
        and(
          eq(schema.verificationTokens.tokenHash, sha256Buf(token)),
          eq(schema.verificationTokens.purpose, 'account_delete'),
          isNull(schema.verificationTokens.consumedAt),
        ),
      )
      .returning();

    if (!row || row.expiresAt.getTime() <= Date.now()) {
      throw new BadRequestException('Invalid or expired deletion confirmation token.');
    }
    return this.deleteAccountSelfService(row.userId);
  }

  async checkWorkspaceRbac(userId: string, isSystemAdmin: boolean, workspaceId: string, action: RbacAction): Promise<RbacCheckResponse> {
    const [member] = await this.db
      .select({ role: schema.workspaceMembers.role })
      .from(schema.workspaceMembers)
      .where(and(eq(schema.workspaceMembers.workspaceId, workspaceId), eq(schema.workspaceMembers.userId, userId)))
      .limit(1);

    const decision = evaluateRbacPermission({
      isSystemAdmin,
      workspaceRole: (member?.role as WorkspaceRole | undefined) ?? null,
      action,
    });

    if (!decision.allowed) {
      throw new ForbiddenException(decision.reason || 'Insufficient permissions.');
    }

    return {
      allowed: true,
      role: decision.role,
      action,
    };
  }
}
