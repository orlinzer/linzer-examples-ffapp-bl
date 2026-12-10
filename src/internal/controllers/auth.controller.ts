import {
  AccountDeletionConfirmSchema,
  AccountDeletionRequestSchema,
  GuestCreateRequestSchema,
  GuestMigrateRequestSchema,
  LoginRequestSchema,
  OAuthCallbackRequestSchema,
  OAuthProviderSchema,
  OAuthStartQuerySchema,
  PasskeyLoginOptionsRequestSchema,
  PasskeyLoginVerifyRequestSchema,
  PasskeyRegisterVerifyRequestSchema,
  PasswordResetConfirmSchema,
  PasswordResetRequestSchema,
  RefreshRequestSchema,
  RegisterRequestSchema,
  SmsOtpRequestSchema,
  SmsOtpVerifySchema,
  TotpCodeRequestSchema,
  VerifyEmailRequestSchema,
} from '@ffapp/contracts';
import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Headers,
  Inject,
  Param,
  Post,
  Query,
  Req,
  UnauthorizedException,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';
import { AuthService } from '../../adapters/auth/auth.service';
import { JwksService } from '../../adapters/crypto/jwks.service';

function extractClientCtx(req: FastifyRequest, forwardedIp?: string) {
  return {
    userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : 'unknown',
    ipAddress: forwardedIp || req.ip || '127.0.0.1',
  };
}

function requireAuthUserId(userIdHeader?: string): string {
  if (!userIdHeader) {
    throw new UnauthorizedException('Missing verified X-Auth-User-Id internal context.');
  }
  return userIdHeader;
}

@Controller('internal/v1')
export class AuthInternalController {
  constructor(
    @Inject(AuthService) private readonly authService: AuthService,
    @Inject(JwksService) private readonly jwks: JwksService,
  ) {}

  @Get('jwks')
  getJwks() {
    return this.jwks.getPublicJwks();
  }

  @Post('jwks/rotate')
  rotateJwks() {
    return this.jwks.rotateKey();
  }

  @Post('auth/register')
  register(
    @Body() raw: unknown,
    @Req() req: FastifyRequest,
    @Headers('x-forwarded-for') forwardedIp?: string,
  ) {
    const body = RegisterRequestSchema.parse(raw);
    return this.authService.register(body, extractClientCtx(req, forwardedIp));
  }

  @Post('auth/login')
  login(
    @Body() raw: unknown,
    @Req() req: FastifyRequest,
    @Headers('x-forwarded-for') forwardedIp?: string,
  ) {
    const body = LoginRequestSchema.parse(raw);
    return this.authService.login(body, extractClientCtx(req, forwardedIp));
  }

  @Post('auth/refresh')
  refresh(
    @Body() raw: unknown,
    @Req() req: FastifyRequest,
    @Headers('x-forwarded-for') forwardedIp?: string,
  ) {
    const body = RefreshRequestSchema.parse(raw ?? {});
    return this.authService.refresh(body.refresh_token ?? '', extractClientCtx(req, forwardedIp));
  }

  @Post('auth/logout')
  logout(
    @Body() raw: { refresh_token?: string } | undefined,
    @Headers('x-auth-session-id') sessionId?: string,
    @Headers('x-auth-user-id') userId?: string,
  ) {
    return this.authService.logout(sessionId, raw?.refresh_token, userId);
  }

  @Post('auth/guest')
  createGuest(
    @Body() raw: unknown,
    @Req() req: FastifyRequest,
    @Headers('x-forwarded-for') forwardedIp?: string,
  ) {
    const body = GuestCreateRequestSchema.parse(raw ?? {});
    return this.authService.createGuest(body, extractClientCtx(req, forwardedIp));
  }

  @Post('auth/guest/migrate')
  migrateGuest(
    @Headers('x-auth-user-id') userId: string | undefined,
    @Body() raw: unknown,
    @Req() req: FastifyRequest,
    @Headers('x-forwarded-for') forwardedIp?: string,
  ) {
    const body = GuestMigrateRequestSchema.parse(raw);
    return this.authService.migrateGuest(requireAuthUserId(userId), body, extractClientCtx(req, forwardedIp));
  }

  @Post('auth/verify-email')
  verifyEmail(@Body() raw: unknown) {
    const body = VerifyEmailRequestSchema.parse(raw);
    return this.authService.verifyEmail(body.token);
  }

  @Post('auth/password-reset/request')
  requestPasswordReset(@Body() raw: unknown) {
    const body = PasswordResetRequestSchema.parse(raw);
    return this.authService.requestPasswordReset(body.email);
  }

  @Post('auth/password-reset/confirm')
  confirmPasswordReset(@Body() raw: unknown) {
    const body = PasswordResetConfirmSchema.parse(raw);
    return this.authService.confirmPasswordReset(body.token, body.new_password);
  }

  @Post('auth/sms-otp/request')
  requestSmsOtp(
    @Body() raw: unknown,
    @Req() req: FastifyRequest,
    @Headers('x-forwarded-for') forwardedIp?: string,
  ) {
    const body = SmsOtpRequestSchema.parse(raw);
    return this.authService.requestSmsOtp(body.phone, body.country_code, forwardedIp || req.ip || '127.0.0.1');
  }

  @Post('auth/sms-otp/verify')
  verifySmsOtp(@Headers('x-auth-user-id') userId: string | undefined, @Body() raw: unknown) {
    const body = SmsOtpVerifySchema.parse(raw);
    return this.authService.verifySmsOtp(requireAuthUserId(userId), body.phone_e164, body.code);
  }

  @Post('auth/mfa/totp/setup')
  setupTotp(@Headers('x-auth-user-id') userId: string | undefined) {
    return this.authService.setupTotp(requireAuthUserId(userId));
  }

  @Post('auth/mfa/totp/verify')
  verifyTotp(@Headers('x-auth-user-id') userId: string | undefined, @Body() raw: unknown) {
    const body = TotpCodeRequestSchema.parse(raw);
    return this.authService.verifyTotpEnrollment(requireAuthUserId(userId), body.code);
  }

  @Post('auth/mfa/totp/disable')
  disableTotp(@Headers('x-auth-user-id') userId: string | undefined, @Body() raw: unknown) {
    const body = TotpCodeRequestSchema.parse(raw);
    return this.authService.disableTotp(requireAuthUserId(userId), body.code);
  }

  @Post('auth/mfa/recovery/regenerate')
  regenerateRecoveryCodes(@Headers('x-auth-user-id') userId: string | undefined) {
    return this.authService.regenerateRecoveryCodes(requireAuthUserId(userId));
  }

  @Post('auth/passkeys/register/options')
  passkeyRegisterOptions(@Headers('x-auth-user-id') userId: string | undefined) {
    return this.authService.getPasskeyRegisterOptions(requireAuthUserId(userId));
  }

  @Post('auth/passkeys/register/verify')
  passkeyRegisterVerify(@Headers('x-auth-user-id') userId: string | undefined, @Body() raw: unknown) {
    const body = PasskeyRegisterVerifyRequestSchema.parse(raw);
    return this.authService.verifyPasskeyRegistration(requireAuthUserId(userId), body);
  }

  @Post('auth/passkeys/login/options')
  passkeyLoginOptions(@Body() raw: unknown) {
    const body = PasskeyLoginOptionsRequestSchema.parse(raw);
    return this.authService.getPasskeyLoginOptions(body.email);
  }

  @Post('auth/passkeys/login/verify')
  passkeyLoginVerify(
    @Body() raw: unknown,
    @Req() req: FastifyRequest,
    @Headers('x-forwarded-for') forwardedIp?: string,
  ) {
    const body = PasskeyLoginVerifyRequestSchema.parse(raw);
    return this.authService.verifyPasskeyLogin(body, extractClientCtx(req, forwardedIp));
  }

  @Get('auth/oauth/:provider/start')
  startOAuth(@Param('provider') providerRaw: string, @Query() rawQuery: unknown) {
    const provider = OAuthProviderSchema.safeParse(providerRaw);
    if (!provider.success) {
      throw new BadRequestException('Unsupported OAuth provider.');
    }
    const q = OAuthStartQuerySchema.parse(rawQuery ?? {});
    return this.authService.startOAuth(provider.data, q.redirect_to, q.code_challenge);
  }

  @Post('auth/oauth/:provider/callback')
  completeOAuth(
    @Param('provider') providerRaw: string,
    @Body() raw: unknown,
    @Req() req: FastifyRequest,
    @Headers('x-forwarded-for') forwardedIp?: string,
  ) {
    const provider = OAuthProviderSchema.safeParse(providerRaw);
    if (!provider.success) {
      throw new BadRequestException('Unsupported OAuth provider.');
    }
    const body = OAuthCallbackRequestSchema.parse(raw);
    return this.authService.completeOAuthCallback(provider.data, body, extractClientCtx(req, forwardedIp));
  }

  @Post('account-deletion/request')
  requestPublicDeletion(@Body() raw: unknown) {
    const body = AccountDeletionRequestSchema.parse(raw);
    return this.authService.requestPublicDeletion(body.email);
  }

  @Post('account-deletion/confirm')
  confirmPublicDeletion(@Body() raw: unknown) {
    const body = AccountDeletionConfirmSchema.parse(raw);
    return this.authService.confirmPublicDeletion(body.token);
  }
}
