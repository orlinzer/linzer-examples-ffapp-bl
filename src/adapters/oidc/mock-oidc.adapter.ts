import crypto from 'node:crypto';
import type { OAuthProvider } from '@ffapp/contracts';
import { BadRequestException, ForbiddenException, Injectable } from '@nestjs/common';
import { sanitizeRedirectTarget } from '../../domain/auth/redirect.policy';
import type { AuthOidcProvider } from '../../ports';

interface SignedStatePayload {
  provider: OAuthProvider;
  verifierHash: string;
  redirectTo: string;
  exp: number;
}

/**
 * Dev-only Mock OIDC + PKCE S256 & HMAC state verifier (FR-AUTH-002, TEC-003).
 */
@Injectable()
export class MockOidcAdapter implements AuthOidcProvider {
  constructor(
    private readonly signingSecret: string,
    private readonly publicBaseUrl: string,
    private readonly nodeEnv: string,
  ) {}

  async getAuthorizationUrl(provider: string, state: string, codeChallenge: string): Promise<string> {
    const path = `/api/v1/auth/oauth/${encodeURIComponent(provider)}/callback?state=${encodeURIComponent(state)}&code_challenge=${encodeURIComponent(codeChallenge)}`;
    return `${this.publicBaseUrl.replace(/\/$/, '')}${path}`;
  }

  async createStartChallenge(
    provider: OAuthProvider,
    redirectTo?: string,
    externalChallenge?: string,
  ): Promise<{
    authorizationUrl: string;
    state: string;
    devCodeVerifier?: string;
    devCode?: string;
  }> {
    if (this.nodeEnv === 'production' && provider === 'mock_oidc') {
      throw new ForbiddenException('Mock OIDC is strictly disabled in production.');
    }

    const codeVerifier = crypto.randomBytes(24).toString('base64url');
    const verifierHash =
      externalChallenge ??
      crypto.createHash('sha256').update(codeVerifier).digest('base64url');

    const payload: SignedStatePayload = {
      provider,
      verifierHash,
      redirectTo: sanitizeRedirectTarget(redirectTo, '/'),
      exp: Math.floor(Date.now() / 1000) + 600,
    };
    const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const sig = crypto.createHmac('sha256', this.signingSecret).update(body).digest('base64url');
    const state = `${body}.${sig}`;

    const authorizationUrl = await this.getAuthorizationUrl(provider, state, verifierHash);
    return {
      authorizationUrl,
      state,
      ...(this.nodeEnv !== 'production'
        ? {
            devCodeVerifier: externalChallenge ? undefined : codeVerifier,
            devCode: `mock-code-${crypto.randomBytes(8).toString('hex')}`,
          }
        : {}),
    };
  }

  verifyCallbackState(input: {
    provider: OAuthProvider;
    state: string;
    codeVerifier: string;
  }): { redirectTo: string } {
    const parts = input.state.split('.');
    if (parts.length !== 2) {
      throw new BadRequestException('Invalid OAuth state format.');
    }
    const [body, sig] = parts as [string, string];
    const expectedSig = crypto.createHmac('sha256', this.signingSecret).update(body).digest('base64url');
    const sigBuf = Buffer.from(sig, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      throw new BadRequestException('Invalid OAuth state signature.');
    }

    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as SignedStatePayload;
    if (payload.provider !== input.provider || payload.exp < Math.floor(Date.now() / 1000)) {
      throw new BadRequestException('OAuth state expired or provider mismatched.');
    }

    const computedChallenge = crypto.createHash('sha256').update(input.codeVerifier).digest('base64url');
    if (computedChallenge !== payload.verifierHash) {
      throw new BadRequestException('PKCE code_verifier mismatch.');
    }

    return { redirectTo: payload.redirectTo };
  }
}
