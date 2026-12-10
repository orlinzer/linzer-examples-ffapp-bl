import { Injectable } from '@nestjs/common';
import type { AttestationProvider } from '../../ports';

/**
 * Pluggable client attestation adapter supporting Cloudflare Turnstile when configured
 * or deterministic test/dev verification in $0 local environments (NFR-SEC-016).
 */
@Injectable()
export class TurnstileAttestationAdapter implements AttestationProvider {
  constructor(private readonly secretKey?: string, private readonly nodeEnv: string = 'development') {}

  async verifyToken(token: string, remoteIp?: string): Promise<boolean> {
    const trimmed = token.trim();
    if (!trimmed || trimmed === 'invalid' || trimmed === 'reject') {
      return false;
    }

    if (this.secretKey && this.nodeEnv !== 'test') {
      try {
        const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            secret: this.secretKey,
            response: trimmed,
            ...(remoteIp ? { remoteip: remoteIp } : {}),
          }),
          signal: AbortSignal.timeout(4000),
        });
        if (!res.ok) {
          return false;
        }
        const json = (await res.json()) as { success?: boolean };
        return json.success === true;
      } catch {
        return false;
      }
    }

    return trimmed.length >= 4;
  }
}
