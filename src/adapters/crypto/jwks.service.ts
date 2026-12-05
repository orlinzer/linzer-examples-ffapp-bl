import crypto, { type KeyObject } from 'node:crypto';
import type { JwksKey, JwksResponse } from '@ffapp/contracts';
import { Injectable } from '@nestjs/common';

export interface AccessTokenClaims {
  sub: string;
  sid: string;
  is_admin: boolean;
  is_guest: boolean;
  jti: string;
  iat: number;
  exp: number;
}

interface Ed25519KeySlot {
  kid: string;
  privateKey: KeyObject;
  publicKey: KeyObject;
  jwk: JwksKey;
}

function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64url');
}

function base64UrlDecode(input: string): Buffer {
  return Buffer.from(input, 'base64url');
}

/**
 * Ed25519 JWT signer/verifier + JWKS keyset with zero-downtime key rotation (NFR-SEC-004).
 */
@Injectable()
export class JwksService {
  private readonly keys: Ed25519KeySlot[] = [];

  constructor() {
    this.rotateKey();
  }

  rotateKey(): { kid: string } {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const jwkRaw = publicKey.export({ format: 'jwk' }) as { x?: string };
    const kid = `lzh-${crypto.randomBytes(6).toString('hex')}`;
    const slot: Ed25519KeySlot = {
      kid,
      privateKey,
      publicKey,
      jwk: {
        kty: 'OKP',
        crv: 'Ed25519',
        alg: 'EdDSA',
        use: 'sig',
        kid,
        x: jwkRaw.x ?? '',
      },
    };
    this.keys.unshift(slot);
    if (this.keys.length > 3) {
      this.keys.length = 3;
    }
    return { kid };
  }

  getPublicJwks(): JwksResponse {
    return { keys: this.keys.map((k) => k.jwk) };
  }

  signAccessToken(
    input: Omit<AccessTokenClaims, 'jti' | 'iat' | 'exp'>,
    ttlSec = 900,
  ): { token: string; kid: string; expiresIn: number } {
    const active = this.keys[0];
    if (!active) {
      throw new Error('No signing key available.');
    }
    const now = Math.floor(Date.now() / 1000);
    const claims: AccessTokenClaims = {
      ...input,
      jti: crypto.randomUUID(),
      iat: now,
      exp: now + ttlSec,
    };

    const headerB64 = base64UrlEncode(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: active.kid }));
    const payloadB64 = base64UrlEncode(JSON.stringify(claims));
    const signingInput = `${headerB64}.${payloadB64}`;
    const signature = crypto.sign(null, Buffer.from(signingInput, 'utf8'), active.privateKey);
    return {
      token: `${signingInput}.${base64UrlEncode(signature)}`,
      kid: active.kid,
      expiresIn: ttlSec,
    };
  }

  verifyAccessToken(token: string): AccessTokenClaims | null {
    const parts = token.split('.');
    if (parts.length !== 3) {
      return null;
    }
    const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
    try {
      const header = JSON.parse(base64UrlDecode(headerB64).toString('utf8')) as { alg?: string; kid?: string };
      if (header.alg !== 'EdDSA' || !header.kid) {
        return null;
      }
      const keySlot = this.keys.find((k) => k.kid === header.kid);
      if (!keySlot) {
        return null;
      }
      const ok = crypto.verify(
        null,
        Buffer.from(`${headerB64}.${payloadB64}`, 'utf8'),
        keySlot.publicKey,
        base64UrlDecode(sigB64),
      );
      if (!ok) {
        return null;
      }
      const claims = JSON.parse(base64UrlDecode(payloadB64).toString('utf8')) as AccessTokenClaims;
      if (!claims.exp || claims.exp <= Math.floor(Date.now() / 1000)) {
        return null;
      }
      return claims;
    } catch {
      return null;
    }
  }
}
