import crypto from 'node:crypto';
import { Injectable } from '@nestjs/common';

interface ChallengeRecord {
  userId: string | null;
  kind: 'register' | 'login';
  expiresAt: number;
}

/**
 * WebAuthn / Passkey challenge manager & SPKI Ed25519/ECDSA signature verifier (FR-AUTH-004).
 */
@Injectable()
export class PasskeyAdapter {
  private readonly challenges = new Map<string, ChallengeRecord>();

  issueChallenge(kind: 'register' | 'login', userId: string | null): string {
    const now = Date.now();
    for (const [k, v] of this.challenges.entries()) {
      if (v.expiresAt < now) {
        this.challenges.delete(k);
      }
    }
    const challenge = crypto.randomBytes(32).toString('base64url');
    this.challenges.set(challenge, {
      userId,
      kind,
      expiresAt: now + 5 * 60 * 1000,
    });
    return challenge;
  }

  consumeChallenge(challenge: string, kind: 'register' | 'login', expectedUserId?: string): boolean {
    const rec = this.challenges.get(challenge);
    if (!rec) {
      return false;
    }
    this.challenges.delete(challenge);
    if (rec.kind !== kind || rec.expiresAt < Date.now()) {
      return false;
    }
    if (expectedUserId && rec.userId !== expectedUserId) {
      return false;
    }
    return true;
  }

  verifyAssertionSignature(input: {
    publicKeySpkiB64: string;
    challenge: string;
    signatureB64: string;
  }): boolean {
    try {
      const spkiDer = Buffer.from(input.publicKeySpkiB64, 'base64');
      const keyObj = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
      const msg = Buffer.from(input.challenge, 'utf8');
      const sig = Buffer.from(input.signatureB64, 'base64');
      if (keyObj.asymmetricKeyType === 'ed25519') {
        return crypto.verify(null, msg, keyObj, sig);
      }
      return crypto.verify('sha256', msg, keyObj, sig);
    } catch {
      return false;
    }
  }
}
