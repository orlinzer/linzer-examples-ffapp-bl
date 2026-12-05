import type {
  AdProvider,
  AttestationProvider,
  AuthOidcProvider,
  BillingProvider,
  EmailProvider,
  EmbeddingProvider,
  LlmProvider,
  MalwareScanner,
  PushProvider,
  SmsProvider,
} from '../../ports';

/** Stage 1 $0 default Hexagonal adapters implementing the 11 vendor ports (DES-ARC-004). */

export class LocalStoreBillingSimAdapter implements BillingProvider {
  async listCatalog() {
    return [
      { code: 'free', name: 'Free', priceCents: 0 },
      { code: 'pro_monthly', name: 'Pro Monthly', priceCents: 1500 },
      { code: 'pro_yearly', name: 'Pro Yearly', priceCents: 14400 },
    ];
  }
}

export class DevMockOidcAdapter implements AuthOidcProvider {
  async getAuthorizationUrl(provider: string, state: string, codeChallenge: string) {
    return `/api/v1/auth/oauth/${provider}/callback?state=${encodeURIComponent(state)}&challenge=${encodeURIComponent(codeChallenge)}`;
  }
}

export class MailpitEmailAdapter implements EmailProvider {
  public readonly sent: Array<{ to: string; subject: string; text: string }> = [];
  async sendEmail(input: { to: string; subject: string; text: string }) {
    this.sent.push(input);
  }
}

export class LocalPushDevSinkAdapter implements PushProvider {
  public readonly sent: Array<{ token: string; title: string; body: string }> = [];
  async sendPush(input: { token: string; title: string; body: string }) {
    this.sent.push(input);
  }
}

export class LocalSmsDevSinkAdapter implements SmsProvider {
  public readonly sent: Array<{ phoneE164: string; code: string }> = [];
  async sendOtp(phoneE164: string, code: string) {
    this.sent.push({ phoneE164, code });
  }
}

export class TestAdPolicyAdapter implements AdProvider {
  async verifySsvCallback(payload: Record<string, string>) {
    return Boolean(payload['transaction_id']);
  }
}

export class LocalMockAttestationAdapter implements AttestationProvider {
  async verifyToken(token: string) {
    return token.length > 0;
  }
}

export class EicarDeterministicScanner implements MalwareScanner {
  async scanBuffer(bytes: Uint8Array) {
    const content = Buffer.from(bytes).toString('utf8');
    if (content.includes('X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR')) {
      return { clean: false, signature: 'Eicar-Test-Signature' };
    }
    return { clean: true };
  }
}

export class DeterministicCiLlmMock implements LlmProvider {
  async complete(prompt: string) {
    return { text: `Deterministic response for: ${prompt.slice(0, 64)}`, model: 'qwen2.5:1.5b-mock' };
  }
}

export class HashCiEmbedMock implements EmbeddingProvider {
  async embed(_text: string) {
    return new Array<number>(768).fill(0);
  }
}
