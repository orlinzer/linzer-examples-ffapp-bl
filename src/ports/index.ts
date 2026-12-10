import type { DependencyCheck, WsEventEnvelope } from '@ffapp/contracts';

export * from './tokens';

export interface SystemSnapshot {
  seededPersonas: number;
  seededWorkspaces: number;
  flags: Array<{ key: string; enabled: boolean }>;
  legalDocs: Array<{ docType: string; version: string }>;
}

export interface SystemRepository {
  ping(): Promise<DependencyCheck>;
  getSystemSnapshot(): Promise<SystemSnapshot>;
}

export interface CachePubSubPort {
  ping(): Promise<DependencyCheck>;
  publishTenantEvent(event: WsEventEnvelope): Promise<void>;
}

export interface ObjectStore {
  ping(): Promise<DependencyCheck>;
  createPresignedPutUrl(bucket: string, key: string, ttlSec: number): Promise<string>;
}

export interface BillingProvider {
  listCatalog(): Promise<Array<{ code: string; name: string; priceCents: number }>>;
}

export interface AuthOidcProvider {
  getAuthorizationUrl(provider: string, state: string, codeChallenge: string): Promise<string>;
}

export interface EmailProvider {
  sendEmail(input: {
    to: string;
    subject: string;
    text: string;
    headers?: Record<string, string>;
  }): Promise<void>;
}

export interface PushProvider {
  sendPush(input: { token: string; title: string; body: string }): Promise<void>;
}

export interface SmsProvider {
  sendOtp(phoneE164: string, code: string): Promise<void>;
}

export interface AdProvider {
  verifySsvCallback(payload: Record<string, string>): Promise<boolean>;
}

export interface AttestationProvider {
  verifyToken(token: string, remoteIp?: string): Promise<boolean>;
}

export interface MalwareScanner {
  scanBuffer(bytes: Uint8Array): Promise<{ clean: boolean; signature?: string }>;
}

export interface LlmProvider {
  complete(prompt: string): Promise<{ text: string; model: string }>;
}

export interface EmbeddingProvider {
  embed(text: string): Promise<number[]>;
}
