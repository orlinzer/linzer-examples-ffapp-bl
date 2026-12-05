import crypto from 'node:crypto';
import { HttpException, HttpStatus, Injectable, OnModuleDestroy } from '@nestjs/common';
import Redis from 'ioredis';
import { parsePhoneNumberFromString, type CountryCode } from 'libphonenumber-js';
import type { SmsProvider } from '../../ports';

export interface SmsConfig {
  redisUrl: string;
  allowedCountries: string[];
  nodeEnv: string;
}

/**
 * E.164 phone validator + Redis velocity-capped SMS OTP dev sink (FR-AUTH-006, TEC-013).
 */
@Injectable()
export class DevSmsAdapter implements SmsProvider, OnModuleDestroy {
  public readonly sent: Array<{ phoneE164: string; code: string }> = [];
  private readonly redis: Redis | null;
  private readonly memoryOtp = new Map<string, { codeHash: string; expiresAt: number }>();
  private readonly memoryPhoneCounters = new Map<string, { count: number; expiresAt: number }>();
  private readonly memoryIpCounters = new Map<string, { count: number; expiresAt: number }>();

  constructor(private readonly config: SmsConfig) {
    this.redis =
      config.nodeEnv === 'test'
        ? null
        : new Redis(config.redisUrl, { maxRetriesPerRequest: 2, lazyConnect: true });
  }

  normalizePhone(phone: string, countryCode?: string): { phoneE164: string; country: string } {
    const defaultCountry = (countryCode?.toUpperCase() || undefined) as CountryCode | undefined;
    const parsed = parsePhoneNumberFromString(phone, defaultCountry);
    if (!parsed || !parsed.isValid()) {
      throw new HttpException('Invalid phone number; provide a valid E.164 or regional number.', HttpStatus.BAD_REQUEST);
    }
    const country = parsed.country ?? 'UNKNOWN';
    if (this.config.allowedCountries.length > 0 && !this.config.allowedCountries.includes(country)) {
      throw new HttpException(`Country '${country}' is not allowed for SMS OTP.`, HttpStatus.FORBIDDEN);
    }
    return { phoneE164: parsed.number, country };
  }

  async enforceVelocityAndIssueOtp(phoneE164: string, clientIp: string): Promise<{ code: string; expiresIn: number }> {
    if (this.redis) {
      if (this.redis.status === 'wait') {
        await this.redis.connect();
      }
      const phoneKey = `rl:sms:phone:${phoneE164}`;
      const ipKey = `rl:sms:ip:${clientIp}`;
      const phoneCount = await this.redis.incr(phoneKey);
      if (phoneCount === 1) await this.redis.expire(phoneKey, 15 * 60);
      if (phoneCount > 3) {
        throw new HttpException('Too many SMS OTP requests for this phone number (max 3 per 15 min).', HttpStatus.TOO_MANY_REQUESTS);
      }
      const ipCount = await this.redis.incr(ipKey);
      if (ipCount === 1) await this.redis.expire(ipKey, 60 * 60);
      if (ipCount > 10) {
        throw new HttpException('Too many SMS OTP requests from this IP (max 10 per hour).', HttpStatus.TOO_MANY_REQUESTS);
      }

      const code = String(crypto.randomInt(100000, 999999));
      const hash = crypto.createHash('sha256').update(code).digest('hex');
      await this.redis.set(`sms:otp:${phoneE164}`, hash, 'EX', 600);
      await this.sendOtp(phoneE164, code);
      return { code, expiresIn: 600 };
    }

    const now = Date.now();
    this.bumpMemCounter(this.memoryPhoneCounters, phoneE164, 3, 15 * 60_000, 'phone number', now);
    this.bumpMemCounter(this.memoryIpCounters, clientIp, 10, 60 * 60_000, 'IP address', now);
    const code = String(crypto.randomInt(100000, 999999));
    const hash = crypto.createHash('sha256').update(code).digest('hex');
    this.memoryOtp.set(phoneE164, { codeHash: hash, expiresAt: now + 600_000 });
    await this.sendOtp(phoneE164, code);
    return { code, expiresIn: 600 };
  }

  async verifyOtp(phoneE164: string, code: string): Promise<boolean> {
    const hash = crypto.createHash('sha256').update(code).digest('hex');
    if (this.redis) {
      if (this.redis.status === 'wait') {
        await this.redis.connect();
      }
      const key = `sms:otp:${phoneE164}`;
      const stored = await this.redis.get(key);
      if (!stored || stored !== hash) {
        return false;
      }
      await this.redis.del(key);
      return true;
    }

    const rec = this.memoryOtp.get(phoneE164);
    if (!rec || rec.expiresAt < Date.now() || rec.codeHash !== hash) {
      return false;
    }
    this.memoryOtp.delete(phoneE164);
    return true;
  }

  async sendOtp(phoneE164: string, code: string): Promise<void> {
    this.sent.push({ phoneE164, code });
  }

  private bumpMemCounter(
    map: Map<string, { count: number; expiresAt: number }>,
    key: string,
    limit: number,
    windowMs: number,
    label: string,
    now: number,
  ): void {
    const cur = map.get(key);
    if (!cur || cur.expiresAt < now) {
      map.set(key, { count: 1, expiresAt: now + windowMs });
      return;
    }
    if (cur.count >= limit) {
      throw new HttpException(`Too many SMS OTP requests for this ${label}.`, HttpStatus.TOO_MANY_REQUESTS);
    }
    cur.count += 1;
  }

  async onModuleDestroy(): Promise<void> {
    if (this.redis) {
      await this.redis.quit().catch(() => this.redis?.disconnect());
    }
  }
}
