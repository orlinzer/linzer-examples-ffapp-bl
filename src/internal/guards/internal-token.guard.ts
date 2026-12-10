import crypto from 'node:crypto';
import {
  CanActivate,
  ExecutionContext,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';

export const INTERNAL_TOKEN_CONFIG = Symbol('INTERNAL_TOKEN_CONFIG');

@Injectable()
export class InternalServiceTokenGuard implements CanActivate {
  constructor(
    @Inject(INTERNAL_TOKEN_CONFIG) private readonly expectedToken: string,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<{ url?: string; headers: Record<string, string | string[] | undefined> }>();
    const urlPath = (req.url ?? '').split('?')[0];
    if (urlPath === '/internal/v1/healthz' || urlPath === '/metrics') {
      return true;
    }

    const headerVal = req.headers['x-internal-service-token'];
    const provided = Array.isArray(headerVal) ? headerVal[0] : headerVal;
    if (!provided) {
      throw new UnauthorizedException('Missing X-Internal-Service-Token header.');
    }

    const expectedBuf = Buffer.from(this.expectedToken, 'utf8');
    const providedBuf = Buffer.from(provided, 'utf8');
    if (
      expectedBuf.length !== providedBuf.length ||
      !crypto.timingSafeEqual(expectedBuf, providedBuf)
    ) {
      throw new UnauthorizedException('Invalid X-Internal-Service-Token header.');
    }
    return true;
  }
}
