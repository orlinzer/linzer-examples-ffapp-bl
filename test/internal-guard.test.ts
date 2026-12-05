import type { ExecutionContext } from '@nestjs/common';
import { UnauthorizedException } from '@nestjs/common';
import { describe, expect, it } from 'vitest';
import { InternalServiceTokenGuard } from '../src/internal/guards/internal-token.guard';

function mockContext(url: string, token?: string): ExecutionContext {
  return {
    switchToHttp: () => ({
      getRequest: () => ({
        url,
        headers: token !== undefined ? { 'x-internal-service-token': token } : {},
      }),
    }),
  } as unknown as ExecutionContext;
}

describe('InternalServiceTokenGuard', () => {
  const guard = new InternalServiceTokenGuard('valid-secret-token-1234');

  it('allows unauthenticated /internal/v1/healthz for container liveness checks', () => {
    expect(guard.canActivate(mockContext('/internal/v1/healthz'))).toBe(true);
  });

  it('rejects missing or mismatched tokens on protected internal endpoints', () => {
    expect(() => guard.canActivate(mockContext('/internal/v1/meta'))).toThrow(UnauthorizedException);
    expect(() => guard.canActivate(mockContext('/internal/v1/meta', 'wrong-token'))).toThrow(
      UnauthorizedException,
    );
  });

  it('allows matching constant-time token', () => {
    expect(guard.canActivate(mockContext('/internal/v1/meta', 'valid-secret-token-1234'))).toBe(true);
  });
});
