import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import { createProblemDetails, type ErrorCode } from '@ffapp/contracts';
import type { FastifyReply, FastifyRequest } from 'fastify';

function mapStatusToErrorCode(status: number): ErrorCode {
  switch (status) {
    case 401:
      return 'UNAUTHORIZED';
    case 402:
      return 'QUOTA_EXCEEDED';
    case 403:
      return 'FORBIDDEN';
    case 404:
      return 'NOT_FOUND';
    case 409:
      return 'CONFLICT';
    case 412:
      return 'PRECONDITION_FAILED';
    case 413:
      return 'PAYLOAD_TOO_LARGE';
    case 422:
    case 400:
      return 'VALIDATION_ERROR';
    case 426:
      return 'UPGRADE_REQUIRED';
    case 429:
      return 'RATE_LIMITED';
    case 503:
      return 'MAINTENANCE_MODE';
    default:
      return 'INTERNAL_ERROR';
  }
}

@Catch()
export class BlProblemDetailsFilter implements ExceptionFilter {
  catch(exception: unknown, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const reply = ctx.getResponse<FastifyReply>();
    const request = ctx.getRequest<FastifyRequest>();

    const status =
      exception instanceof HttpException
        ? exception.getStatus()
        : HttpStatus.INTERNAL_SERVER_ERROR;

    const traceId =
      (request.headers['x-request-id'] as string | undefined) ||
      request.id ||
      'bl-unknown';

    const responseObj =
      exception instanceof HttpException ? exception.getResponse() : null;

    let retryAfter: string | undefined;
    let detail =
      exception instanceof HttpException
        ? exception.message
        : exception instanceof Error
          ? exception.message
          : 'Unexpected internal error';

    if (responseObj && typeof responseObj === 'object') {
      const rec = responseObj as Record<string, unknown>;
      if (typeof rec['detail'] === 'string') {
        detail = rec['detail'];
      } else if (typeof rec['message'] === 'string') {
        detail = rec['message'];
      } else if (Array.isArray(rec['message'])) {
        detail = rec['message'].join('; ');
      }
      if (typeof rec['retry_after'] === 'number' || typeof rec['retry_after'] === 'string') {
        retryAfter = String(rec['retry_after']);
      }
    }

    const title = HttpStatus[status]
      ? String(HttpStatus[status]).replace(/_/g, ' ')
      : 'Internal Error';

    const body = createProblemDetails({
      type: `https://linzerhub.local/errors/${mapStatusToErrorCode(status).toLowerCase()}`,
      title,
      status,
      detail,
      error_code: mapStatusToErrorCode(status),
      trace_id: traceId,
    });

    if (retryAfter) {
      void reply.header('retry-after', retryAfter);
    }
    void reply.status(status).header('content-type', 'application/problem+json').send(body);
  }
}
