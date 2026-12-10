import { CallHandler, ExecutionContext, Inject, Injectable, NestInterceptor } from '@nestjs/common';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { Observable, tap } from 'rxjs';
import type { BlEnv } from '../../config/env.schema';
import { scrubPiiValue } from '../../domain/observability/pii-scrubber.policy';
import { BL_ENV_CONFIG } from '../auth/auth.service';

@Injectable()
export class BlMetricsService {
  private readonly counters = new Map<string, number>();
  private readonly durationsMs = { count: 0, sumSeconds: 0 };

  constructor(@Inject(BL_ENV_CONFIG) private readonly env: BlEnv) {}

  recordHttpRequest(method: string, route: string, status: number, durationMs: number, traceparent?: string): void {
    const cleanRoute = scrubPiiValue(route.split('?')[0] || '/');
    const key = `method="${method}",route="${cleanRoute}",status="${status}"`;
    this.counters.set(key, (this.counters.get(key) ?? 0) + 1);
    this.durationsMs.count += 1;
    this.durationsMs.sumSeconds += Math.max(0, durationMs) / 1000;

    if (this.env.OTEL_EXPORTER_OTLP_ENDPOINT && traceparent) {
      void this.emitOtlpSpan(cleanRoute, method, status, durationMs, traceparent);
    }
  }

  private async emitOtlpSpan(
    route: string,
    method: string,
    status: number,
    durationMs: number,
    traceparent: string,
  ): Promise<void> {
    try {
      const parts = traceparent.split('-');
      const traceId = parts[1]?.length === 32 ? parts[1] : '0'.repeat(32);
      const spanId = parts[2]?.length === 16 ? parts[2] : '0'.repeat(16);
      const nowNs = BigInt(Date.now()) * 1_000_000n;
      const startNs = nowNs - BigInt(Math.max(1, Math.round(durationMs))) * 1_000_000n;
      const url = `${this.env.OTEL_EXPORTER_OTLP_ENDPOINT!.replace(/\/$/, '')}/v1/traces`;

      await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          resourceSpans: [
            {
              resource: { attributes: [{ key: 'service.name', value: { stringValue: 'linzer-examples-ffapp-bl' } }] },
              scopeSpans: [
                {
                  spans: [
                    {
                      traceId,
                      spanId,
                      name: scrubPiiValue(`${method} ${route}`),
                      kind: 2,
                      startTimeUnixNano: String(startNs),
                      endTimeUnixNano: String(nowNs),
                      attributes: [
                        { key: 'http.method', value: { stringValue: method } },
                        { key: 'http.route', value: { stringValue: route } },
                        { key: 'http.status_code', value: { intValue: String(status) } },
                      ],
                    },
                  ],
                },
              ],
            },
          ],
        }),
        signal: AbortSignal.timeout(1500),
      });
    } catch {
      // Never block request path if OTel collector profile is disabled
    }
  }

  renderPrometheusMetrics(): string {
    const lines: string[] = [
      '# HELP bl_http_requests_total Total HTTP requests handled by linzer-examples-ffapp-bl',
      '# TYPE bl_http_requests_total counter',
    ];
    for (const [labels, val] of this.counters.entries()) {
      lines.push(`bl_http_requests_total{${labels}} ${val}`);
    }
    lines.push('# HELP bl_http_request_duration_seconds_sum Cumulative HTTP request duration in seconds');
    lines.push('# TYPE bl_http_request_duration_seconds_sum counter');
    lines.push(`bl_http_request_duration_seconds_sum ${this.durationsMs.sumSeconds.toFixed(6)}`);
    lines.push('# HELP bl_http_request_duration_seconds_count Total HTTP request duration observations');
    lines.push('# TYPE bl_http_request_duration_seconds_count counter');
    lines.push(`bl_http_request_duration_seconds_count ${this.durationsMs.count}`);
    lines.push('# HELP process_resident_memory_bytes Resident memory size in bytes');
    lines.push('# TYPE process_resident_memory_bytes gauge');
    lines.push(`process_resident_memory_bytes ${process.memoryUsage().rss}`);
    return `${lines.join('\n')}\n`;
  }
}

@Injectable()
export class BlMetricsInterceptor implements NestInterceptor {
  constructor(@Inject(BlMetricsService) private readonly metrics: BlMetricsService) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const http = context.switchToHttp();
    const req = http.getRequest<FastifyRequest>();
    const reply = http.getResponse<FastifyReply>();
    const started = Date.now();
    const tp = typeof req.headers['traceparent'] === 'string' ? req.headers['traceparent'] : undefined;

    return next.handle().pipe(
      tap({
        next: () => {
          this.metrics.recordHttpRequest(req.method, req.url || '/', reply.statusCode || 200, Date.now() - started, tp);
        },
        error: () => {
          this.metrics.recordHttpRequest(req.method, req.url || '/', reply.statusCode || 500, Date.now() - started, tp);
        },
      }),
    );
  }
}
