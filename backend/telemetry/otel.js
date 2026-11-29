import { SpanStatusCode, trace } from '@opentelemetry/api';
import { Resource } from '@opentelemetry/resources';
import { BasicTracerProvider, SimpleSpanProcessor } from '@opentelemetry/sdk-trace-base';

class InMemoryJsonSpanExporter {
  constructor(maxSpans = 100) {
    this.maxSpans = maxSpans;
    this.spans = [];
  }

  export(spans, resultCallback) {
    for (const span of spans) {
      const ctx = span.spanContext();
      const durationMs =
        span.duration[0] * 1000 + Math.round((span.duration[1] / 1e6) * 100) / 100;

      const record = {
        traceId: ctx.traceId,
        spanId: ctx.spanId,
        name: span.name,
        status: span.status.code === SpanStatusCode.ERROR ? 'ERROR' : 'OK',
        durationMs,
        attributes: span.attributes,
        timestamp: new Date().toISOString(),
      };

      this.spans.unshift(record);
      if (this.spans.length > this.maxSpans) {
        this.spans.length = this.maxSpans;
      }

      if (process.env.OTEL_LOG_SPANS === 'true') {
        console.log(JSON.stringify({ otelSpan: record }));
      }
    }
    resultCallback({ code: 0 });
  }

  shutdown() {
    this.spans = [];
    return Promise.resolve();
  }
}

const exporter = new InMemoryJsonSpanExporter(100);
const provider = new BasicTracerProvider({
  resource: new Resource({
    'service.name': 'cybersim-api',
  }),
});
provider.addSpanProcessor(new SimpleSpanProcessor(exporter));
provider.register();

const tracer = trace.getTracer('cybersim-api', '1.0.0');

export function createTelemetryTracker() {
  const routeStats = new Map();
  let totalRequests = 0;
  let errorCount = 0;
  let totalLatencyMs = 0;

  function tracingMiddleware(req, res, next) {
    const startNs = process.hrtime.bigint();

    tracer.startActiveSpan(`HTTP ${req.method} ${req.path}`, (span) => {
      const { traceId, spanId } = span.spanContext();
      req.traceId = traceId;
      req.spanId = spanId;
      res.setHeader('X-Trace-Id', traceId);

      span.setAttribute('http.method', req.method);
      span.setAttribute('http.target', req.originalUrl || req.url);

      let finished = false;
      const finalize = () => {
        if (finished) return;
        finished = true;

        const durationMs =
          Math.round((Number(process.hrtime.bigint() - startNs) / 1e6) * 100) / 100;
        const routeKey = `${req.method} ${req.route?.path ? `${req.baseUrl || ''}${req.route.path}` : req.path}`;
        const isError = res.statusCode >= 400;

        totalRequests += 1;
        totalLatencyMs += durationMs;
        if (isError) errorCount += 1;

        const existing = routeStats.get(routeKey) || {
          route: routeKey,
          count: 0,
          errors: 0,
          totalDurationMs: 0,
        };
        existing.count += 1;
        if (isError) existing.errors += 1;
        existing.totalDurationMs += durationMs;
        routeStats.set(routeKey, existing);

        span.setAttribute('http.status_code', res.statusCode);
        span.setAttribute('http.duration_ms', durationMs);
        if (res.statusCode >= 500) {
          span.setStatus({ code: SpanStatusCode.ERROR });
        } else {
          span.setStatus({ code: SpanStatusCode.OK });
        }
        span.end();
      };

      res.on('finish', finalize);
      res.on('close', finalize);
      next();
    });
  }

  function getMetrics() {
    const routes = Array.from(routeStats.values()).map((r) => ({
      route: r.route,
      count: r.count,
      errors: r.errors,
      errorRate: r.count ? Math.round((r.errors / r.count) * 1000) / 1000 : 0,
      avgLatencyMs: r.count ? Math.round((r.totalDurationMs / r.count) * 100) / 100 : 0,
    }));

    return {
      service: 'cybersim-api',
      totalRequests,
      errorCount,
      errorRate: totalRequests ? Math.round((errorCount / totalRequests) * 1000) / 1000 : 0,
      avgLatencyMs: totalRequests ? Math.round((totalLatencyMs / totalRequests) * 100) / 100 : 0,
      routes,
      recentSpans: exporter.spans.slice(0, 20),
    };
  }

  return { tracingMiddleware, getMetrics };
}
