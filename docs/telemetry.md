# Telemetry

The BFF framework automatically generates OpenTelemetry traces and metrics for all transformer executions and backend calls. This is enabled by default and requires no additional code in transformer implementations.

Porta creates the spans and records the metrics; exporting them is up to the application's OpenTelemetry setup, which must subscribe to Porta's activity source and meter (both named `b17s.Porta`). Without that subscription nothing is exported:

```csharp
builder.Services.AddOpenTelemetry()
    .WithTracing(tracing => tracing.AddPortaInstrumentation())   // AddSource("b17s.Porta")
    .WithMetrics(metrics => metrics.AddPortaInstrumentation());  // AddMeter("b17s.Porta")
```

## Automatic Instrumentation

When `EnableTelemetry` is true (default), the framework automatically instruments transformer and raw-forward endpoint execution, backend HTTP calls, authentication, token exchange/refresh, session lifecycle, CSRF validation, the session-admin endpoint, and OIDC back-channel logout. Activities are emitted by `PortaActivitySource` (source name `b17s.Porta`) and metrics on the same meter name. Each activity uses a **fixed category name**; the specific transformer/backend is carried on a **tag**, never baked into the activity name (see the note below).

The whole-pipeline request instrumentation in the last row is **opt-in** - the BFF has no other always-on middleware, so it only runs when you add [`app.UsePortaTelemetry()`](#request-lifecycle-instrumentation-useportatelemetry).

| Component | Activity name | Related metrics |
|-----------|---------------|-----------------|
| Transformer execution | `porta.transformation` (with `porta.transformation.strategy` tag set to the transformer class name) | `porta.transformation.duration` |
| Raw-forward execution | `porta.raw_forward` (with `porta.transformation.strategy` tag set to the transformer class name and `porta.component` = `raw_forward`) | `porta.transformation.duration` (`strategy` = `RawForward:{name}`) |
| Backend HTTP calls | `porta.backend` (with `porta.backend.service` tag set to the service hostname) | `porta.backend.duration`, `porta.backend.requests`, `porta.backend.errors` |
| Aggregator child spans | `porta.backend` (one per parallel backend, `porta.component` = `aggregator`, parented to the transformation activity) | `porta.backend.duration`, `porta.backend.requests`, `porta.backend.errors` (from the inner backend call) |
| Authentication (`IAuthenticationProvider` resolution) | `porta.authentication` (child of the endpoint span) | `porta.auth.duration`, `porta.auth.successes`, `porta.auth.failures` |
| Token exchange | `porta.token_exchange` | - |
| Token refresh (cookie-session + API token) | `porta.token_refresh` | `porta.token.refreshes`, `porta.token.refresh_failures` |
| Session lifecycle | - (recorded inside the OIDC callback / admin / back-channel spans) | `porta.session.created`, `porta.session.invalidated` |
| CSRF validation (logout + session-admin) | - | `porta.csrf.validation_failures` |
| Session-admin endpoint | `porta.session_admin` | - |
| OIDC back-channel logout | `porta.backchannel_logout` | - |
| Refresh-lock cleanup timer | - | `porta.session.lock_cleanup_runs`, `porta.session.stale_locks_cleaned` |
| Incoming request lifecycle (opt-in, `UsePortaTelemetry()`) | `porta.request` | `porta.request.duration`, `porta.request.size`, `porta.response.size`, `porta.requests.active` |

> Activity names are **fixed category strings** (`porta.transformation`, `porta.raw_forward`, `porta.backend`, …) - the specific transformer or backend is never baked into the activity name. Each span carries a tag (`porta.transformation.strategy`, `porta.backend.service`) that names it. Don't look for composed names like `porta.transformer.{Name}` or `porta.backend.{ServiceName}` - **search by tag, not by activity name.**

### Request-lifecycle instrumentation (`UsePortaTelemetry()`)

The `porta.request` span and the request/response-size, duration, and in-flight-count metrics cover the **entire** request pipeline, not just Porta endpoints. Because Porta has no always-on middleware, this is opt-in: register it as early as possible so it brackets everything.

```csharp
var app = builder.Build();
app.UsePortaTelemetry();   // first, so it brackets the whole pipeline
app.UseRouting();
// ... auth, endpoints, etc.
```

The matched low-cardinality route **template** (e.g. `/api/users/{id}`) is read back from the resolved endpoint after the inner pipeline runs; requests that match no route are recorded under a single `unmatched` route series. The middleware is a no-op pass-through when `EnableTelemetry` is `false`.

### Session-lifecycle metrics

`porta.session.created` and `porta.session.invalidated` are counters. `porta.session.invalidated` carries a `reason` tag (`logout`, `backchannel`, `admin`, `superseded` for the session of an auth cookie a new sign-in arrived with and for a sign-in replaced by a later one of the same IdP session, …). So that the two stay comparable, **cookie logout terminates the server-side session** (in addition to clearing the cookie), and a terminate against an already-gone session is not counted.

There is no active-sessions instrument. A session that simply expires in the distributed cache is never reported as invalidated, each replica would only know its own share, and a restart would reset the value - so a counter kept in the process cannot give that number. For an approximation, compare the rates of the two counters, or count the session records in the cache (`{Prefix}:session_meta:*`).

### Reserved span (declared but not yet emitted)

`porta.session` is defined on `PortaActivitySource` but not yet started by any production path - queries against it return no data, and it is reserved for future use (session-lifecycle metrics are emitted, but without a dedicated span).

`porta.health_check` is emitted once per probe of a Porta health check, with `porta.backend.service` naming the dependency and `porta.health.status` the outcome.

## Metric reference

All counters and histograms below are emitted under the `b17s.Porta` meter. Source of truth is [`PortaMetrics.cs`](../src/Telemetry/PortaMetrics.cs) - when in doubt, read the meter declarations there. The `porta.request.*`, `porta.response.size`, and `porta.requests.active` instruments require the opt-in [`UsePortaTelemetry()`](#request-lifecycle-instrumentation-useportatelemetry) middleware; everything else is automatic when `EnableTelemetry` is true.

### Counters

| Metric | Tags | Description |
|--------|------|-------------|
| `porta.backend.requests` | `service`, `protocol`, `status_code` | Backend HTTP requests. |
| `porta.backend.errors` | `service`, `protocol`, `status_code` | Backend requests with `status_code >= 400`. |
| `porta.auth.failures` | `reason`, `provider` (optional) | Authentication failures (`reason` = `unauthenticated`, `provider_threw`). |
| `porta.auth.successes` | `provider` (optional) | Successful authentications (`provider` = short provider name, e.g. `SessionAuthProvider`). |
| `porta.auth.challenges` | `outcome` | Default challenge responses (`redirect` or `unauthorized`). |
| `porta.auth.signin_failures` | `reason`, `outcome` | Sign-in callbacks the OIDC handler rejected. `reason` = `correlation_failed`, `invalid_callback`, `access_denied`, `idp_error`, `sign_in_failed`; `outcome` = `restarted`, `already_signed_in`, `error_page`, `rejected`, `unhandled`. See [sign-in failures](oidc.md#sign-in-failures). |
| `porta.token.refreshes` | `reason` (optional) | Successful token refreshes at the IdP (cookie-session refresh, plus `reason` = `api_token` for API-token refreshes). |
| `porta.token.refresh_failures` | `reason` (optional) | Failed token refreshes (`reason` = `invalid_grant`, `transient`, `session_terminated`, `api_token`). `session_terminated`: the IdP answered, but the session was terminated while the grant was under way; the new tokens are discarded. |
| `porta.csrf.validation_failures` | `reason` | Antiforgery/CSRF validation failures (`reason` = `oidc_logout`, `session_admin`). |
| `porta.session.created` | - | Sessions created. |
| `porta.session.invalidated` | `reason` | Sessions invalidated (`reason` = `logout`, `backchannel`, `admin`, …). |
| `porta.session.lock_cleanup_runs` | - | Stale-lock cleanup timer executions. |
| `porta.session.stale_locks_cleaned` | - | Stale per-user refresh locks reclaimed. |

### Histograms

| Metric | Unit | Tags | Description |
|--------|------|------|-------------|
| `porta.request.duration` | `ms` | `method`, `route`, `status_code` | End-to-end request processing time. Nonstandard HTTP methods collapse to `_OTHER` (OTel `http.request.method` convention); unrouted requests collapse to `route` = `unmatched`. Requires `UsePortaTelemetry()`. |
| `porta.backend.duration` | `ms` | `service`, `protocol` | Backend call duration. |
| `porta.transformation.duration` | `ms` | `strategy` | Time spent inside the transformer's `TransformAsync` (raw-forward records `strategy` = `RawForward:{name}`). |
| `porta.auth.duration` | `ms` | `provider` | Time spent in `IAuthenticationProvider` resolution. |
| `porta.request.size` | `bytes` | `method` | Incoming request body size (from `Content-Length`). Nonstandard HTTP methods collapse to `_OTHER`. Requires `UsePortaTelemetry()`. |
| `porta.response.size` | `bytes` | `status_code` | Outgoing response body size. Requires `UsePortaTelemetry()`. |

Latency histograms use the OpenTelemetry `http.server.request.duration`-style buckets (`0.5, 1, 2.5, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000` ms). Size histograms cover `256 B → 256 MiB` so the `MaxBackendResponseBytes` (10 MiB) and `MaxRawForwardResponseBytes` (100 MiB) caps land in real buckets.

### UpDownCounters

| Metric | Description |
|--------|-------------|
| `porta.requests.active` | In-flight requests. Requires `UsePortaTelemetry()`. |

## Span Hierarchy

Activity names are the fixed category strings (`porta.transformation`, `porta.backend`); the specific transformer/backend is carried on a tag, not baked into the name (see the note under [Automatic Instrumentation](#automatic-instrumentation)). Porta's top-level endpoint span (`porta.transformation` here) is parented directly under the host's ambient ASP.NET Core request activity. The tags are shown in brackets below:

```
Incoming HTTP Request
└── ASP.NET Core Activity (auto)
    └── porta.transformation                [porta.transformation.strategy = EnrichedUserProfileTransformer]
        ├── porta.backend                   [porta.backend.service = api.internal.com]
        │   └── HTTP GET api.internal.com (auto)
        └── porta.backend                   [porta.backend.service = products.internal.com]
            └── HTTP GET products.internal.com (auto)
```

## Trace Context Propagation

W3C Trace Context headers (`traceparent`, `tracestate`) are automatically propagated to all backend HTTP calls via `AddHttpClientInstrumentation()`. This enables end-to-end distributed tracing across services.

## Configuration

```csharp
builder.Services.AddPortaCore(options =>
{
    // Disable telemetry if needed (default: true)
    options.EnableTelemetry = false;
});
```

## Tags and Attributes

Activity tags emitted by `PortaActivitySource`. Source of truth is [`PortaActivitySource.cs`](../src/Telemetry/PortaActivitySource.cs).

### General

- `porta.service.name`
- `porta.component` - `"transformer"`, `"aggregator"`, `"backend"`, etc.

### HTTP

- `http.method`, `http.url`, `http.status_code`, `http.route`

### Backend

- `porta.backend.service` - service hostname
- `porta.backend.protocol` - `"http"`
- `porta.backend.endpoint`, `porta.backend.operation`

### Transformation

- `porta.transformation.strategy` - transformer class name
- `porta.transformation.rule`

### Authentication

- `porta.auth.provider` - `"SessionAuthProvider"`, `"JwtBearerAuthProvider"`, `"ReferenceTokenAuthProvider"`, etc.
- `porta.auth.token_type`

### Health check

- `porta.health.status`, `porta.health.backend_count`

### Errors

- `error.type` - always set on a failed span; the span's status description carries the same value.
- `error.message` - only with `PortaCore:IncludeExceptionMessagesInTraces = true`.

By default a failed span records the exception **type** only. Exception messages can quote fragments of a request body (a JSON parse error names the offending path and characters), internal host names, or anything a provider or transformer put into them - content the logs deliberately withhold, and traces are usually exported to a system with wider access and its own retention. Set `PortaCore:IncludeExceptionMessagesInTraces` to `true` when the trace backend is trusted with that content; the span status description, `error.message` and the exception event (message and stack trace) are then recorded as well. Fixed, Porta-authored messages such as `Request timed out` on a backend span are always present.

Stack traces are intentionally **not** exposed as a tag (high cardinality + inner-exception messages frequently contain PII). Use `Activity.AddException(ex)` instead, which records the stack trace as event-scoped attributes per OpenTelemetry semantic conventions.

## Exporting Traces

Traces are exported when `OTEL_EXPORTER_OTLP_ENDPOINT` is configured and the tracer provider subscribes to the `b17s.Porta` source (`tracing.AddPortaInstrumentation()`, see the top of this page).

### Example: Jaeger

```bash
# Start Jaeger
docker run -d --name jaeger \
  -p 16686:16686 \
  -p 4317:4317 \
  jaegertracing/all-in-one:latest

# Configure app
export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317
```

### Example: Aspire Dashboard

When running with .NET Aspire, traces are automatically exported to the Aspire dashboard.

## Backend Call Logging

`BackendCaller` separates structured *metadata* logs from *body* logs so that production log sinks do not capture sensitive payloads (access tokens, refresh tokens, PII) by default.

| Event ID | Level | What it logs |
|----------|-------|--------------|
| 14005 `BackendErrorResponseMeta` | Warning | URL, status, reason, body size, content-type |
| 14006 `BackendDeserializationFailed` | Error | URL, status, body size, exception |
| 14007 `BackendResponseMeta` | Debug | URL, status, body size, content-type |
| 14015 `BackendErrorResponseBody` | **Trace** | Error response body, capped by `PortaCore:MaxBodyLogLength` |
| 14016 `BackendDeserializationFailedBody` | **Trace** | Body that failed to deserialize, capped by `PortaCore:MaxBodyLogLength` |
| 14017 `BackendResponseBody` | **Trace** | Response body, capped by `PortaCore:MaxBodyLogLength` |

Body logs are emitted at `LogLevel.Trace`, which is disabled by default in production. Enable Trace only for the `b17s.Porta.Transformers.BackendCaller` category in development or with operator approval - never enable it globally on a system that brokers tokens or PII.

### Body length cap (`PortaCore:MaxBodyLogLength`)

To bound the blast radius of accidentally enabling Trace logs, body events 14015/14016/14017 are truncated to the first `MaxBodyLogLength` characters (default `512`). Truncated entries get a `… (truncated, N chars total)` suffix so you can still see the full size in the meta log (14005/14006/14007).

| Value | Behavior |
|-------|----------|
| `> 0` | Truncate body to N characters (default `512`) |
| `0` | Do not emit body events at all - only metadata logs are written |
| `-1` | Unlimited; full body is logged |

GraphQL responses and any payload that may include access tokens, refresh tokens, or PII (e.g. `me { ... }` queries, OIDC userinfo) should keep the default cap. Set `-1` only in isolated development environments where you have already accepted the risk.
