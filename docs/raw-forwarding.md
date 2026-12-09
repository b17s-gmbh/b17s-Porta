# Raw Forwarding

For endpoints that need to forward responses without JSON parsing (binary files, XML, streaming), use raw forwarding.

## When to Use Raw Forwarding

**Use raw forwarding for:**
- File uploads/downloads (binary content)
- Proxying XML APIs without transformation
- Streaming responses (video, large files)
- Performance-critical pass-through endpoints

**Don't use raw forwarding when:**
- You need to transform the response data
- You need to aggregate multiple backends
- You need to validate or enrich the response

## CallRawAsync

For custom raw forwarding logic in a transformer. Prefer [`MapRawForward`](#zero-code-raw-forwarding-with-maprawforward) where it fits: `CallRawAsync` hands you the backend's `HttpResponseMessage` and nothing more, so the guards `MapRawForward` applies while relaying a response - `MaxRawForwardResponseBytes`, `RawForwardReadIdleTimeout`, the `IBackendErrorMapper` mapping of backend `401`/`403` - are yours to apply. Porta has no public helper for the bounded copy; the example below does it by hand.

```csharp
// The route value goes into the backend URL through the template placeholder, so it is
// encoded and checked (no '..', '?', '#', encoded '/') before the call is made:
//
// app.MapTransformer<FileDownloadTransformer, object>()
//     .FromGet("/api/files/{id}")
//     .ToGet("https://files.internal/files/{id}")
//     .Build();
public class FileDownloadTransformer : TransformerBase<object>
{
    public override async Task<object> TransformAsync(TransformerContext context)
    {
        // The configured backend call, URL already interpolated and the inbound query merged.
        var request = (BackendRequest)context.Properties["BackendRequest"];
        var http = context.HttpContext;

        using var result = await context.BackendCaller.CallRawAsync(request, context.CancellationToken);

        if (!result.IsSuccess)
        {
            await WriteErrorResponseAsync(context, result.StatusCode, result.Error!);
            return default!;
        }

        // IsSuccess means "a response arrived". Map error statuses as the built-in paths do,
        // so a backend 401 does not reach the client as its own (it would sign the user out).
        if (result.StatusCode is < 200 or > 299)
        {
            var mapper = http.RequestServices.GetRequiredService<IBackendErrorMapper>();
            var (status, message) = mapper.MapError(result.StatusCode, result.Response!.ReasonPhrase, request);
            await WriteErrorResponseAsync(context, status, message);
            return default!;
        }

        // The same caps MapRawForward applies (non-positive = off).
        var options = http.RequestServices.GetRequiredService<IOptions<PortaCoreOptions>>().Value;
        var maxBytes = options.MaxRawForwardResponseBytes;
        var idleTimeout = options.RawForwardReadIdleTimeout;

        if (maxBytes > 0 && result.ContentLength > maxBytes)
        {
            await WriteErrorResponseAsync(context, 502, "Backend response too large");
            return default!;
        }

        http.Response.StatusCode = result.StatusCode;
        http.Response.ContentType = result.ContentType ?? "application/octet-stream";
        http.Response.ContentLength = result.ContentLength;
        await http.Response.StartAsync(context.CancellationToken);

        await using var body = await result.Response!.Content.ReadAsStreamAsync(context.CancellationToken);
        var buffer = new byte[81920];
        long total = 0;
        while (true)
        {
            int read;
            using (var idle = CancellationTokenSource.CreateLinkedTokenSource(context.CancellationToken))
            {
                if (idleTimeout > TimeSpan.Zero)
                {
                    idle.CancelAfter(idleTimeout);
                }

                try
                {
                    read = await body.ReadAsync(buffer, idle.Token);
                }
                catch (OperationCanceledException) when (!context.CancellationToken.IsCancellationRequested)
                {
                    http.Abort(); // backend stalled mid-body
                    return default!;
                }
            }

            if (read == 0)
            {
                return default!;
            }

            total += read;
            if (maxBytes > 0 && total > maxBytes)
            {
                // The status line is already sent. Ending the response normally would hand the
                // client a truncated body as if it were complete; aborting signals the failure.
                http.Abort();
                return default!;
            }

            await http.Response.Body.WriteAsync(buffer.AsMemory(0, read), context.CancellationToken);
        }
    }
}
```

If the URL has to be built in code rather than from the template, start from a fixed base URL, not from `request.Url`: that one already carries the inbound query string (anything appended lands inside it) and the result skips the template's checks. Escape each value with `Uri.EscapeDataString` and refuse `.` and `..`, which stay unescaped and would walk up the backend path.

### With Request Body (File Upload)

```csharp
public class FileUploadTransformer : TransformerBase<object>
{
    public override async Task<object> TransformAsync(TransformerContext context)
    {
        var request = (BackendRequest)context.Properties["BackendRequest"];
        var contentType = context.HttpContext.Request.ContentType ?? "application/octet-stream";

        using var result = await context.BackendCaller.CallRawAsync(
            request,
            context.HttpContext.Request.Body,
            contentType,
            context.CancellationToken);

        // Forward the response with the same checks as the download example above.
    }
}
```

`HttpRequest.Body` can be read only once, so this call is sent exactly once: retry settings on the `BackendRequest` are ignored for it. If the server rejects the upload while it is being read (over `MaxRequestBodySize`, below the minimum data rate), `CallRawAsync` throws the server's `BadHttpRequestException` instead of returning a backend failure; inside a Porta endpoint it becomes the matching `413`/`408`/`400` response without further handling.

### RawBackendResult Properties

| Property | Description |
|----------|-------------|
| `IsSuccess` | True if transport succeeded (a response was received); not necessarily 2xx |
| `StatusCode` | HTTP status code from backend |
| `Response` | Raw `HttpResponseMessage` (dispose after use) |
| `ContentType` | Content-Type header from response |
| `ContentLength` | Content-Length header if available |
| `Error` | Error message on failure |
| `ErrorType` | Type of error (Network, Timeout, Auth, etc.) |

## Zero-Code Raw Forwarding with MapRawForward

For simple proxy endpoints without any transformation, use `MapRawForward()` - no transformer class needed:

```csharp
// Zero-code file proxy
app.MapRawForward()
    .FromGet("/api/files/{id}")
    .ToGet("https://files.internal/files/{id}")
    .WithBackendAuth(BackendAuthPolicies.BasicAuth)
    .AllowAnonymous()
    .Build();

// File upload proxy
app.MapRawForward()
    .FromPost("/api/uploads")
    .ToPost("https://uploads.internal/files")
    .WithBackendAuth(BackendAuthPolicies.BearerToken)
    .Build();
```

### Query String

The client's query string is appended to the backend URL as the client wrote it (pairs, order, casing, encoding). Parameters the backend URL fixes itself are protected: with `.ToGet("https://files.internal/files?tenant=acme")` an inbound `tenant=` is dropped (name compared ignoring case); everything else is forwarded.

Raw forward has no query allow-list; use a typed endpoint (`AllowForwardingQueryParameters`) or rewrite `request.RequestUri` in `ModifyRequest` to restrict what is forwarded.

## Custom Raw Forwarding with Header Manipulation

For raw forwarding with custom header manipulation, extend `RawForwardTransformer`:

```csharp
// Require authentication for this endpoint via the type-level attribute
[RequiresAuthentication]
public class SecureFileTransformer : RawForwardTransformer
{
    // Modify request before sending to backend
    protected override void ModifyRequest(HttpRequestMessage request, TransformerContext context)
    {
        // Add tenant ID from claims. The endpoint below strips the client's own
        // X-Tenant-Id, so a user without the claim reaches the backend without one.
        var tenantId = context.GetClaim("tenant_id");
        if (!string.IsNullOrEmpty(tenantId))
            request.Headers.Add("X-Tenant-Id", tenantId);

        // Add correlation ID
        request.Headers.Add("X-Correlation-Id", Activity.Current?.Id ?? Guid.NewGuid().ToString());
    }

    // Modify response headers before returning to client
    protected override void ModifyResponseHeaders(HttpResponseHeaders headers, TransformerContext context)
    {
        // Strip internal debug headers
        headers.Remove("X-Internal-Debug");
        headers.Remove("X-Backend-Server");

        // Add security headers
        headers.Add("X-Content-Type-Options", "nosniff");
    }
}

// Registration
builder.Services.AddPortaRawForwardTransformer<SecureFileTransformer>();

// Endpoint
app.MapRawForward<SecureFileTransformer>()
    .FromGet("/api/secure-files/{id}")
    .ToGet("https://files.internal/files/{id}")
    .StripClientHeaders(["X-Tenant-Id"])   // the BFF owns this header - never accept it from the client
    .Build();
```

> **Headers the backend trusts must be stripped from the client.** A client header that is not on the [default-strip list](#header-forwarding--sensitive-header-stripping) is forwarded as it arrives - `X-Tenant-Id` included. Setting it in `ModifyRequest` covers the requests where the transformer has a value; `StripClientHeaders([...])` covers the rest, such as the user without a `tenant_id` claim above. See [Headers Set in ModifyRequest](#headers-set-in-modifyrequest) and [Stripping Client Headers You Own](#stripping-client-headers-you-own).

### RawForwardTransformer Hooks

| Method | Description |
|--------|-------------|
| `[RequiresAuthentication]` (class attribute) | Require auth on the endpoint regardless of configuration. Absent the attribute (and any explicit `.RequireAuth()`/`.AllowAnonymousWithOptionalAuth()`/`.AllowAnonymous()`), the endpoint follows `PortaCore:RequireAuthorizationByDefault`, which is `true` by default - so raw-forward endpoints require authentication unless you opt out. Raw-forward sits on the same auth ladder as typed endpoints: `.AllowAnonymous()` is credential-blind (the provider is never consulted, hooks see an empty `AuthContext`), while `.AllowAnonymousWithOptionalAuth()` resolves credentials when present and may pair with `WithBackendAuth(BearerToken, optional: true)` to forward the user's token only for authenticated callers. Read at endpoint-build time without instantiating the transformer, so it is safe with scoped or `HttpContext`-bound dependencies. |
| `ModifyRequest()` | Add headers, modify URL before sending |
| `ModifyResponseHeaders()` | Strip/add headers before returning |

`ModifyRequest()` may rewrite `request.RequestUri` to redirect the backend call (e.g. routing to a different upstream per tenant). The rewritten URL is what is actually sent. Two safeguards still apply to the final URL: when the endpoint forwards the user's identity (`WithBackendAuth(BearerToken | TokenExchange)`), the rewritten host is re-validated against `PortaCore:TrustedHosts` before the token is attached - a rewrite to an untrusted host fails closed. And if the rewrite changes the destination *host*, sensitive client headers that were allow-listed via `AllowForwardingHeaders(...)` for the original host are re-scoped and stripped if the new host is not allow-listed for them.

### Headers Set in ModifyRequest

The `request` passed to `ModifyRequest()` already carries the client headers that will be forwarded, so the hook can read, replace or remove them. A value the hook sets is never sent together with a value the client sent under the same name:

| The hook... | The backend receives |
|-------------|----------------------|
| leaves a client header alone | the client's value |
| calls `request.Headers.Add(name, value)` for a header the client also sent | only the added value - the client's values are dropped |
| removes the header, or removes it and sets its own value | nothing / only the hook's value |

To combine with the client's value on purpose, read it from `context.RequestHeaders` and set **one** combined value:

```csharp
var fromClient = context.RequestHeaders.TryGetValue("X-Trace-Path", out var v) ? v.ToString() : null;
request.Headers.Remove("X-Trace-Path");
request.Headers.Add("X-Trace-Path", string.IsNullOrEmpty(fromClient) ? "bff" : $"{fromClient}, bff");
```

The rule looks at what is on the request after the hook returns: a header that then holds the client's values followed by further values counts as "added to", and loses the client's. That also applies to list-valued standard headers such as `Accept`: adding an entry through `request.Headers.Accept.Add(...)` replaces the client's list rather than extending it.

## Header Forwarding & Sensitive Header Stripping

To prevent leaking the BFF's session cookie or client credentials to backends, raw forwarding strips the following headers from the outbound request by default:

- `Cookie`, `Set-Cookie`
- `Authorization`
- `Forwarded` (the standard RFC 7239 header)
- `X-Forwarded-*` (any header starting with this prefix)
- `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Cluster-Client-IP`, `X-Original-URL`, `X-Rewrite-URL`, `X-Original-Host` (the same client-IP, host and URL claims under vendor names)

Standard hop-by-hop headers (`Connection`, `Host`, `Transfer-Encoding`, etc.) are also stripped. The BFF's session cookie should never reach a backend; the backend should only see access tokens issued via `WithBackendAuth(...)`.

**Every other client header is forwarded.** There is no allow-list for ordinary headers: `Accept`, `User-Agent`, `If-None-Match`, and any custom header such as `X-Tenant-Id` or `X-User-Id` reach the backend exactly as the client sent them. `AllowForwardingHeaders(...)` / `AllowedHeaders` only re-open headers from the list above; they do not restrict anything else.

### Stripping Client Headers You Own

If a backend treats a header as set by the BFF - a tenant id, a user id, an internal routing or debug switch - name it in `StripClientHeaders(...)`, so it cannot arrive from the client:

```csharp
app.MapRawForward<SecureFileTransformer>()
    .FromGet("/api/secure-files/{id}")
    .ToGet("https://files.internal/files/{id}")
    .StripClientHeaders(["X-Tenant-Id", "X-User-Id"])
    .Build();
```

Or for every raw-forward endpoint:

```csharp
builder.Services.AddPortaCore(opts =>
{
    opts.DefaultRawForwardHeaderPassThrough.StrippedClientHeaders.Add("X-Tenant-Id");
});
```

- A value the transformer sets for the header in `ModifyRequest()` is still sent; only the client's copy is removed. The transformer can still read the client's value from `context.RequestHeaders`.
- Names are case-insensitive.
- Endpoint names are **added** to the global list (unlike `AllowForwardingHeaders`, which replaces the global allow-list).
- Stripping wins over `AllowForwardingHeaders(...)` and over `TrustedForwardingProxies`.

**WebSockets are not proxied.** `Upgrade` and `Connection` are hop-by-hop headers and are stripped (correctly, per RFC 9110 §7.6.1), so a WebSocket handshake arriving at a raw-forward endpoint silently degrades to a plain HTTP exchange - the backend never sees the upgrade request, and the client typically receives a `200`/`426` instead of a `101 Switching Protocols`. If you need WebSocket proxying, route those paths through a dedicated reverse proxy (e.g. YARP) instead of a raw-forward endpoint.

The forwarding-metadata headers (`Forwarded`, `X-Forwarded-*`) are stripped because a client can spoof them: a backend (or its forwarded-header middleware) that trusts them would otherwise see an attacker-chosen client IP, host, or scheme. See [Trusting a Front Reverse Proxy](#trusting-a-front-reverse-proxy) below to relay them when the BFF genuinely sits behind one.

The client's `Content-Length` and `Transfer-Encoding` header values are never copied to the *outbound request*; the BFF sets the framing for the body it actually sends. Carrying the inbound header text forward would create a request-smuggling primitive (CL.TE / CL.CL) where the BFF and backend disagree on where the request ends. When the client declared a length, the outbound request is sent with `Content-Length` set to the length the server validated and enforces on the inbound body (`HttpRequest.ContentLength`); an upload without a declared length (chunked HTTP/1.1, or HTTP/2 and HTTP/3 without the header) is forwarded chunked. The declared length is only used while the body is still the stream the request arrived with: when middleware in front of the endpoint has replaced it (request decompression, for example, which leaves `Content-Length` at the compressed size), the body is forwarded chunked. This relies on `AddPortaCore()`, which records the original stream at the start of the pipeline; without it uploads are always forwarded chunked. Response-side `Content-Length` is left intact and flows back to the client normally.

Entity (content) headers other than the framing pair above are **preserved** on the forwarded body: `Content-Type`, `Content-Encoding`, `Content-Disposition`, `Content-Language`, `Content-Range`, `Content-Location`, `Content-MD5`, `Allow`, `Expires`, and `Last-Modified` are carried onto the outbound request content rather than dropped, so uploads (e.g. a `gzip`-encoded or ranged body) reach the backend intact.

The request body is forwarded for **any** HTTP method that actually carries one - detected via `Content-Length` or a chunked `Transfer-Encoding`, not an allowlist of verbs - so a `DELETE` or `OPTIONS` with a body (e.g. a bulk-delete payload) is proxied just like `POST`/`PUT`/`PATCH`. A bodyless request (e.g. a plain `GET`) sends no request content.

In the other direction, these backend **response** headers are not relayed to the browser, which would apply them to the BFF origin:

- `Set-Cookie` - a backend must not plant or shadow cookies on the BFF domain
- `Clear-Site-Data` - it would delete the BFF session cookie and sign the user out
- `Access-Control-*` - the backend would decide which other sites may read cookie-authenticated BFF responses. If browsers on other origins call the BFF, configure CORS on the BFF itself (`AddCors` / `UseCors`)
- `Alt-Svc` - it would re-route later requests for the BFF origin
- `Strict-Transport-Security`, `Content-Security-Policy`, `Content-Security-Policy-Report-Only`, `Server`, `X-Powered-By` - policy and fingerprinting headers the BFF owns

Opt individual ones back in per endpoint with `AllowForwardingResponseHeaders([...])`.

## Response Size and Idle Timeouts

To bound BFF egress and defeat slow-loris backends, raw-forward responses are subject to two limits configured on `PortaCoreOptions`:

- `MaxRawForwardResponseBytes` (default 100 MiB) - total bytes the BFF will stream from a backend before aborting with `502 Backend response too large`. Set to a non-positive value to disable.
- `RawForwardReadIdleTimeout` (default 30s) - maximum time between successive reads. A backend that pauses longer (drip-feeding bytes to pin a worker) gets `504 Backend response stalled`.

A response whose `Content-Length` already exceeds `MaxRawForwardResponseBytes` is refused with the `502` before any of it is relayed. A response without a declared length (chunked) can only be measured while it streams: if a limit trips after the first bytes have been written, the connection is aborted instead - intentionally, rather than presenting the client with a silently truncated body. The same applies to the idle timeout once streaming has begun. `HEAD` and `304` responses, which declare a length but carry no body, are not subject to the size check.

> **Long-lived streams (SSE, long polling):** the idle timeout applies to *any* streamed response, so a Server-Sent Events stream that goes quiet for more than 30 seconds is torn down with `504 Backend response stalled`. If you forward SSE through a raw-forward endpoint, either raise `RawForwardReadIdleTimeout` above the longest expected gap between events, or have the backend emit periodic keep-alive comments (`: ping\n\n`) inside the timeout window.

## Backend Error Mapping

Built-in raw-forward endpoints (`MapRawForward` / `AddPortaRawForwardTransformer`) apply the same `IBackendErrorMapper` as the typed transformer routes. By default a **backend** `401`/`403` is mapped to `502 Bad Gateway` *before* the response is relayed: a backend credential failure means the BFF's credentials to the backend are wrong, not that the user's session is invalid, so streaming the raw `401` would wrongly sign the user out on the frontend. When a status is remapped, the backend body is **not** streamed; the client receives a clean `{ "error": "..." }` JSON payload with the mapped status.

Statuses the mapper passes through (e.g. `404`, `409`, `500`) are relayed verbatim — raw forward is a proxy and those are legitimate to surface to the client. Register a custom `IBackendErrorMapper` (or `PassThroughBackendErrorMapper` to relay `401`/`403` unchanged) to override this; see [transformers.md](transformers.md) for the contract.

> This mapping applies to the built-in pipeline. A custom transformer that calls `CallRawAsync` directly (see [CallRawAsync](#callrawasync) above) owns its own status handling — `RawBackendResult.IsSuccess` reflects transport success, not the backend HTTP status.

### Request Direction — Kestrel Reliance

The two limits above guard the **response** direction (backend → BFF → client) only. Porta deliberately does **not** add a per-endpoint cap on the **request** direction (client → BFF → backend); raw-forward streams the incoming request body straight through to the backend. Protection against an over-large or slow-loris **upload** is delegated to Kestrel's global server limits, which you should configure for your deployment:

- `KestrelServerLimits.MaxRequestBodySize` (default 30 MiB) — rejects an over-large upload with `413 Payload Too Large`. Set it to match the largest legitimate raw-forward upload (or `null` to disable, only behind another bound).
- `KestrelServerLimits.MinRequestBodyDataRate` (default 240 bytes/s with a 5s grace) — aborts a client that dribbles the request body to pin a worker (slow-loris upload).
- `KestrelServerLimits.RequestHeadersTimeout` (default 30s) — bounds how long a client may take to send request headers.

When Kestrel rejects the body while it is being streamed to the backend, the client receives Kestrel's own status — `413` for an over-large body, `408` for one sent below the minimum data rate, `400` for malformed framing — with `{ "error": "Invalid request" }`. It is logged as a warning on the endpoint and is **not** counted as a backend failure (no backend error log, no backend-failure metric), although the backend may have seen the beginning of an upload that was then cut off.

```csharp
builder.WebHost.ConfigureKestrel(o =>
{
    o.Limits.MaxRequestBodySize = 50 * 1024 * 1024; // 50 MiB
    o.Limits.MinRequestBodyDataRate = new MinDataRate(bytesPerSecond: 240, gracePeriod: TimeSpan.FromSeconds(5));
});
```

These limits are process-global rather than per-endpoint. If a single raw-forward route needs a different upload ceiling than the rest of the app, scope it with `[RequestSizeLimit(...)]`-style metadata or a dedicated middleware in front of that route. There is no `MaxRawForwardRequestBytes` option; the request-direction posture is intentionally the host's Kestrel configuration, documented here so the asymmetry with the response caps is explicit rather than an oversight.

### Opting Headers Back In

If a specific endpoint needs a sensitive header to pass through (e.g. forwarding a client's `Authorization` to a trusted internal service), use `AllowForwardingHeaders()`. It only applies to the headers stripped by default (see the list at the top of this section) - ordinary headers are forwarded anyway and need no entry here:

```csharp
// Forward Authorization header - to ANY destination
app.MapRawForward()
    .FromGet("/api/proxy/{*path}")
    .ToGet("https://internal.example.com/{**path}")
    .AllowForwardingHeaders(["Authorization"])
    .Build();

// Forward Authorization header - only when the destination host is trusted
app.MapRawForward()
    .FromGet("/api/proxy/{*path}")
    .ToGet("https://internal.example.com/{**path}")
    .AllowForwardingHeaders(
        headers: ["Authorization", "X-Forwarded-For"],
        destinationHosts: ["internal.example.com"])
    .Build();
```

> **Subtree proxying:** to forward a whole nested path, use a **catch-all** placeholder
> (`{**path}` or `{*path}`) in *both* the route and the backend template. A catch-all
> backend placeholder preserves the `/` separators in the matched value, so
> `/api/proxy/a/b/c` forwards to `{internalApi}/a/b/c`. A plain single-segment
> placeholder (`{path}`) instead percent-encodes the separators (`a%2Fb%2Fc`) — by
> design, so an `{id}`-style value can never inject extra path segments. `.`/`..`
> traversal segments are rejected in both modes. See
> [Route Parameter Interpolation](endpoints.md#route-parameter-interpolation) for the full
> encoding and validation rules (shared by all endpoint builders).

### Global Defaults

Set a default allow-list for all raw-forward endpoints via `PortaCoreOptions`:

```csharp
builder.Services.AddPortaCore(opts =>
{
    opts.DefaultRawForwardHeaderPassThrough.AllowedHeaders.Add("Authorization");
    opts.DefaultRawForwardHeaderPassThrough.AllowedDestinationHosts.Add("internal.example.com");
});
```

A per-endpoint `AllowForwardingHeaders()` call replaces the global defaults for that endpoint. As above, the allow-list governs the sensitive set only: a header that is not sensitive is forwarded whether or not it is listed, and listing it changes nothing. To keep a header *out*, use [`StripClientHeaders` / `StrippedClientHeaders`](#stripping-client-headers-you-own).

### Trusting a Front Reverse Proxy

When the BFF itself sits behind a reverse proxy (nginx, an ingress controller, a load balancer), that proxy legitimately sets `Forwarded` / `X-Forwarded-*` describing the *real* client, and backends often need that chain intact. Stripping these headers unconditionally (see above) would break that.

List the proxy's address (or CIDR range) in `TrustedForwardingProxies`. When the **inbound connection's remote IP** matches, the forwarding-metadata headers (`Forwarded` and the `X-Forwarded-*` family) are relayed to the backend instead of being stripped. A request from any other source still has them stripped, so a direct client cannot spoof them:

```csharp
builder.Services.AddPortaCore(opts =>
{
    // Single proxy address, or a CIDR range for a pool of proxies.
    opts.DefaultRawForwardHeaderPassThrough.TrustedForwardingProxies.Add("10.0.0.5");
    opts.DefaultRawForwardHeaderPassThrough.TrustedForwardingProxies.Add("10.0.0.0/8");
});
```

Notes:

- Entries may be single IPs (`10.0.0.5`, `::1`) or CIDR ranges (`10.0.0.0/8`, `fd00::/8`). IPv4-mapped IPv6 peers (`::ffff:10.0.0.5`, the form Kestrel reports on a dual-stack socket) are normalized before matching, so an IPv4 entry still matches.
- This gate covers **only** the forwarding-metadata family. `Cookie`, `Set-Cookie`, and `Authorization` are never unlocked by proxy trust — opt those in explicitly with `AllowForwardingHeaders(...)` / `AllowedHeaders` if a trusted backend truly needs them.
- The remote IP is the *immediate* TCP peer. If multiple proxy hops sit in front of the BFF, trust the hop that actually connects to it.
- **Security:** any host listed here is fully trusted to dictate the forwarded client IP, host, and scheme. Keep the list as narrow as the deployment allows; never list a broad public range.
