# Writing Transformers

Transformers handle the transformation between client-facing endpoints and backend service calls. The framework provides several base classes to minimize boilerplate.

## Transformer Hierarchy

| Base Class | Use Case | Lines of Code |
|------------|----------|---------------|
| `MapPassThrough<T>()` | Zero-code pass-through endpoint | 0 (config only) |
| `PassThroughTransformer<T>` | Simple pass-through with optional auth | 1 line |
| `AuthenticatedTransformer<T>` | Authenticated pass-through (no request body) | 1 line |
| `AuthenticatedTransformer<TReq, TRes>` | Auth + creates backend request body | 2-3 lines |
| `AggregatingTransformer<T>` | Multi-backend parallel aggregation with declarative `Configure(AggregatorBuilder)` | ~15 lines |
| `MultiBackendTransformer<T>` / `MultiBackendTransformer<TReq, T>` | Manual multi-backend control (parent of `AggregatingTransformer`). Use when you need explicit `CallBackendsInParallelAsync` / `CallNamedBackendAsync` orchestration instead of the aggregator's declarative builder. | ~25 lines |
| `TransformerBase<T>` / `TransformerBase<TReq, T>` | Full custom control (root of the hierarchy) | Varies |

## Level 1: Zero-Code Pass-Through

For simple endpoints that just forward to a backend and return the response as-is, use `MapPassThrough` - no transformer class needed:

```csharp
// No transformer class required!
app.MapPassThrough<ProductsResponse>()
    .FromGet("/api/products")
    .ToGet("https://backend.internal/products")
    .WithBackendAuth(BackendAuthPolicies.BasicAuth)
    .AllowAnonymous()
    .Build();
```

`MapPassThrough` exposes the same fluent vocabulary as `MapTransformer` - `FromGet/Post/Put/Delete/Patch/Head/Options/Any`, `ToBackend/ToGet/ToPost/ToPut/ToDelete/ToPatch/ToAny`, `.When(...)`, `RequireAuth`, `WithTokenExchange`, `WithRetries`, `AllowForwardingHeaders`, `AllowForwardingQueryParameters`, etc. - and inherits telemetry, the `[RequiresAuthentication]` fold, and the anonymous-smuggling recheck for free. GraphQL backends take the operation on the builder (`ToGraphQL(url, query, dataPath, ...)`, [below](#graphql-backends)). The only thing it doesn't support is `ToBackends(...)`; if you need to fan out to multiple backends, write an `AggregatingTransformer<T>` instead.

As on every typed endpoint with a single backend, the client's **query string is forwarded to the backend in full** by default; restrict it with `AllowForwardingQueryParameters([...])` or `ForwardNoQueryParameters()` - see [Endpoints](endpoints.md#forwarding-the-query-string).

**A pass-through endpoint sends no request body.** It has a response type only, so the body of the incoming request is never read or forwarded - also on `FromPost` / `ToPost`, `ToPut` and `ToPatch`, which are meant for body-less calls such as triggering an action. The `contentType` argument of the `To*` methods therefore has no effect here. A body the client sends anyway is ignored.

For endpoints that take a body, use `MapTransformer` with a request type (the body is read against that type and re-serialized) or [`MapRawForward`](raw-forwarding.md) (the body is streamed through unchanged).

A request type is read as JSON only. A request whose body is sent with another `Content-Type` (`text/plain`, a form, or none at all) is answered with `415 Unsupported Media Type`; malformed JSON is a `400`. A request without a body reaches the transformer with `request = null`, whatever its `Content-Type` (`Content-Type: application/json` with `Content-Length: 0` included). A chunked request with nothing in it announces a body and is judged like one: `415`, or `400` with a JSON `Content-Type`. A request type the serializer cannot handle (for example two properties mapped to one JSON name) is a server error: `500`, logged.

### GraphQL backends

A pass-through endpoint has no transformer that could send a GraphQL operation, so it declares the operation on the builder. The query is posted in the GraphQL envelope (`{ "query", "variables", "operationName" }`), the value at `dataPath` inside the response's `data` object is returned, and a response that carries `errors` (GraphQL reports them with HTTP 200) is answered with the mapped status and a client-safe message - see [GraphQL error handling](graphql.md#error-handling):

```csharp
app.MapPassThrough<Product>()
    .FromGet("/api/products/{id}")
    .ToGraphQL("https://graphql.internal/catalog",
        query: "query Product($id: ID!) { product(id: $id) { id name price } }",
        dataPath: "product",
        variables: ctx => new { id = ctx.RouteValues["id"] })
    .RequireAuth()
    .Build();
```

The pass-through `ToGraphQL(url)` without a query is obsolete (compiler warning): it sent the backend an empty POST and returned the raw response. On `MapTransformer`, `ToGraphQL(url)` remains the way to name the backend; the transformer sends the operation with `CallGraphQLAsync` ([GraphQL](graphql.md)).

`ToBackend("GET", url)` also has verb shorthands that mirror the `FromGet/FromPost/...` incoming sugar, so you don't have to pass the method as a string:

```csharp
app.MapPassThrough<ProductsResponse>()
    .FromGet("/api/products")
    .ToGet("https://backend.internal/products")   // == .ToBackend("GET", ...)
    .AllowAnonymous()
    .Build();
```

`ToGet`, `ToPost`, `ToPut`, `ToDelete`, and `ToPatch` are available, each taking the URL plus the optional `ContentType` argument.

Or inherit from `PassThroughTransformer<TResponse>` for minimal code:

```csharp
public class ProductsTransformer : PassThroughTransformer<ProductsResponse>;
```

## Level 2: Authenticated Endpoints

For endpoints that require authentication but don't need to create a request body:

```csharp
// Simple authenticated pass-through - no request body needed
public class MyDataTransformer : AuthenticatedTransformer<MyData>;
```

For endpoints that require authentication and send a request body to the backend (but receive no body from the client):

```csharp
public class UserInfoTransformer : AuthenticatedTransformer<BackendUserRequest, UserInfo>
{
    protected override BackendUserRequest CreateBackendRequest(TransformerContext context)
        => new() { UserId = context.UserId! };
}
```

The base class handles:
- Authentication check (returns 401 if `UserId` is null)
- Backend call execution
- Error handling and response mapping

The check reads the auth context the endpoint resolved, so map these transformers with `RequireAuth()` (or keep the default `RequireAuthorizationByDefault = true`), or with `AllowAnonymousWithOptionalAuth()` to let the transformer turn anonymous callers away. An `AllowAnonymous()` endpoint never resolves credentials, so the transformer answers 401 to signed-in callers too - see [Endpoint Authorization](endpoints.md#optional-authentication). The same applies to a `PassThroughTransformer<T>` that overrides `RequiresAuthentication => true`.

## Level 3: Multi-Backend Aggregation

For endpoints that call multiple backends in parallel and combine the results:

```csharp
public class EnrichedUserProfileTransformer : AggregatingTransformer<EnrichedUserProfile>
{
    protected override void Configure(AggregatorBuilder builder)
    {
        builder.Backend<UserInfo>("UserInfo")
            .WithBody(ctx => new BackendUserRequest { UserId = ctx.UserId! });

        builder.Backend<UserProductInfo>("ProductInfo")
            .WithBody(ctx => new BackendUserRequest { UserId = ctx.UserId! });
    }

    protected override EnrichedUserProfile MapResults(AggregatorResults results, TransformerContext context)
    {
        return new EnrichedUserProfile
        {
            UserInfo = results.Get<UserInfo>("UserInfo") ?? new(),
            ProductInfo = results.Get<UserProductInfo>("ProductInfo") ?? new(),
            IsFullyEnriched = results.AllSucceeded("UserInfo", "ProductInfo")
        };
    }
}
```

A leg that calls a GraphQL backend is declared with `WithGraphQL(...)` instead of `WithBody(...)`, so the response envelope is unwrapped and a response carrying `errors` counts as a failed leg:

```csharp
builder.Backend<Product>("Catalog")
    .WithGraphQL(ProductQuery, dataPath: "product",
        variables: ctx => new { id = ctx.RouteValues["id"] });
```

See [Caching](caching.md#graphql-query-legs-withgraphql--withgraphqlcache) for caching such a leg.

### Minimal API Setup

The transformer's `Configure(AggregatorBuilder)` declares *which* named backends it consumes; the endpoint registration declares *where* those names point. Register the transformer, then map the endpoint with `ToBackends(...)` - the `Name` of each `NamedBackendEndpoint` must match the name used in `builder.Backend<T>("...")`:

```csharp
// 1. Register the transformer (scoped, so it can use scoped dependencies)
builder.Services.AddPortaTransformer<EnrichedUserProfileTransformer>();

// 2. Map the endpoint and wire each named backend to its URL (fluent configure lambda)
app.MapTransformer<EnrichedUserProfileTransformer, EnrichedUserProfile>()
    .FromGet("/api/profile")
    .ToBackends(b => b
        .ToGet("UserInfo", "https://users.internal/userinfo")
        .ToGet("ProductInfo", "https://products.internal/products"))
    .RequireAuth()
    .WithBackendAuth(BackendAuthPolicies.BearerToken)
    .Build();
```

`ToBackends(...)` is the multi-backend counterpart to `ToBackend(...)` and is only available on `MapTransformer` (not `MapPassThrough`). The backends are called in parallel; the user's access token is forwarded to each when `WithBackendAuth(BackendAuthPolicies.BearerToken)` is set.

#### Declaring named backends fluently

The `ToBackends(configure => ...)` overload takes a builder whose `ToGet/ToPost/ToPut/ToDelete/ToPatch(name, url)` methods add a backend, mirroring the `ToGet/FromGet` verb sugar. Per-backend overrides chain off each one and apply to the backend they follow, so the configuration reads top-to-bottom without any object initializers:

```csharp
.ToBackends(b => b
    .ToGet("UserInfo", "https://users.internal/userinfo")
        .WithAuth(BackendAuthPolicies.BearerToken)
    .ToPost("Orders", "https://orders.internal/orders")
        .WithTokenExchange("order-api")
        .WithRetries(3))
```

Available per-backend modifiers: `.WithAuth(policy)`, `.WithUserToken()`, `.WithTokenExchange(audience)`, `.WithTimeout(...)`, `.WithRetries(...)`. Use `.ToBackend(method, name, url)` for verbs without a shorthand (e.g. `HEAD`). `.WithRetries(n)` is per-backend - each backend retries the count it declares, capped at the app-wide `PortaCore:MaxRetryAttempts` ceiling (effective count `min(n, ceiling)`). `POST` and `PATCH` backends are only retried with `.WithRetries(n, retryNonIdempotent: true)`; see [Endpoints](endpoints.md).

`ToBackends(...)` also accepts `NamedBackendEndpoint` values directly - the fluent builder above is sugar over this overload. Use it when you build the endpoints yourself, e.g. programmatically from configuration or a loop, via the object initializer or the `(name, method, url).WithAuth(...)` tuple extensions (see [Endpoints](endpoints.md#multi-backend-endpoints)):

```csharp
.ToBackends(
    ("UserInfo", "GET", "https://users.internal/userinfo").WithAuth(BackendAuthPolicies.BearerToken),
    new NamedBackendEndpoint { Name = "Orders", Method = "POST", UrlTemplate = "https://orders.internal/orders" })
```

### Manual parallel calls (`MultiBackendTransformer`)

`MultiBackendTransformer` leaves the orchestration to you: `CallNamedBackendAsync` calls one named backend, and two helpers run several calls at once.

- `CallBackendsInParallelSafeAsync` returns `null` for a call that throws; the others are not affected.
- `CallBackendsInParallelAsync` cancels the other calls (through the `ct` each call receives) and rethrows, as soon as one call **throws**.

A backend error is not an exception. `CallNamedBackendAsync` reports an HTTP error status, a timeout or a network error as a failed `BackendResult<T>` (`IsSuccess == false`), so `(await CallNamedBackendAsync<T>(...)).Value` yields `null` for a backend that answered 500 - nothing is thrown and no other call is cancelled. Where every call must succeed, throw on a failed result inside the call:

```csharp
var results = await CallBackendsInParallelAsync<object?>([
    async ct =>
    {
        var user = await CallNamedBackendAsync<UserInfo>("UserInfo", context, cancellationToken: ct);
        return user.IsSuccess ? user.Value : throw new HttpRequestException(user.Error);
    },
    async ct =>
    {
        var orders = await CallNamedBackendAsync<OrderList>("Orders", context, cancellationToken: ct);
        return orders.IsSuccess ? orders.Value : throw new HttpRequestException(orders.Error);
    }
], context);
```

An `HttpRequestException` that leaves the transformer is answered with `502`. To relay the backend's own (mapped) status instead, keep the failed `BackendResult` and write it with `WriteBackendErrorResponseAsync`; for per-leg outcomes without exceptions, use `AggregatingTransformer`.

## Level 4: Custom Logic

For complex transformations, extend `TransformerBase<TResponse>` directly:

```csharp
public class CustomTransformer : TransformerBase<MyResponse>
{
    public override async Task<MyResponse> TransformAsync(TransformerContext context)
    {
        // Full control over the transformation logic
        var result = await CallBackendAsync(context);
        // Custom processing...
        return transformedResult;
    }
}
```

## Accessing Request Data

Transformers have helper methods to access request data and set response headers:

```csharp
public class MyTransformer : TransformerBase<MyResponse>
{
    public override async Task<MyResponse> TransformAsync(TransformerContext context)
    {
        // Read single-value query parameter
        var productId = GetQueryParameter(context, "productId");

        // Read multi-value query parameters: ?tags=a&tags=b&tags=c
        var tags = GetQueryValues(context, "tags").ToList();  // ["a", "b", "c"]

        // Read request headers
        var correlationId = GetRequestHeader(context, "X-Correlation-Id");
        var acceptLanguages = GetRequestHeaders(context, "Accept-Language").ToList();

        // Set response headers
        SetResponseHeader(context, "X-Request-Id", Guid.NewGuid().ToString());
        AddResponseHeader(context, "X-Custom-Header", "value");
        RemoveResponseHeader(context, "X-Internal-Debug");

        // ... transformation logic
        return result;
    }
}
```

### Helper Methods Reference

| Method | Description |
|--------|-------------|
| `GetQueryParameter(context, key)` | Get single query parameter value (first if multiple) |
| `GetQueryValues(context, key)` | Get all values for a multi-value query parameter |
| `GetRequestHeader(context, headerName)` | Get single request header value |
| `GetRequestHeaders(context, headerName)` | Get all values for a multi-value header |
| `SetResponseHeader(context, name, value)` | Set/replace a response header |
| `AddResponseHeader(context, name, value)` | Append to a response header |
| `RemoveResponseHeader(context, name)` | Remove a response header |

### Direct Context Access

For advanced scenarios, you can access the raw data directly:

```csharp
// Query parameters as StringValues (supports multi-value)
context.QueryParameters["tags"]  // Returns StringValues

// Request headers as StringValues
context.RequestHeaders["X-Custom-Header"]  // Returns StringValues

// Full HttpContext access
context.HttpContext.Request.Headers
context.HttpContext.Response.Headers
```

The `context.QueryParameters` entries come from ASP.NET Core's `Request.Query`, which already merges names that differ only in case (`?tag=a&Tag=b`) into one multi-value entry, under one of the two spellings; read `context.HttpContext.Request.QueryString` to keep them apart.

Route values are always matched case-insensitively, as in ASP.NET Core routing: `context.RouteValues["id"]` finds route `{Id}`.

## Error Handling

### Writing Error Responses

```csharp
// Simple error response
await WriteErrorResponseAsync(context, 400, "Invalid request");

// Forward backend error
await WriteBackendErrorResponseAsync(context, backendResult);

// Forward a failed GraphQL result (same as passing result.ToBackendResult() to the writer above)
await WriteGraphQLErrorResponseAsync(context, graphQLResult);
```

`WriteErrorResponseAsync` sends the status and message you pass. `WriteBackendErrorResponseAsync`
maps a backend 401/403 to 502 and replaces the text of a 5xx with a generic message;
`WriteGraphQLErrorResponseAsync` relays the mapped status and masks 5xx detail.

### Error Mapping

Backend 401/403 errors are mapped to 502 Bad Gateway by default. This prevents clients from misinterpreting backend auth failures as user session expiration.

GraphQL errors reported inside a response (`errors` over HTTP 200) are not backend HTTP errors and do not pass through the mapper; see [GraphQL error handling](graphql.md#error-handling).

Implement `IBackendErrorMapper` to customize:

```csharp
public class MyErrorMapper : IBackendErrorMapper
{
    public (int StatusCode, string Message) MapError(
        int backendStatusCode,
        string? backendError,
        BackendRequest request)
    {
        // Pass through auth errors for specific backends
        if (request.Url.Contains("trusted-internal-api"))
            return (backendStatusCode, backendError ?? "Request failed");

        // Default behavior
        return backendStatusCode switch
        {
            401 => (502, "Backend service authentication failed"),
            403 => (502, "Backend service authorization failed"),
            _ => (backendStatusCode, backendError ?? "Request failed")
        };
    }
}

// Registration
services.AddSingleton<IBackendErrorMapper, MyErrorMapper>();
```

## Content Type Serialization

The library supports multiple content types for backend communication.

### Available Content Types

| Content Type | Usage |
|--------------|-------|
| `ContentType.Json` | Default - `application/json` |
| `ContentType.Xml` | XML APIs - `application/xml` |
| `ContentType.FormUrlEncoded` | Form data - `application/x-www-form-urlencoded` |

### Builder Configuration

```csharp
// Specify request content type for backend (the optional 2nd arg on the verb helpers)
app.MapTransformer<LegacyTransformer, LegacyRequest, LegacyResponse>()
    .FromPost("/api/legacy")
    .ToPost("https://legacy.internal/soap-endpoint", ContentType.Xml)
    .Build();
```

### XML Serialization

For legacy SOAP/XML backends, use the `IContentSerializer` service:

```csharp
public class LegacyApiTransformer : TransformerBase<LegacyResponse>
{
    private readonly IContentSerializer _serializer;

    public LegacyApiTransformer(IContentSerializer serializer)
    {
        _serializer = serializer;
    }

    public override async Task<LegacyResponse> TransformAsync(TransformerContext context)
    {
        // Serialize request to XML
        var xmlRequest = _serializer.Serialize(requestObj, ContentType.Xml);

        // Deserialize XML response
        var response = _serializer.Deserialize<LegacyResponse>(xmlContent, ContentType.Xml);

        return response;
    }
}
```
