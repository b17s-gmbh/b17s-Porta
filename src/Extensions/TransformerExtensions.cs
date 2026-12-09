using b17s.Porta.Transformers;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace b17s.Porta.Extensions;

/// <summary>
/// Extension methods for registering and mapping transformer endpoints.
/// Core service registration (HttpClient, registry, metrics, etc.) lives in
/// <see cref="PortaServiceExtensions.AddPortaCore(IServiceCollection, Action{b17s.Porta.Configuration.PortaCoreOptions})"/>.
/// </summary>
public static class TransformerExtensions
{
    /// <summary>
    /// Maps a transformer to an endpoint with fluent configuration.
    /// </summary>
    /// <typeparam name="TTransformer">The transformer type</typeparam>
    /// <typeparam name="TRequest">The request body type</typeparam>
    /// <typeparam name="TResponse">The response body type</typeparam>
    /// <param name="endpoints">The endpoint route builder</param>
    /// <returns>A fluent builder for configuring the transformer endpoint</returns>
    public static TransformerEndpointBuilder<TTransformer, TRequest, TResponse> MapTransformer<TTransformer, TRequest, TResponse>(
        this IEndpointRouteBuilder endpoints)
        where TTransformer : class, ITransformer<TRequest, TResponse>
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        // Note: Transformer registration is validated at request time, not at startup
        // Transformers must be registered beforehand via AddPortaTransformer<T>()
        return new(endpoints, endpoints.ServiceProvider);
    }

    /// <summary>
    /// Maps a transformer with no request body (for GET, DELETE, etc.).
    /// </summary>
    /// <typeparam name="TTransformer">The transformer type</typeparam>
    /// <typeparam name="TResponse">The response body type</typeparam>
    /// <param name="endpoints">The endpoint route builder</param>
    /// <returns>A fluent builder for configuring the transformer endpoint</returns>
    public static TransformerEndpointBuilder<TTransformer, TResponse> MapTransformer<TTransformer, TResponse>(
        this IEndpointRouteBuilder endpoints)
        where TTransformer : class, ITransformer<TResponse>
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        return new(endpoints, endpoints.ServiceProvider);
    }

    /// <summary>
    /// Registers a transformer in the DI container.
    /// Call this in your service configuration before calling MapTransformer.
    /// </summary>
    /// <typeparam name="TTransformer">
    /// The transformer type to register as a scoped service. Must implement
    /// <see cref="ITransformer{TRequest, TResponse}"/> or <see cref="ITransformer{TResponse}"/>
    /// (both extend the <see cref="ITransformer"/> marker). Raw forwarding transformers are
    /// registered via <see cref="RawForwardExtensions.AddPortaRawForwardTransformer{TTransformer}"/> instead.
    /// </typeparam>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection for chaining.</returns>
    public static IServiceCollection AddPortaTransformer<TTransformer>(this IServiceCollection services)
        where TTransformer : class, ITransformer
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddScoped<TTransformer>();
        return services;
    }

    /// <inheritdoc cref="AddPortaTransformer{TTransformer}"/>
    [Obsolete("Use AddPortaTransformer instead. This alias will be removed in 1.0.")]
    public static IServiceCollection AddTransformer<TTransformer>(this IServiceCollection services)
        where TTransformer : class, ITransformer
        => services.AddPortaTransformer<TTransformer>();

    /// <inheritdoc cref="AddPortaTransformerTypes"/>
    [Obsolete("Use AddPortaTransformerTypes instead. This alias will be removed in 1.0.")]
    public static IServiceCollection AddTransformerTypes(this IServiceCollection services, params Type[] transformerTypes)
        => services.AddPortaTransformerTypes(transformerTypes);

    /// <summary>
    /// Registers multiple transformer types at once. Equivalent to calling
    /// <see cref="AddPortaTransformer{TTransformer}"/> for each type.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="transformerTypes">
    /// The transformer types to register as scoped services. Each must implement
    /// <see cref="ITransformer{TRequest, TResponse}"/> or <see cref="ITransformer{TResponse}"/>.
    /// </param>
    /// <returns>The service collection for chaining.</returns>
    /// <exception cref="ArgumentException">A type does not implement a transformer interface.</exception>
    public static IServiceCollection AddPortaTransformerTypes(this IServiceCollection services, params Type[] transformerTypes)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(transformerTypes);

        foreach (var type in transformerTypes)
        {
            // Mirror the compile-time bound on AddPortaTransformer<T>: catching a non-transformer
            // here turns a request-time resolution surprise into a registration-time error.
            if (!typeof(ITransformer).IsAssignableFrom(type))
            {
                throw new ArgumentException(
                    $"Type {type.Name} does not implement ITransformer<TRequest, TResponse> or ITransformer<TResponse>",
                    nameof(transformerTypes));
            }

            services.AddScoped(type);
        }
        return services;
    }
}

/// <summary>
/// Fluent builder for creating zero-code pass-through endpoints.
/// Use when you just need to forward requests to a backend without transformation.
/// Internally delegates to <see cref="TransformerEndpointBuilder{TTransformer, TResponse}"/>
/// with a synthetic <see cref="BackendForwardingTransformer{TResponse}"/>, so pass-through
/// endpoints inherit telemetry, <c>When</c>-predicate routing, and the post-Build()
/// anonymous-smuggling recheck.
/// </summary>
/// <typeparam name="TResponse">The response type from the backend</typeparam>
public sealed class PassThroughEndpointBuilder<TResponse>
{
    private readonly TransformerEndpointBuilder<BackendForwardingTransformer<TResponse>, TResponse> _inner;

    internal PassThroughEndpointBuilder(IEndpointRouteBuilder endpoints, IServiceProvider services)
        => _inner = new TransformerEndpointBuilder<BackendForwardingTransformer<TResponse>, TResponse>(endpoints, services);

    /// <summary>Specifies the incoming HTTP method and route pattern.</summary>
    public PassThroughEndpointBuilder<TResponse> FromRoute(string method, string routePattern)
    {
        _inner.FromRoute(method, routePattern);
        return this;
    }

    /// <summary>Specifies a GET route pattern.</summary>
    public PassThroughEndpointBuilder<TResponse> FromGet(string routePattern) => FromRoute("GET", routePattern);

    /// <summary>Specifies a POST route pattern.</summary>
    public PassThroughEndpointBuilder<TResponse> FromPost(string routePattern) => FromRoute("POST", routePattern);

    /// <summary>Specifies a PUT route pattern.</summary>
    public PassThroughEndpointBuilder<TResponse> FromPut(string routePattern) => FromRoute("PUT", routePattern);

    /// <summary>Specifies a DELETE route pattern.</summary>
    public PassThroughEndpointBuilder<TResponse> FromDelete(string routePattern) => FromRoute("DELETE", routePattern);

    /// <summary>Specifies a PATCH route pattern.</summary>
    public PassThroughEndpointBuilder<TResponse> FromPatch(string routePattern) => FromRoute("PATCH", routePattern);

    /// <summary>Specifies a HEAD route pattern.</summary>
    public PassThroughEndpointBuilder<TResponse> FromHead(string routePattern) => FromRoute("HEAD", routePattern);

    /// <summary>Specifies an OPTIONS route pattern.</summary>
    public PassThroughEndpointBuilder<TResponse> FromOptions(string routePattern) => FromRoute("OPTIONS", routePattern);

    /// <summary>Matches any HTTP method on the specified route pattern.</summary>
    public PassThroughEndpointBuilder<TResponse> FromAny(string routePattern)
    {
        _inner.FromAny(routePattern);
        return this;
    }

    /// <summary>
    /// Adds a runtime predicate that must return true for this endpoint to handle the request.
    /// See <see cref="TransformerEndpointBuilderBase{TTransformer, TBuilder}.When"/>.
    /// </summary>
    public PassThroughEndpointBuilder<TResponse> When(Func<HttpContext, bool> predicate)
    {
        _inner.When(predicate);
        return this;
    }

    /// <summary>Specifies the backend HTTP method and URL.</summary>
    public PassThroughEndpointBuilder<TResponse> ToBackend(string method, string url, ContentType contentType = ContentType.Json)
    {
        _inner.ToBackend(method, url, contentType);
        // The last To* call names the backend: a GraphQL operation declared before it no longer applies.
        _inner.SetPassThroughGraphQL(null);
        return this;
    }

    /// <summary>Specifies a GET backend URL.</summary>
    /// <param name="url">Backend URL (supports Kubernetes service names: http://user-service/api/users)</param>
    /// <param name="contentType">Has no effect on a pass-through endpoint, which sends no request body; present for parity with <c>MapTransformer</c>.</param>
    public PassThroughEndpointBuilder<TResponse> ToGet(string url, ContentType contentType = ContentType.Json) => ToBackend("GET", url, contentType);

    /// <summary>Specifies a POST backend URL.</summary>
    /// <param name="url">Backend URL (supports Kubernetes service names: http://user-service/api/users)</param>
    /// <param name="contentType">Has no effect on a pass-through endpoint, which sends no request body; present for parity with <c>MapTransformer</c>.</param>
    public PassThroughEndpointBuilder<TResponse> ToPost(string url, ContentType contentType = ContentType.Json) => ToBackend("POST", url, contentType);

    /// <summary>Specifies a PUT backend URL.</summary>
    /// <param name="url">Backend URL (supports Kubernetes service names: http://user-service/api/users)</param>
    /// <param name="contentType">Has no effect on a pass-through endpoint, which sends no request body; present for parity with <c>MapTransformer</c>.</param>
    public PassThroughEndpointBuilder<TResponse> ToPut(string url, ContentType contentType = ContentType.Json) => ToBackend("PUT", url, contentType);

    /// <summary>Specifies a DELETE backend URL.</summary>
    /// <param name="url">Backend URL (supports Kubernetes service names: http://user-service/api/users)</param>
    /// <param name="contentType">Has no effect on a pass-through endpoint, which sends no request body; present for parity with <c>MapTransformer</c>.</param>
    public PassThroughEndpointBuilder<TResponse> ToDelete(string url, ContentType contentType = ContentType.Json) => ToBackend("DELETE", url, contentType);

    /// <summary>Specifies a PATCH backend URL.</summary>
    /// <param name="url">Backend URL (supports Kubernetes service names: http://user-service/api/users)</param>
    /// <param name="contentType">Has no effect on a pass-through endpoint, which sends no request body; present for parity with <c>MapTransformer</c>.</param>
    public PassThroughEndpointBuilder<TResponse> ToPatch(string url, ContentType contentType = ContentType.Json) => ToBackend("PATCH", url, contentType);

    /// <summary>Forwards to backend using the same HTTP method as the incoming request.</summary>
    public PassThroughEndpointBuilder<TResponse> ToAny(string url)
    {
        _inner.ToAny(url);
        _inner.SetPassThroughGraphQL(null);
        return this;
    }

    /// <summary>
    /// Points the endpoint at a GraphQL backend without declaring an operation. A pass-through
    /// endpoint sends no request body, so the backend receives an empty POST - no query - and the
    /// response is not unwrapped from its <c>data</c> envelope. Use the overload that takes the
    /// query and data path instead.
    /// </summary>
    // Obsolete rather than refused at startup: the call never produced a usable GraphQL response,
    // but an application using it boots today, and a compiler warning names the replacement
    // without changing what the endpoint does.
    [Obsolete("A pass-through endpoint sends no request body, so this posts no GraphQL query to the backend. " +
              "Use ToGraphQL(url, query, dataPath, variables, operationName), or MapTransformer<...>() with " +
              "context.BackendCaller.CallGraphQLAsync(...) for full control.")]
    public PassThroughEndpointBuilder<TResponse> ToGraphQL(string url)
    {
        _inner.ToGraphQL(url);
        _inner.SetPassThroughGraphQL(null);
        return this;
    }

    /// <summary>
    /// Forwards to a GraphQL backend: posts <paramref name="query"/> in the GraphQL request
    /// envelope and returns the value found at <paramref name="dataPath"/> in the response's
    /// <c>data</c> object as <typeparamref name="TResponse"/>. The call goes through
    /// <see cref="IBackendCaller.CallGraphQLAsync{TResponse}"/>, so a response that carries <c>errors</c>
    /// (GraphQL reports them with HTTP 200) is answered with the mapped status and its error
    /// message instead of being returned as a success.
    /// </summary>
    /// <param name="url">The GraphQL endpoint URL. Route placeholders are filled in as for the other <c>To*</c> methods.</param>
    /// <param name="query">The GraphQL document.</param>
    /// <param name="dataPath">
    /// Dot-separated path of the value to extract from the response's <c>data</c> object, e.g.
    /// <c>"product"</c> for <c>{"data":{"product":{...}}}</c> or <c>"user.orders"</c>.
    /// </param>
    /// <param name="variables">
    /// Optional factory for the operation's variables, invoked once per request - typically from
    /// route values or query parameters: <c>ctx =&gt; new { id = ctx.RouteValues["id"] }</c>.
    /// </param>
    /// <param name="operationName">Optional operation name when the document holds several operations.</param>
    /// <exception cref="ArgumentException"><paramref name="url"/>, <paramref name="query"/> or <paramref name="dataPath"/> is null or blank.</exception>
    public PassThroughEndpointBuilder<TResponse> ToGraphQL(
        string url,
        string query,
        string dataPath,
        Func<TransformerContext, object?>? variables = null,
        string? operationName = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);
        ArgumentException.ThrowIfNullOrWhiteSpace(query);
        ArgumentException.ThrowIfNullOrWhiteSpace(dataPath);

        _inner.ToGraphQL(url);
        _inner.SetPassThroughGraphQL(new PassThroughGraphQLOperation(query, dataPath, variables, operationName));
        return this;
    }

    /// <summary>Requires authentication with an optional policy.</summary>
    public PassThroughEndpointBuilder<TResponse> RequireAuth(string? policy = null)
    {
        _inner.RequireAuth(policy);
        return this;
    }

    /// <summary>Allows anonymous access.</summary>
    public PassThroughEndpointBuilder<TResponse> AllowAnonymous()
    {
        _inner.AllowAnonymous();
        return this;
    }

    /// <summary>
    /// Allows anonymous access while still authenticating the backend call when the caller
    /// presented credentials: a user-identity backend-auth policy (BearerToken / TokenExchange)
    /// is applied for authenticated callers and downgraded to None for anonymous ones. An optional
    /// authorization policy gates the authenticated treatment - callers failing it get the
    /// anonymous view. See
    /// <see cref="BffEndpointBuilderBase{TBuilder}.AllowAnonymousWithOptionalAuth"/>.
    /// </summary>
    public PassThroughEndpointBuilder<TResponse> AllowAnonymousWithOptionalAuth(string? policy = null)
    {
        _inner.AllowAnonymousWithOptionalAuth(policy);
        return this;
    }

    /// <summary>Sets a timeout for the backend call.</summary>
    public PassThroughEndpointBuilder<TResponse> WithTimeout(TimeSpan timeout)
    {
        _inner.WithTimeout(timeout);
        return this;
    }

    /// <summary>Specifies the backend authentication policy.</summary>
    /// <param name="policy">The backend authentication policy name.</param>
    /// <param name="optional">
    /// When true, the policy is applied only for callers that authenticated (requires a
    /// user-identity policy and an <c>AllowAnonymousWithOptionalAuth()</c> endpoint).
    /// </param>
    public PassThroughEndpointBuilder<TResponse> WithBackendAuth(string policy, bool optional = false)
    {
        _inner.WithBackendAuth(policy, optional);
        return this;
    }

    /// <summary>
    /// Uses RFC 8693 token exchange to obtain a backend-specific token for the given audience.
    /// </summary>
    /// <param name="audience">The target audience for the exchanged token.</param>
    /// <param name="optional">
    /// When true, the exchange runs only for callers that authenticated (requires an
    /// <c>AllowAnonymousWithOptionalAuth()</c> endpoint).
    /// </param>
    public PassThroughEndpointBuilder<TResponse> WithTokenExchange(string audience, bool optional = false)
    {
        _inner.WithTokenExchange(audience, optional);
        return this;
    }

    /// <summary>
    /// Enables automatic retries for transient failures. Only idempotent backend methods are
    /// retried unless <paramref name="retryNonIdempotent"/> is set.
    /// </summary>
    /// <param name="maxAttempts">Number of retry attempts, capped by <see cref="Configuration.PortaCoreOptions.MaxRetryAttempts"/>.</param>
    /// <param name="retryNonIdempotent">
    /// Also retry <c>POST</c> and <c>PATCH</c>. Off by default: a retry after a timeout or a 5xx
    /// may repeat a write the backend already performed. Turn it on only where the backend
    /// deduplicates (idempotency key) or the operation is repeatable.
    /// </param>
    public PassThroughEndpointBuilder<TResponse> WithRetries(int maxAttempts = 3, bool retryNonIdempotent = false)
    {
        _inner.WithRetries(maxAttempts, retryNonIdempotent);
        return this;
    }

    /// <summary>
    /// Forwards the listed client request headers onto the backend call. By default a pass-through
    /// endpoint forwards no client headers. See
    /// <see cref="TransformerEndpointBuilderBase{TTransformer, TBuilder}.AllowForwardingHeaders"/>
    /// for the filtering rules and the security implications of listing sensitive headers.
    /// </summary>
    public PassThroughEndpointBuilder<TResponse> AllowForwardingHeaders(
        IEnumerable<string> headers,
        IEnumerable<string>? destinationHosts = null)
    {
        _inner.AllowForwardingHeaders(headers, destinationHosts);
        return this;
    }

    /// <summary>
    /// Restricts which query parameters of the incoming request are forwarded to the backend. By
    /// default a pass-through endpoint appends the whole inbound query string to the backend URL;
    /// after this call only the listed names are forwarded (an empty list forwards none). See
    /// <see cref="TransformerEndpointBuilderBase{TTransformer, TBuilder}.AllowForwardingQueryParameters"/>.
    /// </summary>
    public PassThroughEndpointBuilder<TResponse> AllowForwardingQueryParameters(IEnumerable<string> names)
    {
        _inner.AllowForwardingQueryParameters(names);
        return this;
    }

    /// <summary>
    /// Forwards no query parameter of the incoming request to the backend. See
    /// <see cref="TransformerEndpointBuilderBase{TTransformer, TBuilder}.ForwardNoQueryParameters"/>.
    /// </summary>
    public PassThroughEndpointBuilder<TResponse> ForwardNoQueryParameters()
    {
        _inner.ForwardNoQueryParameters();
        return this;
    }

    /// <summary>Builds and registers the pass-through endpoint.</summary>
    public RouteHandlerBuilder Build() => _inner.Build();
}

/// <summary>
/// Extension methods for zero-code pass-through endpoints.
/// </summary>
public static class PassThroughExtensions
{
    /// <summary>
    /// Creates a zero-code pass-through endpoint that forwards requests to a backend and returns the response as-is.
    /// No transformer class needed - just configure and build.
    /// </summary>
    /// <typeparam name="TResponse">The response type from the backend</typeparam>
    /// <param name="endpoints">The endpoint route builder</param>
    /// <returns>A fluent builder for configuring the pass-through endpoint</returns>
    /// <example>
    /// <code>
    /// // Zero-code endpoint - no transformer class needed!
    /// app.MapPassThrough&lt;ProductsResponse&gt;()
    ///     .FromRoute("GET", "/api/products")
    ///     .ToBackend("GET", $"{backendUrl}/products")
    ///     .WithBackendAuth(BackendAuthPolicies.BasicAuth)
    ///     .Build();
    /// </code>
    /// </example>
    public static PassThroughEndpointBuilder<TResponse> MapPassThrough<TResponse>(this IEndpointRouteBuilder endpoints)
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        return new(endpoints, endpoints.ServiceProvider);
    }
}
