using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

using b17s.Porta.Auth.Tokens;
using b17s.Porta.Configuration;
using b17s.Porta.Extensions;
using b17s.Porta.Telemetry;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Transformers;

/// <summary>
/// Default implementation of IBackendCaller with token forwarding and resilience.
/// </summary>
/// <remarks>
/// <paramref name="accessTokenRefresh"/> and <paramref name="httpContextAccessor"/> are optional:
/// they are only registered when Porta authentication is added. They are consulted on the
/// refresh-on-401 path (<see cref="PortaCoreOptions.RefreshBackendTokenOn401"/>, default on) -
/// when either is absent a backend 401 is surfaced unchanged - and
/// <paramref name="httpContextAccessor"/> additionally supplies the authenticated user's claims
/// to <see cref="BackendAuthContext.Claims"/>.
/// <para>
/// Registered scoped, so a single instance is shared by every backend call in a request - including
/// the parallel legs of an aggregation. That lets the refresh-on-401 path serialise the user-token
/// refresh through <see cref="_refreshGate"/> and reuse the rotated token in-memory across legs, so
/// concurrent 401s trigger exactly one IdP refresh / one cookie rewrite. See
/// <see cref="RefreshUserTokenAsync"/>.
/// </para>
/// </remarks>
internal sealed class BackendCaller(
    IHttpClientFactory httpClientFactory,
    IBackendAuthHandlerRegistry authHandlerRegistry,
    IContentSerializer contentSerializer,
    PortaMetrics? metrics,
    ILogger<BackendCaller> logger,
    IOptions<PortaCoreOptions> coreOptions,
    IBackendErrorMapper? errorMapper = null,
    IAccessTokenRefreshService? accessTokenRefresh = null,
    IHttpContextAccessor? httpContextAccessor = null,
    ITrustedHostValidator? trustedHostValidator = null) : IBackendCaller, IDisposable
{
    // Default to the framework's 401/403 -> 502 mapper when nothing is registered. Optional
    // so existing tests that instantiate BackendCaller directly don't have to wire a mapper.
    private readonly IBackendErrorMapper _errorMapper = errorMapper ?? new DefaultBackendErrorMapper();

    // Refresh-on-401 serialisation, scoped to this request (BackendCaller is scoped).
    // SemaphoreSlim - not System.Threading.Lock - because the guarded section is async
    // (ForceRefreshTokensAsync does IdP HTTP + cookie SignInAsync) and Lock cannot be held across await.
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private string? _rotatedToken;
    private string? _consumedStaleToken;
    private bool _refreshAttempted;
    /// <summary>
    /// Per-request key carrying the endpoint's retry budget (the <c>WithRetries(n)</c> value) on
    /// the outbound <see cref="HttpRequestMessage"/>. The retry pipeline on
    /// <see cref="PortaHttpClients.BackendWithRetries"/> bakes a single, app-wide attempt count, so the
    /// per-endpoint count is threaded here and enforced by the pipeline's <c>ShouldHandle</c> gate
    /// (see <c>AddPortaCore</c>). Read via <c>HttpResilienceContextExtensions.GetRequestMessage</c>
    /// so it is honored on both response and exception outcomes. The pipeline's own
    /// <c>MaxRetryAttempts</c> (bound to <see cref="PortaCoreOptions.MaxRetryAttempts"/>) remains the
    /// app-wide ceiling: the effective retry count is <c>min(budget, ceiling)</c>.
    /// </summary>
    internal static readonly HttpRequestOptionsKey<int> RetryBudgetOption = new("Porta.RetryBudget");

    /// <summary>
    /// Per-request opt-in to retrying non-idempotent methods (<c>WithRetries(n, retryNonIdempotent: true)</c>).
    /// Absent, the retry pipeline leaves <c>POST</c>/<c>PATCH</c> alone (see <c>ConfigureBackendResilience</c>).
    /// </summary>
    internal static readonly HttpRequestOptionsKey<bool> RetryNonIdempotentOption = new("Porta.RetryNonIdempotent");

    /// <summary>Per-request attempt timeout for the retry client (see <c>ConfigureBackendResilience</c>).</summary>
    internal static readonly HttpRequestOptionsKey<TimeSpan> AttemptTimeoutOption = new("Porta.AttemptTimeout");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly int _maxBodyLogLength = coreOptions.Value.MaxBodyLogLength;
    // MaxBackendResponseBytes as the bounded reader applies it. No cap configured (non-positive),
    // or one above what a byte buffer can hold, leaves the buffer's own limit as the cap. Both go
    // through the same read and decode, so an unknown or refused charset is handled the same with
    // and without a cap (the framework's ReadAsStringAsync, used before for "no cap", throws for
    // both - a 500), and a cap near long.MaxValue never reaches the reader's "+ 1", which
    // overflowed to a negative buffer size.
    private readonly long _responseReadLimit =
        coreOptions.Value.MaxBackendResponseBytes <= 0 || coreOptions.Value.MaxBackendResponseBytes > Array.MaxLength
            ? Array.MaxLength
            : coreOptions.Value.MaxBackendResponseBytes;
    private readonly TimeSpan _defaultTimeout = coreOptions.Value.DefaultTimeout;
    private readonly bool _refreshOn401Enabled = coreOptions.Value.RefreshBackendTokenOn401;

    // Telemetry is opt-out via PortaCoreOptions.EnableTelemetry (default on). When disabled we skip
    // Porta's own backend spans and metrics so operators can fully opt out (see the transformer and
    // raw-forward builders, which already gate the same way).
    //
    // We deliberately only suppress *our* activity creation; we never touch Activity.Current. An
    // upstream reverse proxy's trace context stays ambient and still propagates to the backend via
    // the outbound HttpClient, so external/host-level traces (and the reverse proxy's spans) are
    // never dropped just because Porta's own instrumentation is off.
    private readonly bool _enableTelemetry = coreOptions.Value.EnableTelemetry;
    private readonly bool _includeExceptionMessagesInTraces = coreOptions.Value.IncludeExceptionMessagesInTraces;

    // Null when telemetry is disabled so the metrics?.Record... call sites below become no-ops
    // without sprinkling EnableTelemetry checks through every recording path.
    private readonly PortaMetrics? _metrics = coreOptions.Value.EnableTelemetry ? metrics : null;

    /// <summary>
    /// Reads the response body into a string, refusing to buffer more than
    /// <see cref="PortaCoreOptions.MaxBackendResponseBytes"/>. Returns <c>null</c>
    /// when the body is too large to deserialize safely; the caller MUST treat
    /// that as a backend error rather than continuing with a partial body.
    /// </summary>
    private async Task<(string? Content, bool TimedOut)> ReadBoundedResponseStringAsync(
        HttpResponseMessage response, TimeSpan? requestTimeout, CancellationToken cancellationToken)
    {
        // The request timeout (HttpClient.Timeout, the resilience attempt timeout) stops applying
        // once the response headers arrive, because the call is sent with ResponseHeadersRead. A
        // backend that then stalls or drips the body would hold the request until the client gives
        // up, so the body read gets the same budget again.
        // Use the charset advertised by the backend if any; default to UTF-8.
        var charset = response.Content.Headers.ContentType?.CharSet;
        Encoding encoding;
        try
        {
            encoding = string.IsNullOrEmpty(charset) ? Encoding.UTF8 : Encoding.GetEncoding(charset.Trim('"'));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            encoding = Encoding.UTF8;
        }

        using var readTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        readTimeout.CancelAfter(requestTimeout ?? _defaultTimeout);
        try
        {
            return (await ReadBoundedResponseStringCoreAsync(response, encoding, readTimeout.Token), false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (null, true);
        }
    }

    private async Task<string?> ReadBoundedResponseStringCoreAsync(
        HttpResponseMessage response, Encoding encoding, CancellationToken cancellationToken)
    {
        var maxBytes = _responseReadLimit;

        // Reject responses whose advertised Content-Length already exceeds the cap.
        var contentLength = response.Content.Headers.ContentLength;
        if (contentLength.HasValue && contentLength.Value > maxBytes)
        {
            return null;
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        // Read at most maxBytes + 1: if we still have unread data after that, the body is too large.
        var readLimit = maxBytes + 1;
        var buffer = new byte[Math.Min(81920, readLimit)];
        using var memory = new MemoryStream();
        long total = 0;
        while (true)
        {
            var toRead = (int)Math.Min(buffer.Length, readLimit - total);
            if (toRead <= 0)
            {
                break;
            }
            var read = await stream.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken);
            if (read == 0)
            {
                break;
            }
            total += read;
            if (total > maxBytes)
            {
                return null;
            }
            memory.Write(buffer, 0, read);
        }

        // Through a StreamReader so a byte-order mark is consumed (and, without a charset, used to
        // pick the encoding). GetString would keep it as U+FEFF, which the JSON parser rejects.
        memory.Position = 0;
        using var reader = new StreamReader(memory, encoding, detectEncodingFromByteOrderMarks: true);
        return await reader.ReadToEndAsync(cancellationToken);
    }

    /// <summary>
    /// Truncates a body for Trace logs per <see cref="PortaCoreOptions.MaxBodyLogLength"/>.
    /// Returns null when body logging is disabled (length == 0); the caller must skip logging.
    /// </summary>
    private string? PrepareBodyForLog(string body)
    {
        if (_maxBodyLogLength == 0)
        {
            return null;
        }
        if (_maxBodyLogLength < 0 || body.Length <= _maxBodyLogLength)
        {
            return body;
        }
        return string.Concat(body.AsSpan(0, _maxBodyLogLength), "… (truncated, ", body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), " chars total)");
    }

    /// <inheritdoc/>
    public async Task<BackendResult<TResponse>> CallAsync<TResponse>(BackendRequest request, CancellationToken cancellationToken)
    {
        var sendResult = await SendRequestAsync<object>(request, null, cancellationToken);
        if (!sendResult.IsSuccess)
        {
            var (status, message, errorType) = MapSendFailure(sendResult, request);
            return BackendResult<TResponse>.Failure(status, message, errorType);
        }
        // Dispose the response once we're done with it. Mandatory under ResponseHeadersRead:
        // the body stream - and the underlying connection - stays open until the message is
        // disposed, so a missing using here would leak connections from the pool.
        using var response = sendResult.Response!;
        return await DeserializeResponseAsync<TResponse>(response, request, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<BackendResult<TResponse>> CallAsync<TRequest, TResponse>(BackendRequest request, TRequest body, CancellationToken cancellationToken)
    {
        var sendResult = await SendRequestAsync(request, body, cancellationToken);
        if (!sendResult.IsSuccess)
        {
            var (status, message, errorType) = MapSendFailure(sendResult, request);
            return BackendResult<TResponse>.Failure(status, message, errorType);
        }
        using var response = sendResult.Response!;
        return await DeserializeResponseAsync<TResponse>(response, request, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<BackendResult> CallAsync(BackendRequest request, CancellationToken cancellationToken)
    {
        var sendResult = await SendRequestAsync<object>(request, null, cancellationToken);
        if (!sendResult.IsSuccess)
        {
            var (status, message, errorType) = MapSendFailure(sendResult, request);
            return BackendResult.Failure(status, message, errorType);
        }
        using var response = sendResult.Response!;
        if (!response.IsSuccessStatusCode)
        {
            return MapHttpErrorToResult(response, request);
        }
        return BackendResult.Success((int)response.StatusCode);
    }

    /// <inheritdoc/>
    public async Task<BackendResult> CallAsync<TRequest>(BackendRequest request, TRequest body, CancellationToken cancellationToken)
    {
        var sendResult = await SendRequestAsync(request, body, cancellationToken);
        if (!sendResult.IsSuccess)
        {
            var (status, message, errorType) = MapSendFailure(sendResult, request);
            return BackendResult.Failure(status, message, errorType);
        }
        using var response = sendResult.Response!;
        if (!response.IsSuccessStatusCode)
        {
            return MapHttpErrorToResult(response, request);
        }
        return BackendResult.Success((int)response.StatusCode);
    }

    /// <inheritdoc/>
    public async Task<BackendObjectResult> CallAsync(BackendRequest request, Type responseType, CancellationToken cancellationToken)
    {
        var sendResult = await SendRequestAsync<object>(request, null, cancellationToken);
        if (!sendResult.IsSuccess)
        {
            var (status, message, errorType) = MapSendFailure(sendResult, request);
            return BackendObjectResult.Failure(status, message, errorType);
        }
        using var response = sendResult.Response!;
        return await DeserializeResponseAsObjectAsync(response, request, responseType, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<BackendObjectResult> CallWithBodyAsync(BackendRequest request, object body, Type responseType, CancellationToken cancellationToken)
    {
        var sendResult = await SendRequestAsync(request, body, cancellationToken);
        if (!sendResult.IsSuccess)
        {
            var (status, message, errorType) = MapSendFailure(sendResult, request);
            return BackendObjectResult.Failure(status, message, errorType);
        }
        using var response = sendResult.Response!;
        return await DeserializeResponseAsObjectAsync(response, request, responseType, cancellationToken);
    }

    /// <inheritdoc/>
    public async Task<GraphQLResult<TResponse>> CallGraphQLAsync<TResponse>(
        BackendRequest request,
        string query,
        object? variables,
        string dataPath,
        string? operationName = null,
        CancellationToken cancellationToken = default)
    {
        // Create GraphQL request payload
        var graphqlRequest = new GraphQLRequest
        {
            Query = query,
            Variables = variables,
            OperationName = operationName
        };

        // Force POST method for GraphQL
        var graphqlBackendRequest = request with { Method = "POST" };

        // Send the request
        var sendResult = await SendRequestAsync(graphqlBackendRequest, graphqlRequest, cancellationToken);
        if (!sendResult.IsSuccess)
        {
            var (status, message, errorType) = MapSendFailure(sendResult, graphqlBackendRequest);
            return GraphQLResult<TResponse>.FromBackendError(status, message, errorType);
        }

        using var response = sendResult.Response!;
        var statusCode = (int)response.StatusCode;
        var logUrl = SanitizeUrl(request.Url);

        // Read response content with a size cap. A multi-GB GraphQL response would otherwise OOM the BFF.
        var (content, readTimedOut) = await ReadBoundedResponseStringAsync(response, request.Timeout, cancellationToken);
        if (readTimedOut)
        {
            return GraphQLResult<TResponse>.FromBackendError(504, "Request timed out", BackendErrorType.Timeout);
        }

        if (content == null)
        {
            logger.BackendResponseTooLarge(logUrl, statusCode, _responseReadLimit);
            return GraphQLResult<TResponse>.FromBackendError(
                InvalidResponseStatus,
                "Backend response exceeds maximum allowed size",
                BackendErrorType.InvalidResponse);
        }
        logger.BackendResponseMeta(logUrl, statusCode, content.Length, response.Content.Headers.ContentType?.ToString());
        var loggedBody = PrepareBodyForLog(content);
        if (loggedBody != null)
        {
            logger.BackendResponseBody(logUrl, statusCode, loggedBody);
        }

        // Parse the GraphQL envelope first - even on a non-2xx status - so a structured `errors`
        // body is surfaced with its proper code -> status mapping. An empty/unparseable body
        // cannot carry GraphQL errors, so parse failures are deferred until after the HTTP-status
        // gate below.
        GraphQLResponse? graphqlResponse = null;
        JsonException? parseError = null;
        if (!string.IsNullOrWhiteSpace(content))
        {
            try
            {
                graphqlResponse = JsonSerializer.Deserialize<GraphQLResponse>(content, JsonOptions);
            }
            catch (JsonException ex)
            {
                parseError = ex;
                logger.BackendDeserializationFailed(logUrl, statusCode, content.Length, ex);
                var loggedFailedBody = PrepareBodyForLog(content);
                if (loggedFailedBody != null)
                {
                    logger.BackendDeserializationFailedBody(logUrl, statusCode, loggedFailedBody);
                }
            }
        }

        // A transport-level 401/403 means the backend rejected the BFF's forwarded credential -
        // even when a GraphQL `errors` envelope rides along (many servers pair HTTP 401 with
        // {"errors":[{"extensions":{"code":"UNAUTHENTICATED"}}]} for the same rejection). Consult
        // the IBackendErrorMapper BEFORE the envelope-wins rule below, so the default 401/403 -> 502
        // neutralization cannot be bypassed by the envelope; otherwise the client would see the 401
        // and sign the user out over a backend credential problem. A custom mapper that passes the
        // status through unchanged opts back into the envelope's code -> status mapping. (An
        // application-level auth error - UNAUTHENTICATED over HTTP 200 - is the user's denial and
        // still surfaces via the envelope below.)
        if (statusCode is 401 or 403)
        {
            var mapped = MapHttpErrorToGraphQLResult<TResponse>(statusCode, response.ReasonPhrase, request);
            if (mapped.HttpStatusCode != statusCode)
            {
                // Mapper rewrote the status: the envelope (if any) is suppressed client-side, so
                // keep its detail visible to operators via the usual warning log.
                if (graphqlResponse?.Errors is { Count: > 0 } suppressedErrors)
                {
                    logger.GraphQLErrorsReceived(logUrl, suppressedErrors.Count,
                        string.Join("; ", suppressedErrors.Select(e => e.Message)));
                }
                return mapped;
            }
        }

        // A GraphQL `errors` envelope wins over the raw HTTP status: backends may return errors
        // alongside a non-2xx response, and the GraphQL code -> status mapping is more specific.
        // (Transport 401/403 was already routed through the error mapper above.)
        if (graphqlResponse?.Errors is { Count: > 0 } graphqlErrors)
        {
            logger.GraphQLErrorsReceived(logUrl, graphqlErrors.Count,
                string.Join("; ", graphqlErrors.Select(e => e.Message)));
            return GraphQLResult<TResponse>.FromGraphQLErrors(graphqlErrors, statusCode);
        }

        // No GraphQL `errors` to surface. A non-2xx HTTP status is therefore a backend/transport
        // failure (502, 401, 403, 500, ...), NOT a successful empty-data response. Route it
        // through the same IBackendErrorMapper the typed CallAsync overloads use so backend
        // credential failures (401/403) map to 502 instead of leaking to the client and signing
        // the user out.
        if (!response.IsSuccessStatusCode)
        {
            return MapHttpErrorToGraphQLResult<TResponse>(statusCode, response.ReasonPhrase, request);
        }

        // From here on the HTTP status was 2xx: body-shape problems are malformed-response errors.
        if (string.IsNullOrWhiteSpace(content))
        {
            return GraphQLResult<TResponse>.FromBackendError(
                InvalidResponseStatus,
                "Empty response from GraphQL backend",
                BackendErrorType.InvalidResponse);
        }

        if (parseError != null)
        {
            return GraphQLResult<TResponse>.FromBackendError(
                InvalidResponseStatus,
                "Invalid GraphQL response format",
                BackendErrorType.InvalidResponse);
        }

        if (graphqlResponse == null)
        {
            return GraphQLResult<TResponse>.FromBackendError(
                InvalidResponseStatus,
                "Null GraphQL response",
                BackendErrorType.InvalidResponse);
        }

        // Extract data from response
        if (graphqlResponse.Data == null || graphqlResponse.Data.Value.ValueKind == JsonValueKind.Null)
        {
            // No data and no errors - unusual but valid
            return GraphQLResult<TResponse>.Success(default!, statusCode);
        }

        // Extract value at dataPath
        // A data shape that does not fit TResponse is a malformed backend response like any
        // other; it must come back as a failure result, not escape as an exception.
        TResponse? extractedData;
        try
        {
            extractedData = graphqlResponse.Data.Value.ExtractPath<TResponse>(dataPath);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or NotSupportedException)
        {
            logger.BackendDeserializationFailed(logUrl, statusCode, content.Length, ex);
            return GraphQLResult<TResponse>.FromBackendError(
                InvalidResponseStatus,
                "Invalid GraphQL response format",
                BackendErrorType.InvalidResponse);
        }

        return GraphQLResult<TResponse>.Success(extractedData!, statusCode);
    }

    /// <inheritdoc/>
    public async Task<RawBackendResult> CallRawAsync(BackendRequest request, CancellationToken cancellationToken)
    {
        var sendResult = await SendRawRequestAsync(request, null, null, cancellationToken);
        if (!sendResult.IsSuccess)
        {
            return RawBackendResult.Failure(sendResult.StatusCode, sendResult.Error!, sendResult.ErrorType);
        }
        return RawBackendResult.Success(sendResult.Response!);
    }

    /// <inheritdoc/>
    public async Task<RawBackendResult> CallRawAsync(BackendRequest request, Stream requestBody, string contentType, CancellationToken cancellationToken)
    {
        var sendResult = await SendRawRequestAsync(request, requestBody, contentType, cancellationToken);
        if (!sendResult.IsSuccess)
        {
            return RawBackendResult.Failure(sendResult.StatusCode, sendResult.Error!, sendResult.ErrorType);
        }
        return RawBackendResult.Success(sendResult.Response!);
    }

    private Task<SendResult> SendRawRequestAsync(
        BackendRequest request,
        Stream? bodyStream,
        string? contentType,
        CancellationToken cancellationToken)
    {
        // A one-shot body stream cannot be re-sent: such a call goes out without the retry
        // pipeline, where a retry would find the stream consumed and fail with a 500.
        var replayable = bodyStream is null || bodyStream.CanSeek;

        // Raw forward does not participate in the refresh-on-401 retry path, so the captured
        // access token is used as-is.
        return SendCoreAsync(
            request,
            request.AccessToken,
            forceFreshCredential: false,
            useRetries: request.EnableRetries && replayable,
            attemptTag: new("porta.raw_request", true),
            createContent: () => bodyStream is null || contentType is null
                ? null
                : CreateStreamContent(bodyStream, contentType, request.ContentHeaders),
            cancellationToken);
    }

    private static StreamContent CreateStreamContent(
        Stream bodyStream, string contentType, IEnumerable<KeyValuePair<string, string>>? contentHeaders)
    {
        var content = new StreamContent(bodyStream);

        // TryParse, not the MediaTypeHeaderValue(string) ctor: an inbound Content-Type routinely
        // carries parameters (charset, multipart boundary), which the ctor rejects. Falling back
        // to the raw value: a Content-Type this side cannot parse is for the backend to judge,
        // not a reason to fail the request here with a 500.
        if (System.Net.Http.Headers.MediaTypeHeaderValue.TryParse(contentType, out var parsedContentType))
        {
            content.Headers.ContentType = parsedContentType;
        }
        else
        {
            content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        }

        // Preserve inbound entity headers the request-headers collection cannot carry
        // (Content-Encoding, Content-Disposition, Content-Language, Content-Range, ...).
        // Content-Type is set above. Content-Length is the one framing value taken over: the
        // caller passes the length it knows the stream to have (raw forward: the inbound
        // length the server validated), and the body is then sent with that length instead
        // of chunked. Without it the framing is whatever the handler picks for a stream of
        // unknown length. Transfer-Encoding is never carried.
        foreach (var (key, value) in contentHeaders ?? [])
        {
            if (key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                if (long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var declaredLength))
                {
                    content.Headers.ContentLength = declaredLength;
                }
                continue;
            }

            content.Headers.TryAddWithoutValidation(key, value);
        }

        return content;
    }

    /// <summary>
    /// The <see cref="BadHttpRequestException"/> in an exception's chain, if any. HttpClient wraps
    /// whatever the request content throws while it is copied to the connection.
    /// </summary>
    private static BadHttpRequestException? FindBadHttpRequest(Exception exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current is BadHttpRequestException badRequest)
            {
                return badRequest;
            }
        }

        return null;
    }

    private async Task<SendResult?> ApplyBackendAuthAsync(
        HttpRequestMessage httpRequest,
        BackendRequest request,
        string? accessToken,
        bool forceFreshCredential,
        Activity? activity,
        Stopwatch stopwatch,
        string serviceName,
        CancellationToken cancellationToken)
    {
        // Token exchange is dispatched through the registry like every other policy.
        // Honour callers that set UseTokenExchange directly without a policy string.
        var policyExplicit = !string.IsNullOrEmpty(request.BackendAuthPolicy);
        var policy = ResolveEffectivePolicy(request);

        var handler = authHandlerRegistry.GetHandler(policy);

        if (handler == null)
        {
            // An explicit policy that doesn't resolve is a configuration error.
            // Fail closed rather than silently forwarding the user's bearer token to
            // a backend the developer never authorized.
            if (policyExplicit)
            {
                logger.BackendAuthError(
                    request.Method,
                    SanitizeUrl(request.Url),
                    $"Unknown backend auth policy '{policy}'. Registered policies: [{string.Join(", ", authHandlerRegistry.GetRegisteredPolicies())}]");
                RecordBackendError(activity, stopwatch, serviceName, 500, "Unknown backend auth policy");
                return SendResult.ConfigurationError("Backend authentication is misconfigured");
            }

            logger.LogWarning("No auth handler found for policy '{Policy}', using None", policy);
            handler = authHandlerRegistry.GetHandler(BackendAuthPolicies.None);
        }

        // Defense-in-depth trusted-host gate. The endpoint builders validate the destination against
        // PortaCore:TrustedHosts at startup, but a transformer that hand-builds a BackendRequest can
        // reach here with a user-identity policy (BearerToken/TokenExchange) pointed at any host. Before
        // a user-derived token is attached, re-check the (already-interpolated) destination and fail
        // closed if it is not trusted - never forward the token to a host the operator didn't allow-list.
        if (BackendAuthPolicies.RequiresUserIdentity(policy)
            && trustedHostValidator is not null
            && !trustedHostValidator.IsTrusted(request.Url))
        {
            logger.BackendAuthError(
                request.Method,
                SanitizeUrl(request.Url),
                $"Refusing to forward user token for policy '{policy}': destination host is not in PortaCore:TrustedHosts.");
            RecordBackendError(activity, stopwatch, serviceName, 502, "Untrusted backend host");
            return SendResult.NetworkError("Backend host is not trusted for user-token forwarding");
        }

        if (handler != null)
        {
            var authContext = new BackendAuthContext
            {
                AccessToken = accessToken,
                Claims = GetUserClaims(),
                BackendRequest = request,
                // Thread the request's cancellation through. Token-exchange handlers do an STS
                // round-trip here; with CancellationToken.None a hung token endpoint ignored the
                // request deadline entirely.
                CancellationToken = cancellationToken,
                ForceFreshCredential = forceFreshCredential
            };

            try
            {
                await handler.ApplyAuthAsync(httpRequest, authContext);
                logger.AppliedBackendAuthPolicy(policy);
            }
            catch (BackendAuthConfigurationException ex)
            {
                // Server-side misconfiguration (e.g. token exchange with no audience, or
                // IApiTokenService not registered) - a 5xx-class operator problem, NOT a user
                // credential rejection. Mapping it to 401 would send on-call chasing the user.
                logger.BackendAuthError(request.Method, SanitizeUrl(request.Url), ex.Message);
                RecordBackendError(activity, stopwatch, serviceName, 500, "Backend auth misconfigured", ex);
                return SendResult.ConfigurationError("Backend authentication is misconfigured");
            }
            catch (Exception ex)
            {
                // Generic client-facing message: the exception detail is logged above but can
                // describe IdP/token-exchange internals, so it must never reach the client.
                logger.BackendAuthError(request.Method, SanitizeUrl(request.Url), ex.Message);
                RecordBackendError(activity, stopwatch, serviceName, 401, "Authentication failed");
                return SendResult.AuthError("Backend authentication failed");
            }
        }

        return null; // No error
    }

    /// <summary>
    /// Snapshots the authenticated user's claims for <see cref="BackendAuthContext.Claims"/>.
    /// Empty when there is no authenticated user or the host did not register
    /// <see cref="IHttpContextAccessor"/>; first value wins for repeated claim types.
    /// </summary>
    private IReadOnlyDictionary<string, string> GetUserClaims()
    {
        var user = httpContextAccessor?.HttpContext?.User;
        if (user?.Identity?.IsAuthenticated != true)
        {
            return new Dictionary<string, string>();
        }

        var claims = new Dictionary<string, string>();
        foreach (var claim in user.Claims)
        {
            claims.TryAdd(claim.Type, claim.Value);
        }

        return claims;
    }

    /// <summary>
    /// Maps a failed <see cref="SendResult"/> (auth-handler failure, timeout, network or config
    /// error - no backend HTTP response exists) through the configured <see cref="IBackendErrorMapper"/>
    /// before it becomes a client-visible status. Without this, an auth-handler exception surfaced
    /// as a synthetic 401 would bypass the mapper - which otherwise only sees real backend
    /// responses - and a BFF credential problem would sign the user out (the exact failure mode
    /// the default 401 -&gt; 502 mapping exists to prevent). The raw paths (<c>CallRawAsync</c>)
    /// stay unmapped; <c>RawForwardEndpointBuilder</c> applies the mapper itself.
    /// </summary>
    private (int StatusCode, string Message, BackendErrorType ErrorType) MapSendFailure(SendResult sendResult, BackendRequest request)
    {
        var (mappedStatus, mappedMessage) = _errorMapper.MapError(sendResult.StatusCode, sendResult.Error, request);
        // The mapped status is the client-visible code; the error type keeps describing what
        // actually went wrong (AuthenticationError, Timeout, NetworkError, ConfigurationError, ...)
        // so callers can branch on the real cause even when the default mapper neutralizes an
        // auth-stage 401 to 502. No downstream conversion derives a status from the error type
        // (GraphQLResult.ToBackendResult surfaces MappedStatusCode for exactly that reason), so
        // keeping the unmapped type cannot resurrect a neutralized status.
        return (mappedStatus, mappedMessage, sendResult.ErrorType);
    }

    /// <summary>
    /// Classifies the ORIGINAL backend status - before the <see cref="IBackendErrorMapper"/>
    /// rewrites it - so <see cref="BackendErrorType"/> keeps describing what the backend actually
    /// did: a real backend 401 stays <see cref="BackendErrorType.AuthenticationError"/> even when
    /// the default mapper surfaces it as 502, and a mapped 502 can't masquerade as a backend
    /// <see cref="BackendErrorType.ServerError"/>.
    /// </summary>
    private static BackendErrorType ClassifyBackendStatus(int statusCode) => statusCode switch
    {
        401 => BackendErrorType.AuthenticationError,
        403 => BackendErrorType.AuthorizationError,
        >= 400 and < 500 => BackendErrorType.ClientError,
        >= 500 => BackendErrorType.ServerError,
        _ => BackendErrorType.Unknown
    };

    private BackendResult MapHttpErrorToResult(HttpResponseMessage response, BackendRequest request)
    {
        var statusCode = (int)response.StatusCode;
        var error = response.ReasonPhrase ?? "Request failed";

        // Run the configured IBackendErrorMapper first. The default maps backend 401/403 to
        // 502 Bad Gateway so the client UI doesn't sign the user out when *backend* credentials
        // are wrong (vs. *user* credentials being wrong). Custom mappers can override per route.
        // The error type is classified from the ORIGINAL status so it keeps naming the real
        // failure (a remapped backend 401 stays AuthenticationError, surfaced as 502).
        var (mappedStatus, mappedMessage) = _errorMapper.MapError(statusCode, error, request);
        return BackendResult.Failure(mappedStatus, mappedMessage, ClassifyBackendStatus(statusCode));
    }

    private GraphQLResult<TResponse> MapHttpErrorToGraphQLResult<TResponse>(int statusCode, string? reasonPhrase, BackendRequest request)
    {
        var error = reasonPhrase ?? "Request failed";

        // Same mapping the typed paths use (see MapHttpErrorToResult / DeserializeResponseAsync):
        // the default IBackendErrorMapper maps backend 401/403 to 502 so a *backend* credential
        // failure doesn't surface as a 401 and sign the user out. The error type is classified
        // from the ORIGINAL status; ToBackendResult surfaces MappedStatusCode (never a status
        // derived from the error type), so the unmapped 401 cannot resurface client-side.
        var (mappedStatus, mappedMessage) = _errorMapper.MapError(statusCode, error, request);
        return GraphQLResult<TResponse>.FromBackendError(mappedStatus, mappedMessage, ClassifyBackendStatus(statusCode));
    }

    private async Task<SendResult> SendRequestAsync<TRequest>(
        BackendRequest request,
        TRequest? body,
        CancellationToken cancellationToken)
    {
        // Telemetry (span + stopwatch) is owned per-attempt inside AttemptSendAsync, so the
        // refresh-on-401 retry gets its own span/timing instead of overwriting the first attempt's.

        // Refresh-on-401 (default on; opt out via PortaCore:RefreshBackendTokenOn401). Only for
        // user-token policies (BearerToken/TokenExchange) - refreshing the session token cannot help
        // BasicAuth/None backends - and only when a refresh service and request context are available.
        var httpContext = httpContextAccessor?.HttpContext;
        if (_refreshOn401Enabled
            && BackendAuthPolicies.RequiresUserIdentity(ResolveEffectivePolicy(request))
            && accessTokenRefresh is not null
            && httpContext is not null)
        {
            return await SendWithRefreshOn401Async(request, body, httpContext, cancellationToken);
        }

        // Mint-fresh-on-401 for the BFF's own client-credentials identity (same opt-out flag).
        // The cached M2M token may have been revoked or its signing keys rotated; the retry runs
        // the auth handler with ForceFreshCredential so it bypasses the token cache. No user
        // session is involved, so this needs neither a refresh service nor an HttpContext.
        if (_refreshOn401Enabled
            && string.Equals(ResolveEffectivePolicy(request), BackendAuthPolicies.ClientCredentials, StringComparison.Ordinal))
        {
            return await SendWithClientCredentialsRetryOn401Async(request, body, cancellationToken);
        }

        return await AttemptSendAsync(request, body, request.AccessToken, cancellationToken);
    }

    /// <summary>
    /// Sends once; on a raw backend <c>401</c> retries exactly once with
    /// <see cref="BackendAuthContext.ForceFreshCredential"/> set, so the ClientCredentials handler
    /// discards its cached token and mints a fresh one. A second <c>401</c> is surfaced unchanged -
    /// the fresh token being rejected means the problem is not staleness.
    /// </summary>
    private async Task<SendResult> SendWithClientCredentialsRetryOn401Async<TRequest>(
        BackendRequest request,
        TRequest? body,
        CancellationToken cancellationToken)
    {
        var result = await AttemptSendAsync(request, body, request.AccessToken, cancellationToken);

        if (!IsRawUnauthorized(result))
        {
            return result;
        }

        // The first 401 response is no longer needed; release it before re-sending.
        result.Response?.Dispose();
        logger.BackendMintingFreshClientCredentialsOn401(request.Method, SanitizeUrl(request.Url));
        return await AttemptSendAsync(request, body, request.AccessToken, cancellationToken, isRefreshRetry: true);
    }

    /// <summary>
    /// Sends once; on a raw backend <c>401</c> refreshes the user's access token and retries exactly
    /// once with the rotated token. The retry is skipped when the token does not actually rotate
    /// (no refreshable session, refresh failed, or a sibling leg already consumed this stale token),
    /// so a non-refreshable inbound auth (e.g. inbound JWT / reference token) surfaces the 401
    /// immediately with no wasted round and no loop.
    /// </summary>
    private async Task<SendResult> SendWithRefreshOn401Async<TRequest>(
        BackendRequest request,
        TRequest? body,
        HttpContext httpContext,
        CancellationToken cancellationToken)
    {
        var staleToken = request.AccessToken;
        var result = await AttemptSendAsync(request, body, staleToken, cancellationToken);

        if (!IsRawUnauthorized(result))
        {
            return result;
        }

        string? refreshed;
        try
        {
            refreshed = await RefreshUserTokenAsync(httpContext, staleToken, cancellationToken);
        }
        catch
        {
            // Nobody will read the 401 response any more.
            result.Response?.Dispose();
            throw;
        }

        if (refreshed is null || string.Equals(refreshed, staleToken, StringComparison.Ordinal))
        {
            // No rotation -> retrying with the same token would just 401 again.
            return result;
        }

        // The first 401 response is no longer needed; release it before re-sending.
        result.Response?.Dispose();
        logger.BackendRefreshingOn401(request.Method, SanitizeUrl(request.Url));
        return await AttemptSendAsync(request, body, refreshed, cancellationToken, isRefreshRetry: true);
    }

    /// <summary>
    /// Refreshes the user's access token under a per-request gate, returning the rotated token (or
    /// <c>null</c> when refresh is not possible). Serialises all <see cref="HttpContext"/> access
    /// across the parallel legs of an aggregation and caches the outcome in-memory keyed by the stale
    /// token, so concurrent 401s trigger exactly one IdP refresh and one cookie rewrite. The in-memory
    /// cache is also why siblings don't re-read via <c>AuthenticateAsync</c>, which would not observe a
    /// same-request <c>SignInAsync</c> and would refresh again with the already-consumed refresh token.
    /// </summary>
    private async Task<string?> RefreshUserTokenAsync(HttpContext httpContext, string? staleToken, CancellationToken cancellationToken)
    {
        await _refreshGate.WaitAsync(cancellationToken);
        try
        {
            // A sibling leg already attempted refresh for this exact stale token: reuse its outcome
            // (rotated token, or null if that attempt failed) without a second IdP round-trip.
            if (_refreshAttempted && string.Equals(staleToken, _consumedStaleToken, StringComparison.Ordinal))
            {
                return _rotatedToken;
            }

            // A fallback is the token off the request's cached ticket, not a rotation: it can be
            // older than staleToken (rotated earlier in this request) and so differ from it.
            // Retrying with it would resend an older token than the one that just got the 401.
            var result = await accessTokenRefresh!.ForceRefreshTokensAsync(httpContext, staleToken);
            var refreshed = result.IsFallback ? null : result.AccessToken;
            _consumedStaleToken = staleToken;
            _rotatedToken = refreshed;
            _refreshAttempted = true;
            return refreshed;
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    private static bool IsRawUnauthorized(SendResult result)
        => result.IsSuccess && result.Response is { StatusCode: HttpStatusCode.Unauthorized };

    // A 2xx whose body is oversized, empty or unparseable is a backend fault. Reporting it under
    // the backend's own status would hand the client "200" with an error body, so every such
    // failure carries 502. Parser detail stays in the log; it can name internal types.
    private const int InvalidResponseStatus = StatusCodes.Status502BadGateway;

    // The effective backend-auth policy: an explicit policy string wins, otherwise UseTokenExchange
    // selects TokenExchange and the fall-through is None. Shared by the auth-application and the
    // refresh-on-401 eligibility check so the two never disagree.
    private static string ResolveEffectivePolicy(BackendRequest request)
        => request.BackendAuthPolicy
            ?? (request.UseTokenExchange ? BackendAuthPolicies.TokenExchange : BackendAuthPolicies.None);

    /// <summary>
    /// Releases the per-request refresh gate used to serialize the refresh-on-401 path.
    /// </summary>
    public void Dispose() => _refreshGate.Dispose();

    /// <summary>
    /// Builds and sends a single backend request with the given <paramref name="accessToken"/>,
    /// mapping the outcome to a <see cref="SendResult"/>. Rebuilt per attempt so the refresh-on-401
    /// retry re-serializes the body and re-applies auth with a rotated token. Each attempt owns its
    /// own child span and stopwatch so the retry's timing/status never overwrites the first attempt's.
    /// </summary>
    private Task<SendResult> AttemptSendAsync<TRequest>(
        BackendRequest request,
        TRequest? body,
        string? accessToken,
        CancellationToken cancellationToken,
        bool isRefreshRetry = false)
    {
        // A refresh retry also flags ForceFreshCredential so self-caching handlers
        // (ClientCredentials) re-mint.
        return SendCoreAsync(
            request,
            accessToken,
            forceFreshCredential: isRefreshRetry,
            useRetries: request.EnableRetries,
            attemptTag: new("porta.backend.refresh_retry", isRefreshRetry),
            createContent: () =>
            {
                if (body is null)
                {
                    return null;
                }

                // GraphQL is always JSON, regardless of RequestContentType; everything else uses
                // the content type configured for the request.
                return body is GraphQLRequest
                    ? new StringContent(JsonSerializer.Serialize(body, JsonOptions), Encoding.UTF8, ContentTypes.Json)
                    : new StringContent(
                        contentSerializer.Serialize(body, body.GetType(), request.RequestContentType),
                        Encoding.UTF8,
                        request.RequestContentType.ToMediaType());
            },
            cancellationToken);
    }

    /// <summary>
    /// One send to the backend, shared by the typed and the raw path: client selection, timeout
    /// and retry options, headers, backend auth, the send itself, and the mapping of its failures
    /// to a <see cref="SendResult"/>. Each call owns its own span and stopwatch, so a refresh
    /// retry's timing and status never overwrite the first attempt's.
    /// </summary>
    /// <param name="request">The backend request.</param>
    /// <param name="accessToken">The user token handed to the backend-auth handler.</param>
    /// <param name="forceFreshCredential">Makes self-caching auth handlers mint a new credential.</param>
    /// <param name="useRetries">Whether the call goes through the client with the retry pipeline.</param>
    /// <param name="attemptTag">A span tag that tells the kinds of send apart.</param>
    /// <param name="createContent">Builds the request body; called after backend auth succeeded.</param>
    /// <param name="cancellationToken">The caller's cancellation token.</param>
    private async Task<SendResult> SendCoreAsync(
        BackendRequest request,
        string? accessToken,
        bool forceFreshCredential,
        bool useRetries,
        KeyValuePair<string, object?> attemptTag,
        Func<HttpContent?> createContent,
        CancellationToken cancellationToken)
    {
        var serviceName = ExtractServiceName(request.Url);
        // Logs get the same query-stripped URL as spans - query strings can carry tokens/API keys.
        var logUrl = SanitizeUrl(request.Url);

        // Suppressed when telemetry is opted out; the ambient reverse-proxy/host trace context
        // still flows to the backend (see _enableTelemetry). Fixed category activity name; the
        // specific backend is carried on the porta.backend.service tag so span cardinality stays
        // bounded.
        using var activity = _enableTelemetry
            ? PortaActivitySource.Source.StartActivity(
                PortaActivitySource.Activities.BackendCall,
                ActivityKind.Client)
            : null;

        var stopwatch = Stopwatch.StartNew();

        activity?.SetTag(PortaActivitySource.Tags.Component, "backend");
        activity?.SetTag(PortaActivitySource.Tags.BackendService, serviceName);
        activity?.SetTag(PortaActivitySource.Tags.HttpMethod, request.Method);
        activity?.SetTag(PortaActivitySource.Tags.HttpUrl, logUrl);
        activity?.SetTag(PortaActivitySource.Tags.BackendProtocol, "http");
        activity?.SetTag(attemptTag.Key, attemptTag.Value);

        var httpClient = httpClientFactory.CreateClient(
            useRetries ? PortaHttpClients.BackendWithRetries : PortaHttpClients.Backend);

        // Only on the client without the retry pipeline. HttpClient.Timeout spans the whole send,
        // retries and back-off included; on the retry client it would expire together with the
        // first attempt's timeout and no timed-out attempt would ever be retried. There the
        // pipeline owns the timeouts (AttemptTimeoutOption below).
        if (request.Timeout.HasValue && !useRetries)
        {
            httpClient.Timeout = request.Timeout.Value;
        }

        var httpRequest = new HttpRequestMessage(new HttpMethod(request.Method), request.Url);

        // Thread the per-endpoint retry budget onto the request so the retry pipeline's ShouldHandle
        // gate spends exactly WithRetries(n) attempts (clamped to the app-wide ceiling) instead of
        // the global count.
        if (useRetries)
        {
            httpRequest.Options.Set(RetryBudgetOption, request.MaxRetryAttempts);
            if (request.RetryNonIdempotent)
            {
                httpRequest.Options.Set(RetryNonIdempotentOption, true);
            }

            // The resilience pipeline owns the timeouts on this client; without this the attempt
            // timeout stays at DefaultTimeout and a longer WithTimeout(...) is cut short.
            if (request.Timeout.HasValue)
            {
                httpRequest.Options.Set(AttemptTimeoutOption, request.Timeout.Value);
            }
        }

        // Note: W3C Trace Context headers (traceparent/tracestate) are automatically propagated
        // by AddHttpClientInstrumentation() configured in ServiceDefaults. No manual injection needed.

        if (request.Headers != null)
        {
            foreach (var (key, value) in request.Headers)
            {
                httpRequest.Headers.TryAddWithoutValidation(key, value);
            }
        }

        var authResult = await ApplyBackendAuthAsync(
            httpRequest, request, accessToken, forceFreshCredential,
            activity, stopwatch, serviceName, cancellationToken);
        if (authResult != null)
        {
            return authResult.Value;
        }

        httpRequest.Content = createContent();

        logger.BackendCallStarting(request.Method, logUrl);

        try
        {
            // ResponseHeadersRead: the raw path streams the body through, and the typed path's
            // bounded reader (ReadBoundedResponseStringAsync) enforces the size cap before the
            // whole body is buffered. The body stream and its connection stay open until the
            // response is disposed.
            var response = await httpClient.SendAsync(httpRequest, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            var statusCode = (int)response.StatusCode;

            logger.BackendCallCompleted(request.Method, logUrl, statusCode);

            stopwatch.Stop();
            activity?.SetTag(PortaActivitySource.Tags.HttpStatusCode, statusCode);
            activity?.SetStatus(response.IsSuccessStatusCode ? ActivityStatusCode.Ok : ActivityStatusCode.Error);

            _metrics?.RecordBackendRequest(serviceName, "http", statusCode);
            _metrics?.RecordBackendCallDuration(stopwatch.Elapsed.TotalMilliseconds, serviceName, "http");

            return SendResult.Ok(response);
        }
        catch (Exception ex) when (FindBadHttpRequest(ex) is { } badRequest)
        {
            // Only a raw call streams the client's own request body to the backend, and the
            // server refused it while it was read: over the size limit (413), below the minimum
            // data rate (408), malformed framing (400). The read happens inside SendAsync, so
            // the refusal arrives wrapped in an HttpRequestException - but the client is at
            // fault, not the backend. Surface it unwrapped with its own status and keep it out
            // of the backend error log and failure metrics, where it would look like an outage
            // an uploader could trigger at will.
            stopwatch.Stop();
            logger.BackendCallAbandonedOnRejectedRequestBody(request.Method, logUrl, badRequest.StatusCode);
            activity?.SetStatus(ActivityStatusCode.Error, "Client request body rejected");
            activity?.SetTag(PortaActivitySource.Tags.ErrorType, nameof(BadHttpRequestException));

            if (!ReferenceEquals(ex, badRequest))
            {
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(badRequest);
            }
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Genuine caller cancellation (client disconnect or a global request timeout) is not
            // a backend fault. Propagate it so the request actually aborts, instead of laundering
            // it into a 500/504 SendResult that downstream aggregation reads as a degraded backend.
            // The HttpClient.Timeout path below is a TaskCanceledException whose token is NOT this
            // one, so genuine per-request timeouts still map to a 504.
            throw;
        }
        // HttpClient.Timeout on the plain client; an attempt or total timeout of the resilience
        // pipeline on the retry client.
        catch (Exception ex) when (ex is Polly.Timeout.TimeoutRejectedException
            || ex is TaskCanceledException { InnerException: TimeoutException })
        {
            logger.BackendCallFailed(request.Method, logUrl, ex);
            RecordBackendError(activity, stopwatch, serviceName, 504, "Request timed out", ex);
            return SendResult.Timeout("Request timed out");
        }
        // A network failure, an open circuit, or the pipeline's concurrency limiter turning the
        // call away: the backend cannot take the request right now.
        catch (Exception ex) when (ex is HttpRequestException
            or Polly.CircuitBreaker.BrokenCircuitException
            or Polly.RateLimiting.RateLimiterRejectedException)
        {
            logger.BackendCallFailed(request.Method, logUrl, ex);
            RecordBackendError(activity, stopwatch, serviceName, 502, "Backend service unavailable", ex);
            return SendResult.NetworkError("Backend service unavailable");
        }
        catch (Exception ex)
        {
            logger.BackendCallFailed(request.Method, logUrl, ex);
            RecordBackendError(activity, stopwatch, serviceName, 500, "An unexpected error occurred", ex);
            return SendResult.UnknownError("An unexpected error occurred");
        }
    }

    private void RecordBackendError(Activity? activity, Stopwatch stopwatch, string serviceName, int statusCode, string errorMessage, Exception? ex = null)
    {
        stopwatch.Stop();
        activity?.SetStatus(ActivityStatusCode.Error, errorMessage);
        activity?.SetTag(PortaActivitySource.Tags.HttpStatusCode, statusCode);
        activity?.SetTag(PortaActivitySource.Tags.ErrorMessage, errorMessage);
        if (ex != null)
        {
            activity?.SetTag(PortaActivitySource.Tags.ErrorType, ex.GetType().Name);
            // The exception event carries the message and stack trace (event-scoped per OTel
            // semantic conventions); it is opt-in like every other exception message in a span.
            if (_includeExceptionMessagesInTraces)
            {
                activity?.AddException(ex);
            }
        }

        _metrics?.RecordBackendRequest(serviceName, "http", statusCode);
        _metrics?.RecordBackendCallDuration(stopwatch.Elapsed.TotalMilliseconds, serviceName, "http");
    }

    private static string ExtractServiceName(string url)
    {
        try
        {
            var uri = new Uri(url);
            // Use the host as service name, or the first path segment for localhost
            if (uri.Host is "localhost" or "127.0.0.1")
            {
                var segments = uri.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
                return segments.Length > 0 ? segments[0] : "localhost";
            }
            return uri.Host;
        }
        catch
        {
            return "unknown";
        }
    }

    // Strip query strings and fragments so secrets passed as query parameters
    // (e.g. tokens, API keys) don't leak into OpenTelemetry exporters or logs.
    private static string SanitizeUrl(string url)
    {
        try
        {
            var uri = new Uri(url);
            return uri.GetLeftPart(UriPartial.Path);
        }
        catch
        {
            var queryIndex = url.IndexOf('?');
            var fragmentIndex = url.IndexOf('#');
            var cut = queryIndex >= 0 && fragmentIndex >= 0
                ? Math.Min(queryIndex, fragmentIndex)
                : Math.Max(queryIndex, fragmentIndex);
            return cut >= 0 ? url[..cut] : url;
        }
    }

    private readonly struct SendResult
    {
        public bool IsSuccess { get; }
        public HttpResponseMessage? Response { get; }
        public int StatusCode { get; }
        public string? Error { get; }
        public BackendErrorType ErrorType { get; }

        private SendResult(bool isSuccess, HttpResponseMessage? response, int statusCode, string? error, BackendErrorType errorType)
        {
            IsSuccess = isSuccess;
            Response = response;
            StatusCode = statusCode;
            Error = error;
            ErrorType = errorType;
        }

        public static SendResult Ok(HttpResponseMessage response) => new(true, response, (int)response.StatusCode, null, BackendErrorType.None);
        public static SendResult AuthError(string error) => new(false, null, 401, error, BackendErrorType.AuthenticationError);
        public static SendResult ConfigurationError(string error) => new(false, null, 500, error, BackendErrorType.ConfigurationError);
        public static SendResult NetworkError(string error) => new(false, null, 502, error, BackendErrorType.NetworkError);
        public static SendResult Timeout(string error) => new(false, null, 504, error, BackendErrorType.Timeout);
        public static SendResult UnknownError(string error) => new(false, null, 500, error, BackendErrorType.Unknown);
    }

    private async Task<BackendResult<TResponse>> DeserializeResponseAsync<TResponse>(
        HttpResponseMessage response,
        BackendRequest request,
        CancellationToken cancellationToken)
    {
        var url = SanitizeUrl(request.Url);
        var statusCode = (int)response.StatusCode;

        if (!response.IsSuccessStatusCode)
        {
            var error = response.ReasonPhrase ?? "Request failed";
            // Error-path body is best-effort: capped to avoid the same OOM, but on overflow we
            // just log without the body rather than rewriting the upstream error to "too large".
            var responseBody = (await ReadBoundedResponseStringAsync(response, request.Timeout, cancellationToken)).Content ?? string.Empty;
            logger.BackendErrorResponseMeta(url, statusCode, error, responseBody.Length, response.Content.Headers.ContentType?.ToString());
            var loggedErrorBody = PrepareBodyForLog(responseBody);
            if (loggedErrorBody != null)
            {
                logger.BackendErrorResponseBody(url, statusCode, error, loggedErrorBody);
            }

            // Defer to the configured IBackendErrorMapper for 401/403 -> 502 (or whatever
            // policy the consumer registered). This keeps every non-success path consistent.
            // The error type is classified from the ORIGINAL status (see ClassifyBackendStatus).
            var (mappedStatus, mappedMessage) = _errorMapper.MapError(statusCode, error, request);
            return BackendResult<TResponse>.Failure(mappedStatus, mappedMessage, ClassifyBackendStatus(statusCode));
        }

        var (content, readTimedOut) = await ReadBoundedResponseStringAsync(response, request.Timeout, cancellationToken);
        if (readTimedOut)
        {
            return BackendResult<TResponse>.Failure(504, "Request timed out", BackendErrorType.Timeout);
        }

        if (content == null)
        {
            logger.BackendResponseTooLarge(url, statusCode, _responseReadLimit);
            return BackendResult<TResponse>.Failure(InvalidResponseStatus, "Backend response exceeds maximum allowed size", BackendErrorType.InvalidResponse);
        }

        logger.BackendResponseMeta(url, statusCode, content.Length, response.Content.Headers.ContentType?.ToString());
        var loggedBody = PrepareBodyForLog(content);
        if (loggedBody != null)
        {
            logger.BackendResponseBody(url, statusCode, loggedBody);
        }

        if (string.IsNullOrWhiteSpace(content))
        {
            return BackendResult<TResponse>.Success(default!, statusCode);
        }

        var responseContentType = ContentTypes.FromMediaType(response.Content.Headers.ContentType?.MediaType);

        // Identical control flow in Debug and Release: a malformed body always maps to
        // InvalidResponse. (Previously Debug let the exception propagate, so the catch/mapping
        // below was never exercised by the test suite - the one place it most needed to be.)
        try
        {
            var deserialized = contentSerializer.Deserialize(content, typeof(TResponse), responseContentType);
            if (deserialized is null && default(TResponse) is not null)
            {
                // The built-in serializer throws for a null body and a value type (JsonException,
                // or InvalidOperationException for an XML nil root), but a custom
                // IContentSerializer may answer null; the cast below would then throw a
                // NullReferenceException past the filter.
                throw new InvalidOperationException(
                    $"The response body deserialized to null, which '{typeof(TResponse)}' cannot hold.");
            }

            var result = (TResponse)deserialized!;
            return BackendResult<TResponse>.Success(result, statusCode);
        }
        catch (Exception ex) when (ex is JsonException or System.Xml.XmlException or InvalidOperationException or NotSupportedException)
        {
            logger.BackendDeserializationFailed(url, statusCode, content.Length, ex);
            var loggedFailedBody = PrepareBodyForLog(content);
            if (loggedFailedBody != null)
            {
                logger.BackendDeserializationFailedBody(url, statusCode, loggedFailedBody);
            }
            return BackendResult<TResponse>.Failure(InvalidResponseStatus, "Backend returned a response that could not be read", BackendErrorType.InvalidResponse);
        }
    }

    private async Task<BackendObjectResult> DeserializeResponseAsObjectAsync(
        HttpResponseMessage response,
        BackendRequest request,
        Type responseType,
        CancellationToken cancellationToken)
    {
        var url = SanitizeUrl(request.Url);
        var statusCode = (int)response.StatusCode;

        if (!response.IsSuccessStatusCode)
        {
            var error = response.ReasonPhrase ?? "Request failed";
            var responseBody = (await ReadBoundedResponseStringAsync(response, request.Timeout, cancellationToken)).Content ?? string.Empty;
            logger.BackendErrorResponseMeta(url, statusCode, error, responseBody.Length, response.Content.Headers.ContentType?.ToString());
            var loggedErrorBody = PrepareBodyForLog(responseBody);
            if (loggedErrorBody != null)
            {
                logger.BackendErrorResponseBody(url, statusCode, error, loggedErrorBody);
            }

            var (mappedStatus, mappedMessage) = _errorMapper.MapError(statusCode, error, request);
            return BackendObjectResult.Failure(mappedStatus, mappedMessage, ClassifyBackendStatus(statusCode));
        }

        var (content, readTimedOut) = await ReadBoundedResponseStringAsync(response, request.Timeout, cancellationToken);
        if (readTimedOut)
        {
            return BackendObjectResult.Failure(504, "Request timed out", BackendErrorType.Timeout);
        }

        if (content == null)
        {
            logger.BackendResponseTooLarge(url, statusCode, _responseReadLimit);
            return BackendObjectResult.Failure(InvalidResponseStatus, "Backend response exceeds maximum allowed size", BackendErrorType.InvalidResponse);
        }

        logger.BackendResponseMeta(url, statusCode, content.Length, response.Content.Headers.ContentType?.ToString());
        var loggedBody = PrepareBodyForLog(content);
        if (loggedBody != null)
        {
            logger.BackendResponseBody(url, statusCode, loggedBody);
        }

        if (string.IsNullOrWhiteSpace(content))
        {
            return BackendObjectResult.Success(null, statusCode);
        }

        var responseContentType = ContentTypes.FromMediaType(response.Content.Headers.ContentType?.MediaType);

        // Identical control flow in Debug and Release - see DeserializeResponseAsync.
        try
        {
            var result = contentSerializer.Deserialize(content, responseType, responseContentType);
            return BackendObjectResult.Success(result, statusCode);
        }
        catch (Exception ex) when (ex is JsonException or System.Xml.XmlException or InvalidOperationException or NotSupportedException)
        {
            logger.BackendDeserializationFailed(url, statusCode, content.Length, ex);
            var loggedFailedBody = PrepareBodyForLog(content);
            if (loggedFailedBody != null)
            {
                logger.BackendDeserializationFailedBody(url, statusCode, loggedFailedBody);
            }
            return BackendObjectResult.Failure(InvalidResponseStatus, "Backend returned a response that could not be read", BackendErrorType.InvalidResponse);
        }
    }
}

/// <summary>
/// High-performance logging for BackendCaller.
/// </summary>
internal static partial class BackendCallerLogging
{
    [LoggerMessage(EventId = 14000, Level = LogLevel.Debug,
        Message = "Backend call starting: {Method} {Url}")]
    public static partial void BackendCallStarting(this ILogger logger, string method, string url);

    [LoggerMessage(EventId = 14001, Level = LogLevel.Debug,
        Message = "Backend call completed: {Method} {Url} - Status: {StatusCode}")]
    public static partial void BackendCallCompleted(this ILogger logger, string method, string url, int statusCode);

    [LoggerMessage(EventId = 14002, Level = LogLevel.Error,
        Message = "Backend call failed: {Method} {Url}")]
    public static partial void BackendCallFailed(this ILogger logger, string method, string url, Exception ex);

    [LoggerMessage(EventId = 14003, Level = LogLevel.Error,
        Message = "Backend call failed: {Method} {Url} - {Reason}")]
    public static partial void BackendCallFailed(this ILogger logger, string method, string url, string reason);

    [LoggerMessage(EventId = 14004, Level = LogLevel.Error,
        Message = "Backend authentication error: {Method} {Url} - {Reason}")]
    public static partial void BackendAuthError(this ILogger logger, string method, string url, string reason);

    [LoggerMessage(EventId = 14005, Level = LogLevel.Warning,
        Message = "Backend error response: {Url} - {StatusCode} {Reason} - BodySize: {BodySize} bytes, ContentType: {ContentType}")]
    public static partial void BackendErrorResponseMeta(this ILogger logger, string url, int statusCode, string reason, int bodySize, string? contentType);

    [LoggerMessage(EventId = 14015, Level = LogLevel.Trace,
        Message = "Backend error response body: {Url} - {StatusCode} {Reason} - Body: {ResponseBody}")]
    public static partial void BackendErrorResponseBody(this ILogger logger, string url, int statusCode, string reason, string responseBody);

    [LoggerMessage(EventId = 14006, Level = LogLevel.Error,
        Message = "Backend response deserialization failed: {Url} - {StatusCode} - BodySize: {BodySize} bytes")]
    public static partial void BackendDeserializationFailed(this ILogger logger, string url, int statusCode, int bodySize, Exception ex);

    [LoggerMessage(EventId = 14016, Level = LogLevel.Trace,
        Message = "Backend response deserialization failed body: {Url} - {StatusCode} - Body: {ResponseBody}")]
    public static partial void BackendDeserializationFailedBody(this ILogger logger, string url, int statusCode, string responseBody);

    [LoggerMessage(EventId = 14007, Level = LogLevel.Debug,
        Message = "Backend response: {Url} - {StatusCode} - BodySize: {BodySize} bytes, ContentType: {ContentType}")]
    public static partial void BackendResponseMeta(this ILogger logger, string url, int statusCode, int bodySize, string? contentType);

    [LoggerMessage(EventId = 14017, Level = LogLevel.Trace,
        Message = "Backend response body: {Url} - {StatusCode} - Body: {ResponseBody}")]
    public static partial void BackendResponseBody(this ILogger logger, string url, int statusCode, string responseBody);

    [LoggerMessage(EventId = 14008, Level = LogLevel.Warning,
        Message = "GraphQL errors received: {Url} - {ErrorCount} errors: {Errors}")]
    public static partial void GraphQLErrorsReceived(this ILogger logger, string url, int errorCount, string errors);

    [LoggerMessage(EventId = 14009, Level = LogLevel.Debug,
        Message = "Applied backend auth policy: {Policy}")]
    public static partial void AppliedBackendAuthPolicy(this ILogger logger, string policy);

    [LoggerMessage(EventId = 14010, Level = LogLevel.Warning,
        Message = "Backend response rejected: {Url} - {StatusCode} - body exceeds MaxBackendResponseBytes={MaxBytes}")]
    public static partial void BackendResponseTooLarge(this ILogger logger, string url, int statusCode, long maxBytes);

    [LoggerMessage(EventId = 14011, Level = LogLevel.Debug,
        Message = "Backend returned 401; refreshing user token and retrying once: {Method} {Url}")]
    public static partial void BackendRefreshingOn401(this ILogger logger, string method, string url);

    [LoggerMessage(EventId = 14012, Level = LogLevel.Debug,
        Message = "Backend returned 401; minting fresh client-credentials token and retrying once: {Method} {Url}")]
    public static partial void BackendMintingFreshClientCredentialsOn401(this ILogger logger, string method, string url);

    [LoggerMessage(EventId = 14014, Level = LogLevel.Debug,
        Message = "Backend call abandoned: the server rejected the client's request body with {StatusCode}: {Method} {Url}")]
    public static partial void BackendCallAbandonedOnRejectedRequestBody(this ILogger logger, string method, string url, int statusCode);
}
