using System.Net.Http.Json;
using System.Text.Json;

using b17s.Porta.Auth.Discovery;
using b17s.Porta.Configuration;
using b17s.Porta.Extensions;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Auth.Tokens;

/// <summary>
/// Provides token refresh functionality for maintaining authentication state.
/// Supports both provider-agnostic usage (with explicit options) and OIDC-configured usage.
/// </summary>
internal sealed class TokenRefreshService(
    IHttpClientFactory httpClientFactory,
    IDiscoveryService discoveryService,
    IOptions<SessionAuthenticationConfiguration> configOptions,
    IOptionsMonitor<PortaCoreOptions> coreOptionsMonitor,
    ILogger<TokenRefreshService> logger) : ITokenRefreshService
{
    /// <summary>Marks a request the token client's retry strategy must not repeat.</summary>
    internal static readonly HttpRequestOptionsKey<bool> NoRetryOption = new("Porta.NoRetry");

    private readonly SessionAuthenticationConfiguration config = configOptions.Value;

    /// <summary>
    /// Refreshes an access token using explicit provider-agnostic options.
    /// Use this method when you want to avoid OIDC-specific configuration coupling.
    /// </summary>
    public async Task<RefreshTokenResult> RefreshAsync(string refreshToken, TokenRefreshOptions options, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(refreshToken))
        {
            logger.RefreshTokenMissing();
            return RefreshTokenResult.Transient();
        }

        if (string.IsNullOrEmpty(options.TokenEndpoint))
        {
            logger.TokenEndpointNotConfigured();
            return RefreshTokenResult.Transient();
        }

        try
        {
            var httpClient = httpClientFactory.CreateClient(PortaHttpClients.Token);

            var payload = new Dictionary<string, string>
            {
                { "grant_type", "refresh_token" },
                { "refresh_token", refreshToken },
                { "client_id", options.ClientId },
                { "client_secret", options.ClientSecret }
            };

            if (!string.IsNullOrEmpty(options.Scope))
            {
                payload.Add("scope", options.Scope);
            }

            var request = new HttpRequestMessage(HttpMethod.Post, options.TokenEndpoint)
            {
                Content = new FormUrlEncodedContent(payload)
            };

            // A refresh grant is not idempotent where the IdP rotates refresh tokens: if the first
            // attempt reached the IdP and only its response was lost, a retry presents a token that
            // is already consumed - invalid_grant, and with reuse detection the whole token family
            // is revoked and the user signed out. Send it exactly once.
            request.Options.Set(NoRetryOption, true);

            var response = await httpClient.SendAsync(request, cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                // Classify the OAuth2 error code first so a revoked/expired refresh token
                // (invalid_grant) is reported as a dead session rather than collapsed to a
                // transient failure - otherwise the caller would keep serving the stale
                // access token until it too expires.
                var errorCode = await ReadErrorCodeAsync(response, cancellationToken);

                // The body is gated behind LogIdpErrorBodies - verbose IdPs echo the submitted
                // refresh token / client secret back inside error JSON, and we must not let
                // that hit log sinks by default.
                var errorContent = await IdpErrorBodyReader.ReadSafeAsync(response, coreOptionsMonitor.CurrentValue, cancellationToken);
                logger.RefreshFailed((int)response.StatusCode, errorContent);

                if (string.Equals(errorCode, "invalid_scope", StringComparison.Ordinal))
                {
                    // Still transient, as before: whether this session can ever refresh again
                    // depends on the IdP, and ending it here would sign users out on an IdP that
                    // rejects the scope for some other reason. But it is no blip - every refresh
                    // of the session fails the same way - so it is said once per refresh, clearly.
                    logger.RefreshScopeRejected(options.Scope ?? string.Empty);
                }

                return string.Equals(errorCode, "invalid_grant", StringComparison.Ordinal)
                    ? RefreshTokenResult.InvalidGrant()
                    : RefreshTokenResult.Transient();
            }

            var result = await response.Content.ReadFromJsonAsync<TokenExchangeResponse>(cancellationToken);
            // A 200 without an access token is not a refresh: a gateway or WAF answering in the
            // IdP's place, or a non-conforming error body. Accepting it would write an empty
            // token into the ticket, and the session would stay signed in but tokenless.
            if (result == null || string.IsNullOrEmpty(result.AccessToken))
            {
                logger.RefreshResponseInvalid();
                return RefreshTokenResult.Transient();
            }

            logger.RefreshSucceeded(result.ExpiresIn);
            return RefreshTokenResult.Success(result);
        }
        catch (Exception ex) when (!ex.IsCanceledBy(cancellationToken))
        {
            logger.RefreshError(ex);
            return RefreshTokenResult.Transient();
        }
    }

    /// <summary>
    /// Reads the OAuth2 <c>error</c> code of a token-endpoint error response (RFC 6749 §5.2), or
    /// <see langword="null"/>. <c>invalid_grant</c> means the refresh token itself is no longer
    /// valid - revoked, expired, or rotated out - so retrying cannot help and the session is
    /// dead. Everything else (5xx, other error codes, an unparseable body) is treated as
    /// transient. Only the non-secret <c>error</c> field is inspected; the rest of the body is
    /// never read into logs (that path stays gated behind LogIdpErrorBodies).
    /// </summary>
    private static async Task<string?> ReadErrorCodeAsync(
        HttpResponseMessage response, CancellationToken cancellationToken)
    {
        try
        {
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            if (string.IsNullOrWhiteSpace(body))
            {
                return null;
            }

            using var document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("error", out var error)
                && error.ValueKind == JsonValueKind.String)
            {
                return error.GetString();
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or HttpRequestException or IOException)
        {
            // Non-JSON or unreadable body: we cannot prove the grant is dead, so fail "transient"
            // (serve the current token / retry) rather than forcing a sign-out on a parse hiccup.
        }

        return null;
    }

    /// <summary>
    /// Refreshes an access token using the injected OIDC configuration.
    /// This overload uses OIDC discovery to find the token endpoint.
    /// </summary>
    public Task<RefreshTokenResult> RefreshAsync(string refreshToken, CancellationToken cancellationToken = default)
        => RefreshWithScopeAsync(refreshToken, scope: null, cancellationToken);

    /// <inheritdoc/>
    public async Task<RefreshTokenResult> RefreshWithScopeAsync(string refreshToken, string? scope, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(refreshToken))
        {
            logger.RefreshTokenMissing();
            return RefreshTokenResult.Transient();
        }

        // Validate configuration
        if (string.IsNullOrEmpty(config.Authority) ||
            string.IsNullOrEmpty(config.ClientId) ||
            string.IsNullOrEmpty(config.ClientSecret))
        {
            logger.RefreshConfigurationMissing();
            return RefreshTokenResult.Transient();
        }

        // Get token endpoint from discovery
        var oidcConfig = await discoveryService.GetConfigurationAsync(config.Authority, cancellationToken);
        if (oidcConfig == null || string.IsNullOrEmpty(oidcConfig.TokenEndpoint))
        {
            logger.TokenEndpointNotFound(config.Authority);
            return RefreshTokenResult.Transient();
        }

        // Delegate to the provider-agnostic method
        var options = new TokenRefreshOptions
        {
            TokenEndpoint = oidcConfig.TokenEndpoint,
            ClientId = config.ClientId,
            ClientSecret = config.ClientSecret,
            Scope = string.IsNullOrEmpty(scope) ? config.Scope : scope
        };

        return await RefreshAsync(refreshToken, options, cancellationToken);
    }
}

/// <summary>
/// High-performance logging for TokenRefreshService.
/// </summary>
internal static partial class TokenRefreshServiceLogging
{
    [LoggerMessage(EventId = 14100, Level = LogLevel.Warning,
        Message = "Token refresh skipped: refresh token is missing")]
    public static partial void RefreshTokenMissing(this ILogger logger);

    [LoggerMessage(EventId = 14101, Level = LogLevel.Error,
        Message = "Token refresh failed: Authority, ClientId, or ClientSecret not configured")]
    public static partial void RefreshConfigurationMissing(this ILogger logger);

    [LoggerMessage(EventId = 14102, Level = LogLevel.Error,
        Message = "Token refresh failed: token endpoint not found for authority {Authority}")]
    public static partial void TokenEndpointNotFound(this ILogger logger, string authority);

    [LoggerMessage(EventId = 14103, Level = LogLevel.Warning,
        Message = "Token refresh failed: Status {StatusCode}, Error: {ErrorContent}")]
    public static partial void RefreshFailed(this ILogger logger, int statusCode, string errorContent);

    [LoggerMessage(EventId = 14104, Level = LogLevel.Warning,
        Message = "Token refresh failed: response deserialization returned null")]
    public static partial void RefreshResponseInvalid(this ILogger logger);

    [LoggerMessage(EventId = 14105, Level = LogLevel.Information,
        Message = "Token refresh successful, expires in {ExpiresIn}s")]
    public static partial void RefreshSucceeded(this ILogger logger, int expiresIn);

    [LoggerMessage(EventId = 14106, Level = LogLevel.Error,
        Message = "Token refresh error")]
    public static partial void RefreshError(this ILogger logger, Exception ex);

    [LoggerMessage(EventId = 14107, Level = LogLevel.Error,
        Message = "Token refresh failed: token endpoint not configured in options")]
    public static partial void TokenEndpointNotConfigured(this ILogger logger);

    [LoggerMessage(EventId = 14108, Level = LogLevel.Warning,
        Message = "Token refresh rejected with invalid_scope for the requested scope '{Scope}'. A refresh may not ask " +
                  "for more than was granted with the refresh token (RFC 6749 §6). Session refreshes request the scope " +
                  "the user signed in with; the configured scope is only used for sessions that did not record one. " +
                  "Handled as a transient failure; every refresh of this token fails the same way, so the session keeps " +
                  "its current access token until the user signs in again")]
    public static partial void RefreshScopeRejected(this ILogger logger, string scope);
}
