using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

using b17s.Porta.Auth.Sessions;
using b17s.Porta.Configuration;
using b17s.Porta.Telemetry;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Auth.Tokens;

/// <summary>
/// Provides API-specific token management with caching and refresh capabilities.
/// Token storage is handled by ITokenStorage which should be backed by distributed storage (e.g., Redis-backed session) for HA.
/// Supports both provider-agnostic usage (with explicit options) and OIDC-configured usage.
/// </summary>
internal sealed class ApiTokenService(
    ITokenExchangeService tokenExchangeService,
    ITokenRefreshService tokenRefreshService,
    ITokenStorage tokenStorage,
    IOptions<SessionAuthenticationConfiguration> sessionAuthenticationConfigOptions,
    IOptions<PortaCoreOptions> coreOptions,
    ILogger<ApiTokenService> logger,
    TimeProvider? timeProvider = null,
    PortaMetrics? metrics = null) : IApiTokenService, IDisposable
{
    private readonly SessionAuthenticationConfiguration sessionAuthenticationConfig = sessionAuthenticationConfigOptions.Value;
    private readonly TimeSpan _refreshSkew = coreOptions.Value.TokenRefreshSkew;
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;

    // Serializes access to the api-token cache. This service is scoped, so one gate per request is
    // shared by every consumer in that request (token-exchange handler, refresh service). The cache
    // lives in HttpContext.Session, which is not thread-safe, and a cache write is a read-modify-write
    // of a single session entry - without this, parallel TokenExchange aggregation legs would race and
    // lose each other's tokens. SemaphoreSlim because the guarded section is async (Lock cannot be held
    // across await).
    private readonly SemaphoreSlim _cacheGate = new(1, 1);

    /// <summary>
    /// Gets or creates an API-specific token using the injected session configuration.
    /// </summary>
    public Task<string?> GetApiTokenAsync(HttpContext context, ApiConfiguration apiConfig, string? accessToken, CancellationToken cancellationToken = default)
    {
        var cacheOptions = new ApiTokenCacheOptions
        {
            CacheKey = sessionAuthenticationConfig.SessionKeys.GetApiAccessTokenKey()
        };
        return GetApiTokenAsync(context, apiConfig, accessToken, cacheOptions, cancellationToken);
    }

    /// <summary>
    /// Gets or creates an API-specific token with explicit cache options.
    /// Use this method when you want to avoid coupling to SessionAuthenticationConfiguration.
    /// </summary>
    public async Task<string?> GetApiTokenAsync(HttpContext context, ApiConfiguration apiConfig, string? accessToken, ApiTokenCacheOptions cacheOptions, CancellationToken cancellationToken = default)
    {
        using var activity = PortaActivitySource.Source.StartActivity(PortaActivitySource.Activities.TokenExchange);
        activity?.SetTag("api.path", apiConfig.ApiPath);
        activity?.SetTag("api.scopes", apiConfig.ApiScopes);

        logger.ApiTokenRequested(apiConfig.ApiPath, apiConfig.ApiScopes);

        if (string.IsNullOrEmpty(accessToken))
        {
            logger.AccessTokenNullForApi(apiConfig.ApiPath);
            // Fail closed - returning "" would cause the caller to forward
            // "Authorization: Bearer " and be silently treated as anonymous downstream.
            return null;
        }

        var cachedToken = await GetCachedApiTokenAsync(context, apiConfig, accessToken, cacheOptions.CacheKey, cancellationToken);

        if (cachedToken != null)
        {
            if (cachedToken.IsExpiredWithSkew(_refreshSkew, _timeProvider) && !string.IsNullOrEmpty(cachedToken.RefreshToken))
            {
                logger.ApiTokenExpired(apiConfig.ApiPath);
                logger.ApiTokenRefreshing(apiConfig.ApiPath, apiConfig.ApiScopes);

                var refreshOptions = BuildRefreshOptions(apiConfig);
                if (refreshOptions == null)
                {
                    logger.ApiTokenRefreshReturnedNull(apiConfig.ApiPath);
                    await RemoveCachedApiTokenAsync(context, apiConfig, accessToken, cacheOptions.CacheKey, cancellationToken);
                }
                else
                {
                    var refreshResult = await tokenRefreshService.RefreshAsync(cachedToken.RefreshToken, refreshOptions, cancellationToken);
                    var refreshResponse = refreshResult.Response;
                    if (refreshResponse != null)
                    {
                        var refreshedToken = ToCacheEntry(refreshResponse, fallbackRefreshToken: cachedToken.RefreshToken);

                        await SetCachedApiTokenAsync(context, apiConfig, accessToken, refreshedToken, cacheOptions.CacheKey, cancellationToken);

                        logger.ApiTokenRefreshed(apiConfig.ApiPath);
                        metrics?.RecordTokenRefresh(success: true, reason: "api_token");
                        return refreshedToken.AccessToken;
                    }

                    logger.ApiTokenRefreshReturnedNull(apiConfig.ApiPath);
                    metrics?.RecordTokenRefresh(success: false, reason: "api_token");
                    await RemoveCachedApiTokenAsync(context, apiConfig, accessToken, cacheOptions.CacheKey, cancellationToken);
                    // Fall through to perform new token exchange
                }
            }
            else if (!cachedToken.IsExpiredWithSkew(_refreshSkew, _timeProvider))
            {
                var remainingTtl = (cachedToken.ExpiresAt - _timeProvider.GetUtcNow()).TotalSeconds;
                logger.ApiTokenCacheHit(apiConfig.ApiPath, remainingTtl);
                activity?.SetTag("cache.hit", true);
                return cachedToken.AccessToken;
            }
        }
        else
        {
            logger.ApiTokenCacheMiss(apiConfig.ApiPath);
            activity?.SetTag("cache.hit", false);
        }

        logger.ApiTokenExchangeStarted(apiConfig.ApiPath, apiConfig.ApiScopes);

        var exchangeResult = await tokenExchangeService.ExchangeAsync(accessToken, apiConfig, cancellationToken);
        if (exchangeResult.IsSuccess && exchangeResult.Response != null)
        {
            exchangeResult.Response.IssuedAt = _timeProvider.GetUtcNow();

            await SetCachedApiTokenAsync(context, apiConfig, accessToken, ToCacheEntry(exchangeResult.Response), cacheOptions.CacheKey, cancellationToken);

            logger.ApiTokenExchangeCompleted(apiConfig.ApiPath, exchangeResult.Response.ExpiresIn);
            return exchangeResult.Response.AccessToken;
        }

        logger.ApiTokenExchangeFailedWithError(apiConfig.ApiPath, exchangeResult.Error ?? "Unknown error");
        return null;
    }

    /// <summary>
    /// Invalidates cached API tokens using the injected session configuration.
    /// </summary>
    public Task InvalidateApiTokensAsync(HttpContext context, CancellationToken cancellationToken = default)
    {
        var cacheOptions = new ApiTokenCacheOptions
        {
            CacheKey = sessionAuthenticationConfig.SessionKeys.GetApiAccessTokenKey()
        };
        return InvalidateApiTokensAsync(context, cacheOptions, cancellationToken);
    }

    /// <summary>
    /// Invalidates cached API tokens with explicit cache options.
    /// Use this method when you want to avoid coupling to SessionAuthenticationConfiguration.
    /// </summary>
    public async Task InvalidateApiTokensAsync(HttpContext context, ApiTokenCacheOptions cacheOptions, CancellationToken cancellationToken = default)
    {
        await _cacheGate.WaitAsync(cancellationToken);
        try
        {
            await tokenStorage.RemoveObjectAsync(context, cacheOptions.CacheKey);
        }
        finally
        {
            _cacheGate.Release();
        }
        logger.ApiTokensInvalidated();
    }

    /// <summary>
    /// What is kept of a token response. The expiry is fixed here, counted from this host's
    /// clock at the moment the response arrived - never from anything the response says about
    /// when it was issued - and a response without <c>expires_in</c> gets the default lifetime:
    /// with none, the entry would be expired as soon as it is written, and every backend call
    /// would cost a token exchange and a session write.
    /// </summary>
    private CachedApiToken ToCacheEntry(TokenExchangeResponse response, string? fallbackRefreshToken = null) => new()
    {
        AccessToken = response.AccessToken,
        RefreshToken = string.IsNullOrEmpty(response.RefreshToken)
            ? fallbackRefreshToken ?? string.Empty
            : response.RefreshToken,
        ExpiresAt = _timeProvider.GetUtcNow().AddSeconds(TokenExpiry.LifetimeSeconds(response.ExpiresIn)),
    };

    private async Task<CachedApiToken?> GetCachedApiTokenAsync(HttpContext context, ApiConfiguration apiConfig, string accessToken, string cacheKey, CancellationToken cancellationToken = default)
    {
        await _cacheGate.WaitAsync(cancellationToken);
        Dictionary<string, CachedApiToken>? cache;
        try
        {
            cache = await tokenStorage.GetObjectAsync<Dictionary<string, CachedApiToken>>(context, cacheKey);
        }
        finally
        {
            _cacheGate.Release();
        }

        return cache != null && cache.TryGetValue(EntryKey(accessToken, apiConfig), out var value) ? value : null;
    }

    private async Task RemoveCachedApiTokenAsync(HttpContext context, ApiConfiguration apiConfig, string accessToken, string cacheKey, CancellationToken cancellationToken = default)
    {
        // Drop only the failed ApiPath's entry - a single API's refresh failure must not
        // discard every other API's still-valid token in the per-session dictionary.
        await _cacheGate.WaitAsync(cancellationToken);
        try
        {
            var cache = await tokenStorage.GetObjectAsync<Dictionary<string, CachedApiToken>>(context, cacheKey);
            if (cache != null && cache.Remove(EntryKey(accessToken, apiConfig)))
            {
                await tokenStorage.SetObjectAsync(context, cacheKey, cache);
            }
        }
        finally
        {
            _cacheGate.Release();
        }
    }

    private async Task SetCachedApiTokenAsync(HttpContext context, ApiConfiguration apiConfig, string accessToken, CachedApiToken response, string cacheKey, CancellationToken cancellationToken = default)
    {
        // Read-merge-write under the gate so concurrent legs don't clobber each other's audiences:
        // re-reading the latest dict inside the critical section is what makes the merge atomic.
        await _cacheGate.WaitAsync(cancellationToken);
        try
        {
            var cache = await tokenStorage.GetObjectAsync<Dictionary<string, CachedApiToken>>(context, cacheKey)
                ?? [];
            // Entries exchanged from any other subject token belong to an earlier login in this
            // browser session (or a pre-refresh token) and can never be served again.
            var prefix = SubjectFingerprint(accessToken) + EntryKeySeparator;
            foreach (var stale in cache.Keys.Where(k => !k.StartsWith(prefix, StringComparison.Ordinal)).ToList())
            {
                cache.Remove(stale);
            }

            cache[EntryKey(accessToken, apiConfig)] = response;
            await tokenStorage.SetObjectAsync(context, cacheKey, cache);
        }
        finally
        {
            _cacheGate.Release();
        }
    }

    private const char EntryKeySeparator = '|';

    // The cache lives in the ASP.NET session, whose cookie is independent of the auth cookie and
    // survives logout. Keying every entry by the subject token it was exchanged from binds it to
    // that login: a different user - or the same user after a re-login or refresh - never sees it.
    internal static string EntryKey(string accessToken, ApiConfiguration apiConfig)
        => SubjectFingerprint(accessToken) + EntryKeySeparator + CacheIdentity(apiConfig);

    // What an exchanged token is good for: the audience and scopes it was requested with, at a
    // given token endpoint - not the URL of the call that happened to trigger the exchange.
    // Keyed by URL, every distinct path or query string (/orders/1, /orders/2, ...) cost its own
    // round trip to the IdP and its own entry in the session. The path is only the fallback for
    // callers that configure no audience.
    private static string CacheIdentity(ApiConfiguration apiConfig)
        => string.IsNullOrEmpty(apiConfig.ApiAudience)
            ? "path:" + apiConfig.ApiPath
            : $"aud:{apiConfig.ApiAudience}|scope:{apiConfig.ApiScopes}|at:{apiConfig.TokenEndpoint}";

    private static string SubjectFingerprint(string accessToken)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(accessToken)), 0, 16);

    /// <summary>
    /// Disposes the internal semaphore that serializes access to the per-request API-token cache.
    /// </summary>
    public void Dispose() => _cacheGate.Dispose();

    private static TokenRefreshOptions? BuildRefreshOptions(ApiConfiguration apiConfig)
    {
        if (string.IsNullOrEmpty(apiConfig.TokenEndpoint) ||
            string.IsNullOrEmpty(apiConfig.ClientId) ||
            string.IsNullOrEmpty(apiConfig.ClientSecret))
        {
            return null;
        }

        return new TokenRefreshOptions
        {
            TokenEndpoint = apiConfig.TokenEndpoint,
            ClientId = apiConfig.ClientId,
            ClientSecret = apiConfig.ClientSecret,
            Scope = string.IsNullOrEmpty(apiConfig.ApiScopes) ? null : apiConfig.ApiScopes,
        };
    }
}

/// <summary>
/// An exchanged API token as <see cref="ApiTokenService"/> keeps it in the session. A type of its
/// own rather than <see cref="TokenExchangeResponse"/>: that one is read straight off
/// token-endpoint responses, so a field stored with the cache entry would be a field an IdP
/// response can set.
/// </summary>
internal sealed class CachedApiToken
{
    [JsonPropertyName("access_token")]
    public string AccessToken { get; set; } = string.Empty;

    [JsonPropertyName("refresh_token")]
    public string RefreshToken { get; set; } = string.Empty;

    /// <summary>
    /// When the access token expires. An entry that states none - one written by an earlier
    /// version - reads as expired and is replaced.
    /// </summary>
    [JsonPropertyName("expires_at")]
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Whether the token is expired, or will be within <paramref name="skew"/>.</summary>
    public bool IsExpiredWithSkew(TimeSpan skew, TimeProvider timeProvider)
        => timeProvider.GetUtcNow().Add(skew) >= ExpiresAt;
}

/// <summary>
/// High-performance logging for ApiTokenService using compile-time source generators.
/// </summary>
internal static partial class ApiTokenServiceLogging
{
    [LoggerMessage(
        EventId = 11000,
        Level = LogLevel.Debug,
        Message = "Getting API token for API path: {ApiPath}, scopes: {ApiScopes}")]
    public static partial void ApiTokenRequested(
        this ILogger logger,
        string apiPath,
        string? apiScopes);

    [LoggerMessage(
        EventId = 11001,
        Level = LogLevel.Warning,
        Message = "Access token is null or empty for API: {ApiPath}")]
    public static partial void AccessTokenNullForApi(
        this ILogger logger,
        string apiPath);

    [LoggerMessage(
        EventId = 11002,
        Level = LogLevel.Debug,
        Message = "API token cache hit for: {ApiPath}, remaining TTL: {RemainingTtlSeconds}s")]
    public static partial void ApiTokenCacheHit(
        this ILogger logger,
        string apiPath,
        double remainingTtlSeconds);

    [LoggerMessage(
        EventId = 11003,
        Level = LogLevel.Debug,
        Message = "API token cache miss for: {ApiPath}")]
    public static partial void ApiTokenCacheMiss(
        this ILogger logger,
        string apiPath);

    [LoggerMessage(
        EventId = 11004,
        Level = LogLevel.Debug,
        Message = "API token expired for: {ApiPath}, attempting refresh")]
    public static partial void ApiTokenExpired(
        this ILogger logger,
        string apiPath);

    [LoggerMessage(
        EventId = 11005,
        Level = LogLevel.Debug,
        Message = "Refreshing expired API token for API: {ApiPath}, scopes: {ApiScopes}")]
    public static partial void ApiTokenRefreshing(
        this ILogger logger,
        string apiPath,
        string? apiScopes);

    [LoggerMessage(
        EventId = 11006,
        Level = LogLevel.Debug,
        Message = "Successfully refreshed API token for: {ApiPath}")]
    public static partial void ApiTokenRefreshed(
        this ILogger logger,
        string apiPath);

    [LoggerMessage(
        EventId = 11007,
        Level = LogLevel.Warning,
        Message = "Token refresh returned null for API: {ApiPath}, invalidating cache and performing new token exchange")]
    public static partial void ApiTokenRefreshReturnedNull(
        this ILogger logger,
        string apiPath);

    [LoggerMessage(
        EventId = 11009,
        Level = LogLevel.Debug,
        Message = "Performing token exchange for API: {ApiPath}, scopes: {ApiScopes}")]
    public static partial void ApiTokenExchangeStarted(
        this ILogger logger,
        string apiPath,
        string? apiScopes);

    [LoggerMessage(
        EventId = 11010,
        Level = LogLevel.Debug,
        Message = "Successfully obtained API token for: {ApiPath}, expires in: {ExpiresIn}s")]
    public static partial void ApiTokenExchangeCompleted(
        this ILogger logger,
        string apiPath,
        int expiresIn);

    [LoggerMessage(
        EventId = 11013,
        Level = LogLevel.Error,
        Message = "Failed to obtain API token for: {ApiPath}. Error: {Error}. Returning null (fail-closed); the request will not be forwarded with a token")]
    public static partial void ApiTokenExchangeFailedWithError(
        this ILogger logger,
        string apiPath,
        string error);

    [LoggerMessage(
        EventId = 11012,
        Level = LogLevel.Debug,
        Message = "Invalidated API tokens from storage")]
    public static partial void ApiTokensInvalidated(
        this ILogger logger);
}
