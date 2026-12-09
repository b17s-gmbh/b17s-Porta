using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using b17s.Porta.Services;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Auth.Tokens;

/// <summary>
/// Shared reference-token (opaque token) validation core: header extraction, introspection via
/// <see cref="IReferenceTokenService"/>, audience/issuer binding, and the positive/negative
/// distributed cache. Both <see cref="b17s.Porta.Auth.Providers.ReferenceTokenAuthProvider"/> (which
/// resolves the backend <c>AuthContext</c>) and the <c>PortaReferenceToken</c> authentication scheme
/// handler (which populates <see cref="HttpContext.User"/>) delegate here so there is exactly one
/// implementation of the security-critical introspection/binding logic.
/// </summary>
/// <remarks>
/// <see cref="AuthenticateAsync"/> memoizes its verdict in <see cref="HttpContext.Items"/> for the
/// duration of the request, so when both the scheme handler and the provider run on the same request
/// the token is introspected (or cache-read) only once. Cross-request validation still flows through
/// the distributed cache, where binding is re-checked on every hit against the current options.
/// </remarks>
internal sealed class ReferenceTokenAuthenticator(
    IReferenceTokenService referenceTokenService,
    IDistributedCache cache,
    ILogger<ReferenceTokenAuthenticator> logger,
    IOptionsMonitor<ReferenceTokenAuthOptions> optionsMonitor,
    TimeProvider? timeProvider = null)
{
    // Read CurrentValue per request so that appsettings.json reloads (rotating ClientSecret, adding a
    // ValidAudience) take effect without a process restart.
    private ReferenceTokenAuthOptions Options => optionsMonitor.CurrentValue;
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;

    // Per-request memo key. One inbound token per request, so a single slot suffices; the stored
    // token is compared defensively in case a consumer mutates the header mid-pipeline.
    private static readonly object MemoKey = new();

    private sealed record Memo(string Token, ReferenceTokenIntrospectionResult? Result);

    /// <summary>
    /// Extracts the opaque token from the configured header, stripping the configured prefix.
    /// RFC 7235 auth scheme names are case-insensitive, so the prefix is matched ordinally but
    /// ignoring case. Returns <see langword="false"/> when no usable token is present.
    /// </summary>
    public bool TryExtractToken(HttpRequest request, out string token)
    {
        token = string.Empty;
        var options = Options;
        var authHeader = request.Headers[options.TokenHeaderName].FirstOrDefault();
        if (string.IsNullOrEmpty(authHeader)
            || !authHeader.StartsWith(options.TokenPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        token = authHeader[options.TokenPrefix.Length..].Trim();
        return !string.IsNullOrEmpty(token);
    }

    /// <summary>
    /// Resolves the introspection verdict for <paramref name="token"/>, returning the active,
    /// binding-validated result or <see langword="null"/> when the token is inactive, fails binding,
    /// or introspection is unavailable. Memoized per request.
    /// </summary>
    public async Task<ReferenceTokenIntrospectionResult?> AuthenticateAsync(
        HttpContext context, string token, CancellationToken cancellationToken = default)
    {
        if (context.Items.TryGetValue(MemoKey, out var raw) && raw is Memo memo && memo.Token == token)
        {
            return memo.Result;
        }

        var result = await AuthenticateCoreAsync(token, cancellationToken);
        context.Items[MemoKey] = new Memo(token, result);
        return result;
    }

    /// <summary>Evicts the cached introspection verdict for the request's token (logout).</summary>
    public async Task InvalidateAsync(HttpContext context, CancellationToken cancellationToken = default)
    {
        if (TryExtractToken(context.Request, out var token))
        {
            await cache.RemoveAsync(BuildIntrospectionCacheKey(token, Options.Authority), cancellationToken);
        }
    }

    private async Task<ReferenceTokenIntrospectionResult?> AuthenticateCoreAsync(
        string token, CancellationToken cancellationToken)
    {
        var options = Options;

        // Check cache first. The cache stores the raw introspection response (the AS's active/claims
        // verdict), which is stable for the token's lifetime; binding (audience/issuer/client_id) is
        // re-validated against the CurrentValue options on every hit so that tightening
        // ValidAudiences/ValidClientIds/ValidIssuers or the validation flags takes effect immediately
        // rather than waiting for the entry to expire. Negative entries short-circuit to prevent
        // unbounded introspection traffic for revoked / unknown tokens.
        var cacheKey = BuildIntrospectionCacheKey(token, options.Authority);
        // The cache is an optimisation. If it is unavailable the token is still introspected, so
        // a cache outage costs latency instead of failing every reference-token request.
        byte[]? cachedData = null;
        try
        {
            cachedData = await cache.GetAsync(cacheKey, cancellationToken);
        }
        catch (Exception ex) when (!ex.IsCanceledBy(cancellationToken))
        {
            logger.IntrospectionCacheUnavailable(ex);
        }

        if (cachedData is { Length: > 0 })
        {
            ReferenceTokenIntrospectionResult? cachedResult;
            try
            {
                cachedResult = JsonSerializer.Deserialize<ReferenceTokenIntrospectionResult>(cachedData);
            }
            catch (JsonException ex)
            {
                // Corrupt entry (old shape, partial write, attacker-injected). Evict and treat as a
                // cache miss - without this catch, every request for the same token rethrows
                // JsonException and breaks all logins until the entry expires.
                logger.CorruptIntrospectionCacheEntry(ex);
                cachedResult = null;
                try
                {
                    await cache.RemoveAsync(cacheKey, cancellationToken);
                }
                catch (Exception removeEx) when (!removeEx.IsCanceledBy(cancellationToken))
                {
                    logger.IntrospectionCacheUnavailable(removeEx);
                }
            }

            if (cachedResult?.IsActive == true)
            {
                // The entry can outlive the token it describes (minimum cache duration, clock
                // differences between replicas), so the verdict is only as good as its expiry.
                if (cachedResult.ExpiresAt is { } expiresAt && expiresAt <= _timeProvider.GetUtcNow())
                {
                    return null;
                }

                // A cached active verdict does not grant a free pass past audience/issuer/client_id
                // checks that may have been tightened since the entry was written.
                return ValidateBinding(cachedResult, options) ? cachedResult : null;
            }

            if (cachedResult is not null)
            {
                return null; // negative cache hit
            }
        }

        try
        {
            var introspectionResult = await referenceTokenService.IntrospectTokenAsync(token, cancellationToken);

            if (introspectionResult is null)
            {
                // Introspection produced no verdict (IdP error after retries, missing endpoint,
                // oversized response). Fail closed, but do NOT negative-cache: caching this as
                // "inactive" would keep rejecting a valid token for NegativeCacheDuration during an
                // IdP outage. The next request retries against the IdP instead.
                logger.IntrospectionUnavailable();
                return null;
            }

            if (!introspectionResult.IsActive)
            {
                logger.TokenNotActive();
                await CacheNegativeResultAsync(cacheKey, options, cancellationToken);
                return null;
            }

            if (!ValidateBinding(introspectionResult, options))
            {
                await CacheNegativeResultAsync(cacheKey, options, cancellationToken);
                return null;
            }

            // A failed write must not turn a verdict the IdP just confirmed into a rejection.
            var cacheDuration = CalculateCacheDuration(introspectionResult, options);
            if (cacheDuration > TimeSpan.Zero)
            {
                try
                {
                    await cache.SetAsync(cacheKey, JsonSerializer.SerializeToUtf8Bytes(introspectionResult),
                        new DistributedCacheEntryOptions
                        {
                            AbsoluteExpirationRelativeToNow = cacheDuration
                        }, cancellationToken);
                }
                catch (Exception ex) when (!ex.IsCanceledBy(cancellationToken))
                {
                    logger.IntrospectionCacheUnavailable(ex);
                }
            }

            return introspectionResult;
        }
        catch (Exception ex) when (!ex.IsCanceledBy(cancellationToken))
        {
            logger.IntrospectionError(ex);
            return null;
        }
    }

    /// <summary>
    /// Verifies that the introspection response is bound to this BFF - that the token's
    /// <c>aud</c>/<c>client_id</c> appears in the configured allow-lists, and that <c>iss</c>
    /// matches the configured authority/issuers. RFC 7662 <c>active=true</c> only states that
    /// the AS recognizes the token as live; without these checks any active token from the
    /// same authority for any other relying party would be accepted (audience confusion).
    /// </summary>
    private bool ValidateBinding(ReferenceTokenIntrospectionResult result, ReferenceTokenAuthOptions options)
    {
        if (options.ValidateAudience)
        {
            var audClaim = result.Claims.GetValueOrDefault("aud");
            var clientIdClaim = result.Claims.GetValueOrDefault("client_id");

            var audMatches = !string.IsNullOrEmpty(audClaim)
                && options.ValidAudiences.Count > 0
                && AudienceContainsAny(audClaim, options.ValidAudiences, logger);

            var clientIdMatches = !string.IsNullOrEmpty(clientIdClaim)
                && options.ValidClientIds.Count > 0
                && options.ValidClientIds.Contains(clientIdClaim, StringComparer.Ordinal);

            if (!audMatches && !clientIdMatches)
            {
                logger.AudienceMismatch(audClaim ?? string.Empty, clientIdClaim ?? string.Empty);
                return false;
            }
        }

        if (options.ValidateIssuer)
        {
            var issClaim = result.Claims.GetValueOrDefault("iss");
            if (string.IsNullOrEmpty(issClaim))
            {
                logger.IssuerMissing();
                return false;
            }

            IEnumerable<string> allowed = options.ValidIssuers.Count > 0
                ? options.ValidIssuers
                : string.IsNullOrEmpty(options.Authority)
                    ? Array.Empty<string>()
                    : [options.Authority];

            // Ordinal byte-for-byte match per RFC 7519. Authority is opaque: a trailing-slash
            // mismatch between configured value and IdP-emitted iss is a configuration bug we
            // surface here rather than paper over, because IdPs vary on which form they emit.
            if (!allowed.Contains(issClaim, StringComparer.Ordinal))
            {
                logger.IssuerMismatch(issClaim);
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// The introspection <c>aud</c> claim is rendered into the result dictionary either as a bare
    /// string (single audience) or as a JSON array (multiple audiences) by
    /// <see cref="b17s.Porta.Services.ReferenceTokenService"/>. RFC 7662 / RFC 7519 permit both forms
    /// on the wire; the producer normalises to one of these two encodings so this validator can
    /// decode unambiguously.
    /// </summary>
    private static bool AudienceContainsAny(string audClaim, IList<string> expected, ILogger logger)
    {
        if (string.IsNullOrEmpty(audClaim))
        {
            return false;
        }

        // Fast path: most bare-string audiences ("api://orders") aren't valid JSON, so skip the
        // parser. Only attempt JSON if it begins with '[' or '"' - the only two shapes the producer
        // ever emits for the multi-form encoding.
        var first = audClaim[0];
        if (first == '[' || first == '"')
        {
            try
            {
                using var doc = JsonDocument.Parse(audClaim);
                switch (doc.RootElement.ValueKind)
                {
                    case JsonValueKind.Array:
                        foreach (var element in doc.RootElement.EnumerateArray())
                        {
                            if (element.ValueKind != JsonValueKind.String) continue;
                            var value = element.GetString();
                            if (value is not null && expected.Contains(value, StringComparer.Ordinal))
                                return true;
                        }
                        return false;
                    case JsonValueKind.String:
                        var single = doc.RootElement.GetString();
                        return single is not null && expected.Contains(single, StringComparer.Ordinal);
                }
            }
            catch (JsonException)
            {
                // Started with a JSON delimiter but failed to parse; fall through to bare-string
                // comparison. Debug breadcrumb only, no payload - a malformed audience value must
                // never reach the (Secret-classified) log stream.
                logger.AudienceClaimMalformedJson();
            }
        }

        return expected.Contains(audClaim, StringComparer.Ordinal);
    }

    /// <summary>
    /// Builds the introspection cache key as <c>introspection_{SHA256(token)}</c>. The raw bearer
    /// token is never used verbatim as a key, so anyone with cache read access (co-tenants, operators
    /// running KEYS/SCAN/MONITOR, backups, replicas) cannot enumerate or replay live tokens from the
    /// keyspace. The authority is part of the digest, so applications that share a cache but
    /// trust different IdPs never read each other's verdicts.
    /// </summary>
    internal static string BuildIntrospectionCacheKey(string token, string? authority)
    {
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(
            string.IsNullOrEmpty(authority) ? token : authority + '\n' + token));
        return $"introspection_{Convert.ToHexString(digest)}";
    }

    private async Task CacheNegativeResultAsync(string cacheKey, ReferenceTokenAuthOptions options, CancellationToken cancellationToken)
    {
        if (options.NegativeCacheDuration <= TimeSpan.Zero)
            return;

        var payload = JsonSerializer.SerializeToUtf8Bytes(new ReferenceTokenIntrospectionResult { IsActive = false });

        // A failed write costs only the next request another introspection; the token is
        // rejected either way.
        try
        {
            await cache.SetAsync(cacheKey, payload,
                new DistributedCacheEntryOptions
                {
                    AbsoluteExpirationRelativeToNow = options.NegativeCacheDuration
                }, cancellationToken);
        }
        catch (Exception ex) when (!ex.IsCanceledBy(cancellationToken))
        {
            logger.IntrospectionCacheUnavailable(ex);
        }
    }

    private TimeSpan CalculateCacheDuration(ReferenceTokenIntrospectionResult result, ReferenceTokenAuthOptions options)
    {
        if (!result.ExpiresAt.HasValue)
            return options.DefaultCacheDuration;

        // Never cache past the token's own expiry: a token with two seconds left is cached for
        // two seconds (zero or less means "do not cache"), not for the ten-second floor.
        var remaining = result.ExpiresAt.Value - _timeProvider.GetUtcNow();
        var duration = remaining - TimeSpan.FromSeconds(30); // 30s buffer

        if (duration < TimeSpan.FromSeconds(10))
            return remaining < TimeSpan.FromSeconds(10) ? remaining : TimeSpan.FromSeconds(10);
        if (duration > options.MaxCacheDuration)
            return options.MaxCacheDuration;

        return duration;
    }
}

/// <summary>
/// High-performance logging for <see cref="ReferenceTokenAuthenticator"/>. Event IDs are inherited
/// from the previous <c>ReferenceTokenAuthProvider</c> home so existing dashboards keep working.
/// </summary>
internal static partial class ReferenceTokenAuthenticatorLogging
{
    [LoggerMessage(EventId = 13503, Level = LogLevel.Warning,
        Message = "Reference token is not active")]
    public static partial void TokenNotActive(this ILogger logger);

    [LoggerMessage(EventId = 13510, Level = LogLevel.Warning,
        Message = "Token introspection returned no verdict (IdP error or misconfiguration); failing closed without negative-caching")]
    public static partial void IntrospectionUnavailable(this ILogger logger);

    [LoggerMessage(EventId = 13504, Level = LogLevel.Error,
        Message = "Token introspection error")]
    public static partial void IntrospectionError(this ILogger logger, Exception ex);

    [LoggerMessage(EventId = 13505, Level = LogLevel.Warning,
        Message = "Reference token rejected: aud='{Audience}' client_id='{ClientId}' did not match any configured ValidAudiences/ValidClientIds")]
    public static partial void AudienceMismatch(this ILogger logger, string audience, string clientId);

    [LoggerMessage(EventId = 13506, Level = LogLevel.Warning,
        Message = "Reference token rejected: introspection response missing 'iss' claim")]
    public static partial void IssuerMissing(this ILogger logger);

    [LoggerMessage(EventId = 13507, Level = LogLevel.Warning,
        Message = "Reference token rejected: iss='{Issuer}' did not match the configured authority/issuers")]
    public static partial void IssuerMismatch(this ILogger logger, string issuer);

    [LoggerMessage(EventId = 13514, Level = LogLevel.Warning,
        Message = "Introspection cache unavailable; continuing without it")]
    public static partial void IntrospectionCacheUnavailable(this ILogger logger, Exception ex);

    [LoggerMessage(EventId = 13508, Level = LogLevel.Warning,
        Message = "Discarding corrupt introspection cache entry (old shape or partial write); evicting and re-introspecting")]
    public static partial void CorruptIntrospectionCacheEntry(this ILogger logger, Exception ex);

    [LoggerMessage(EventId = 13509, Level = LogLevel.Debug,
        Message = "Audience claim began with a JSON delimiter but failed to parse; falling back to exact-string match")]
    public static partial void AudienceClaimMalformedJson(this ILogger logger);
}
