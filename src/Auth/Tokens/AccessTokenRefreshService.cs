using System.Diagnostics;
using System.Globalization;
using System.Security.Claims;

using b17s.Porta.Auth.Sessions;
using b17s.Porta.Configuration;
using b17s.Porta.Telemetry;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Auth.Tokens;

/// <summary>
/// Reads the current access token off the cookie auth ticket and, when near
/// expiry, refreshes it via <see cref="ITokenRefreshService"/>, updating the
/// ticket so that subsequent reads see the rotated tokens.
///
/// Per-user locking ensures only one refresh fires concurrently for the same
/// principal, regardless of how many in-flight requests trigger the check.
/// </summary>
internal sealed class AccessTokenRefreshService : IAccessTokenRefreshService
{
    private const string CookieScheme = CookieAuthenticationDefaults.AuthenticationScheme;

    // Writing the refreshed ticket is tried this often. After a grant the rotated refresh token
    // exists only in this request until the write succeeds, so a cache blip is worth riding out;
    // the attempts stay few and short because the refresh lock is still held while they run.
    private const int TicketWriteAttempts = 3;
    private static readonly TimeSpan TicketWriteRetryDelay = TimeSpan.FromMilliseconds(100);

    /// <summary>
    /// AuthenticationProperties.Items key holding the scope of the authorization request the
    /// session was signed in with. Stamped when the sign-in is sent to the IdP, carried in the
    /// protected state to the callback and from there on the ticket; the refresh grant asks for it.
    /// </summary>
    internal const string SignInScopePropertyKey = ".porta.scope";

    private readonly ITokenRefreshService _refreshService;
    private readonly IApiTokenService _apiTokenService;
    private readonly ISessionManagementService? _sessionManagement;
    private readonly ITicketStore? _ticketStore;
    private readonly ILogger<AccessTokenRefreshService> _logger;
    private readonly IRefreshLock _refreshLock;
    private readonly PortaMetrics? _metrics;
    private readonly TimeSpan _refreshSkew;
    private readonly bool _refreshClaimsFromIdToken;
    private readonly TimeProvider _timeProvider;
    private readonly string _lockKeyPrefix;

    internal AccessTokenRefreshService(
        ITokenRefreshService refreshService,
        IApiTokenService apiTokenService,
        ILogger<AccessTokenRefreshService> logger,
        IRefreshLock refreshLock,
        IOptions<PortaCoreOptions> coreOptions,
        ISessionManagementService? sessionManagement = null,
        ITicketStore? ticketStore = null,
        PortaMetrics? metrics = null,
        TimeProvider? timeProvider = null,
        string? keyNamespace = null)
    {
        // Namespaced like every other session entry (SessionKeys.Prefix): the user's `sub` is the
        // same for every client of one IdP, so two BFFs on one cache would otherwise hold up each
        // other's refreshes for the same user.
        _lockKeyPrefix = SessionCacheKeys.TokenRefreshLockPrefix(
            string.IsNullOrWhiteSpace(keyNamespace) ? SessionCacheKeys.DefaultNamespace : keyNamespace);
        _refreshService = refreshService;
        _apiTokenService = apiTokenService;
        _sessionManagement = sessionManagement;
        _ticketStore = ticketStore;
        _logger = logger;
        _refreshLock = refreshLock;
        _metrics = metrics;
        _refreshSkew = coreOptions.Value.TokenRefreshSkew;
        _refreshClaimsFromIdToken = coreOptions.Value.RefreshClaimsFromIdToken;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <inheritdoc/>
    public async Task<AccessTokenResult> GetAccessTokenAsync(HttpContext context)
    {
        var auth = await context.AuthenticateAsync(CookieScheme);
        if (!auth.Succeeded || auth.Principal is null || auth.Properties is null)
        {
            return AccessTokenResult.None;
        }

        var accessToken = auth.Properties.GetTokenValue("access_token");
        var refreshToken = auth.Properties.GetTokenValue("refresh_token");
        var expiresAt = TokenExpiry.Parse(auth.Properties.GetTokenValue("expires_at"));

        if (string.IsNullOrEmpty(accessToken))
        {
            return AccessTokenResult.None;
        }

        if (!IsNearExpiry(expiresAt) || string.IsNullOrEmpty(refreshToken))
        {
            return AccessTokenResult.FromTicket(accessToken, refreshToken, auth.Properties.GetTokenValue("id_token"), expiresAt);
        }

        return await TryRefreshAsync(context, auth, refreshToken, fallback: accessToken);
    }

    /// <inheritdoc/>
    public async Task<string?> ForceRefreshAsync(HttpContext context, string? staleAccessToken = null) =>
        (await ForceRefreshTokensAsync(context, staleAccessToken)).AccessToken;

    /// <inheritdoc/>
    public async Task<AccessTokenResult> ForceRefreshTokensAsync(HttpContext context, string? staleAccessToken = null)
    {
        var auth = await context.AuthenticateAsync(CookieScheme);
        if (!auth.Succeeded || auth.Principal is null || auth.Properties is null)
        {
            return AccessTokenResult.None;
        }

        var accessToken = auth.Properties.GetTokenValue("access_token");
        var refreshToken = auth.Properties.GetTokenValue("refresh_token");
        if (string.IsNullOrEmpty(refreshToken))
        {
            // Nothing to refresh with - hand back whatever we have so the caller's retry
            // at least re-sends the current token rather than nothing.
            return AccessTokenResult.Fallback(accessToken);
        }

        var lockKey = _lockKeyPrefix + GetUserLockKey(context, auth);
        await using var handle = await _refreshLock.AcquireAsync(lockKey, TimeSpan.FromSeconds(10), context.RequestAborted);
        if (!handle.Acquired)
        {
            _logger.RefreshLockTimeout(lockKey);
            return AccessTokenResult.Fallback(accessToken);
        }

        try
        {
            // Re-read the CURRENT ticket under the lock - another request (or replica) may have
            // refreshed already. See ReadCurrentTicketAsync: prefer the shared ticket store so a
            // rotation we couldn't observe via the cached AuthenticateAsync result is still seen.
            var (gone, current, fromStore) = await ReadCurrentTicketAsync(context, auth);
            if (gone)
            {
                return await EndGoneSessionAsync(context);
            }

            if (current is null)
            {
                return AccessTokenResult.Fallback(accessToken);
            }

            var (principal, properties) = current.Value;
            var freshAccessToken = properties.GetTokenValue("access_token");

            // If the token already changed under the lock, a concurrent request rotated it.
            // Skip a second IdP round-trip and let the caller retry with the rotated token.
            if (!string.IsNullOrEmpty(staleAccessToken)
                && !string.Equals(freshAccessToken, staleAccessToken, StringComparison.Ordinal))
            {
                if (!fromStore)
                {
                    // Not a rotation: the ticket is the request's per-request-cached authenticate
                    // result, which predates any rotation this request made itself. A token that
                    // differs from the stale one is then older than it, and resending it would
                    // replay a token already replaced. Its refresh token was consumed by that
                    // rotation too, so refreshing again is no option either.
                    return AccessTokenResult.Fallback(freshAccessToken);
                }

                return AccessTokenResult.FromTicket(
                    freshAccessToken,
                    properties.GetTokenValue("refresh_token"),
                    properties.GetTokenValue("id_token"),
                    TokenExpiry.Parse(properties.GetTokenValue("expires_at")));
            }

            var freshRefreshToken = properties.GetTokenValue("refresh_token") ?? refreshToken;
            // On invalid_grant the session was just signed out; the result then carries no token,
            // which tells the caller's refresh-on-401 retry there is nothing worth re-sending.
            return await PerformRefreshAsync(context, principal, properties, freshRefreshToken, fallback: freshAccessToken ?? accessToken);
        }
        catch (Exception ex) when (!ex.IsCanceledBy(context.RequestAborted))
        {
            _logger.AccessTokenRefreshError(ex);
            return AccessTokenResult.Fallback(accessToken);
        }
    }

    private async Task<AccessTokenResult> TryRefreshAsync(HttpContext context, AuthenticateResult auth, string refreshToken, string fallback)
    {
        var lockKey = _lockKeyPrefix + GetUserLockKey(context, auth);
        await using var handle = await _refreshLock.AcquireAsync(lockKey, TimeSpan.FromSeconds(10), context.RequestAborted);
        if (!handle.Acquired)
        {
            _logger.RefreshLockTimeout(lockKey);
            return AccessTokenResult.Fallback(fallback);
        }

        try
        {
            // Re-read the CURRENT ticket under the lock - another request (or replica) may have
            // refreshed already. See ReadCurrentTicketAsync: prefer the shared ticket store so a
            // rotation we couldn't observe via the cached AuthenticateAsync result is still seen,
            // collapsing concurrent refreshes to a single IdP round-trip.
            var (gone, current, _) = await ReadCurrentTicketAsync(context, auth);
            if (gone)
            {
                return await EndGoneSessionAsync(context);
            }

            if (current is null)
            {
                return AccessTokenResult.Fallback(fallback);
            }

            var (principal, properties) = current.Value;
            var freshAccessToken = properties.GetTokenValue("access_token");
            var freshExpiresAt = TokenExpiry.Parse(properties.GetTokenValue("expires_at"));
            if (!IsNearExpiry(freshExpiresAt))
            {
                // A concurrent request/replica already rotated; surface the store ticket's full
                // token set - the caller's per-request-cached authenticate result predates it.
                return AccessTokenResult.FromTicket(
                    freshAccessToken,
                    properties.GetTokenValue("refresh_token"),
                    properties.GetTokenValue("id_token"),
                    freshExpiresAt);
            }

            var freshRefreshToken = properties.GetTokenValue("refresh_token") ?? refreshToken;
            return await PerformRefreshAsync(context, principal, properties, freshRefreshToken, fallback);
        }
        catch (Exception ex) when (!ex.IsCanceledBy(context.RequestAborted))
        {
            _logger.AccessTokenRefreshError(ex);
            return AccessTokenResult.Fallback(fallback);
        }
    }

    /// <summary>
    /// Reads the up-to-date auth ticket under the refresh lock. Prefers the shared
    /// <see cref="ITicketStore"/> over the supplied <paramref name="auth"/>,
    /// because <c>AuthenticateAsync</c> caches its result per request and therefore cannot observe a
    /// rotation written by a concurrent request - or by another replica into the shared distributed
    /// store - after this request authenticated. Falls back to the request's authenticate result when
    /// no ticket store is wired or the session id is absent.
    /// </summary>
    /// <remarks>
    /// <c>Gone</c> is set when Porta's own ticket store no longer holds the ticket this request
    /// authenticated with: it was ended in the meantime (logout, admin or back-channel
    /// termination). Falling back to the request's cached
    /// authenticate result there would refresh the tokens and write the ticket back - reviving a
    /// session that is over.
    /// <para>
    /// <c>FromStore</c> is <see langword="false"/> when the ticket is the request's own cached
    /// authenticate result. That one cannot reflect a rotation - not even one this request made -
    /// so a token on it that differs from the one the caller holds is older, not newer.
    /// </para>
    /// </remarks>
    private async Task<(bool Gone, (ClaimsPrincipal Principal, AuthenticationProperties Properties)? Ticket, bool FromStore)> ReadCurrentTicketAsync(HttpContext context, AuthenticateResult auth)
    {
        // Prefer the shared ticket store: it reflects a rotation written by a concurrent request or
        // another replica, which the per-request-cached AuthenticateAsync cannot observe once this
        // request has already authenticated. The ticket names the key it is stored under.
        if (_ticketStore is not null
            && DistributedCacheTicketStore.GetTicketKey(auth.Properties) is { } ticketKey)
        {
            var ticket = await _ticketStore.RetrieveAsync(ticketKey);
            if (ticket?.Principal is not null && ticket.Properties is not null)
            {
                return (false, (ticket.Principal, ticket.Properties), true);
            }

            // Only Porta's store is known to stamp its key on the ticket; a replacement store
            // may key tickets differently, so its miss says nothing.
            if (ticket is null && _ticketStore is DistributedCacheTicketStore)
            {
                return (true, null, true);
            }
        }

        // No ticket store (or no session id / no stored ticket): fall back to the request's
        // authenticate result, cached per request.
        var fresh = await context.AuthenticateAsync(CookieScheme);
        if (fresh.Succeeded && fresh.Principal is not null && fresh.Properties is not null)
        {
            return (false, (fresh.Principal, fresh.Properties), false);
        }

        return (false, null, false);
    }

    /// <summary>
    /// Ends the request's use of a session whose ticket is gone; the request is treated as
    /// unauthenticated. The auth cookie is left alone: the ticket store does not write a removed
    /// ticket back, and by now the browser may hold the cookie of a newer sign-in, which a
    /// sign-out's cookie deletion would remove.
    /// </summary>
    private async Task<AccessTokenResult> EndGoneSessionAsync(HttpContext context)
    {
        // Marked before the cleanup: the request is unauthenticated whether or not that succeeds.
        SessionTermination.Mark(context);
        _logger.RefreshSkippedSessionTerminated();

        try
        {
            await _apiTokenService.InvalidateApiTokensAsync(context);
        }
        catch (Exception ex) when (!ex.IsCanceledBy(context.RequestAborted))
        {
            // The session is gone from the store already; what failed is only the cleanup, and
            // the caller must not fall back to a token of that session.
            _logger.AccessTokenRefreshError(ex);
        }

        return AccessTokenResult.SignedOut();
    }

    /// <summary>
    /// Calls the IdP refresh grant and writes the rotated tokens back onto the cookie ticket.
    /// Caller must already hold the per-user refresh lock and have re-read the current ticket
    /// (<paramref name="principal"/>/<paramref name="properties"/>) under it. Returns the rotated
    /// access token (also when the ticket could not be written), <paramref name="fallback"/> when
    /// the IdP fails transiently, or <see cref="AccessTokenResult.SignedOut"/> when the IdP rejects
    /// the refresh token outright or the session was terminated while the grant was under way.
    /// </summary>
    private async Task<AccessTokenResult> PerformRefreshAsync(HttpContext context, ClaimsPrincipal principal, AuthenticationProperties properties, string freshRefreshToken, string? fallback)
    {
        // One span per actual IdP refresh grant. The specific outcome is carried on the span status
        // and the porta.token.refreshes / porta.token.refresh_failures counters (reason tag), not the name.
        using var activity = PortaActivitySource.Source.StartActivity(
            PortaActivitySource.Activities.TokenRefresh, ActivityKind.Client);
        activity?.SetTag(PortaActivitySource.Tags.Component, "token_refresh");

        // Deliberately not tied to the inbound request: where the IdP rotates refresh tokens, a
        // grant that reached it has consumed the old token whether or not anyone is still
        // waiting. If the browser aborts now and we stop, the rotated token is lost and the next
        // request refreshes with a dead one. The token client's own timeouts (see
        // AddTokenServices) bound the call, well inside the refresh-lock TTL.
        // The scope the session was signed in with, not the one configured now: a refresh may not
        // ask for more than was granted (RFC 6749 §6), and a strict IdP refuses the grant if it
        // does - for every session that predates a scope added to the configuration.
        properties.Items.TryGetValue(SignInScopePropertyKey, out var signInScope);
        var result = await _refreshService.RefreshWithScopeAsync(freshRefreshToken, signInScope, CancellationToken.None);
        if (result.Response is null)
        {
            if (result.IsInvalidGrant)
            {
                // The IdP rejected the refresh token itself (revoked / expired / rotated-out):
                // the session is dead and no retry can revive it. Fail closed - sign out and drop
                // the API tokens derived from this session - rather than serving the stale access
                // token until it too expires, which would let a revoked session keep working.
                _logger.RefreshInvalidGrantSignedOut();
                _metrics?.RecordTokenRefresh(success: false, reason: "invalid_grant");
                activity?.SetStatus(ActivityStatusCode.Error, "invalid_grant");

                // Marked before the cleanup: the session is dead at the IdP whether or not that
                // succeeds, and the caller must not fall back to its access token.
                SessionTermination.Mark(context);
                try
                {
                    await _apiTokenService.InvalidateApiTokensAsync(context);
                    await context.SignOutAsync(CookieScheme);
                }
                catch (Exception ex) when (!ex.IsCanceledBy(context.RequestAborted))
                {
                    _logger.AccessTokenRefreshError(ex);
                }

                return AccessTokenResult.SignedOut();
            }

            // Transient failure: keep serving the current token; a later request will retry.
            _logger.RefreshFailedReturningStale();
            _metrics?.RecordTokenRefresh(success: false, reason: "transient");
            activity?.SetStatus(ActivityStatusCode.Error, "transient");
            return AccessTokenResult.Fallback(fallback);
        }

        var response = result.Response;

        // expires_in is only RECOMMENDED (RFC 6749 5.1). Read as zero, a missing value would mark
        // the fresh token as already expired and make every following request refresh again -
        // and rotate the refresh token each time. Assume a short lifetime instead.
        var newExpiresAt = _timeProvider.GetUtcNow().AddSeconds(TokenExpiry.LifetimeSeconds(response.ExpiresIn));

        // Captured BEFORE the token update below: the previous id_token is the OIDC Core §12.2
        // reference the claims update validates the new one against (same iss, same sub).
        var previousIdToken = properties.GetTokenValue("id_token");

        properties.UpdateTokenValue("access_token", response.AccessToken);
        if (!string.IsNullOrEmpty(response.RefreshToken))
        {
            properties.UpdateTokenValue("refresh_token", response.RefreshToken);
        }
        if (!string.IsNullOrEmpty(response.IdToken))
        {
            properties.UpdateTokenValue("id_token", response.IdToken);
        }
        properties.UpdateTokenValue(
            "expires_at",
            newExpiresAt.ToString("o", CultureInfo.InvariantCulture));

        // Tells the ticket store this write from a sliding renewal's copy taken before it.
        DistributedCacheTicketStore.AdvanceTokenGeneration(properties);

        // When the IdP returned a new id_token, refresh the session's claims from it so claim
        // changes (roles granted/revoked, ...) propagate without a re-login. A failed update
        // (unparsable token, iss/sub mismatch) keeps the existing principal and only warns - the
        // token rotation itself must not be lost over a claims problem.
        var signInPrincipal = principal;
        if (_refreshClaimsFromIdToken && !string.IsNullOrEmpty(response.IdToken))
        {
            var updated = IdTokenClaimsUpdater.TryBuildUpdatedPrincipal(principal, previousIdToken, response.IdToken);
            if (updated is not null)
            {
                signInPrincipal = updated;
                _logger.SessionClaimsRefreshedFromIdToken();
            }
            else
            {
                _logger.SessionClaimsRefreshSkipped();
            }
        }

        // SignInAsync persists the rotated ticket into the (shared) ticket store under the session's
        // key, so the next request/replica that acquires the lock observes it via ReadCurrentTicketAsync
        // and skips a redundant IdP refresh.
        // This comes first after the grant: until the ticket is written, the rotated refresh token
        // exists only in this request.
        var persisted = await PersistRefreshedTicketAsync(context, signInPrincipal, properties);

        // The store drops, without an error, the write of a ticket that was removed in the
        // meantime - an admin or back-channel logout that landed while the grant was at the IdP.
        // Handing out the new tokens would keep a terminated session working for this request.
        if (persisted && await RefreshedTicketIsGoneAsync(properties))
        {
            _logger.RefreshDiscardedSessionTerminated();
            _metrics?.RecordTokenRefresh(success: false, reason: "session_terminated");
            activity?.SetStatus(ActivityStatusCode.Error, "session_terminated");
            return await EndGoneSessionAsync(context);
        }

        // Invalidate downstream API tokens (token-exchange results) - they were derived from the
        // now-stale access token. Entries are also keyed by the token they came from, so a failure
        // here cannot serve a stale one; it must not undo the rotation that was just persisted.
        try
        {
            await _apiTokenService.InvalidateApiTokensAsync(context);
        }
        catch (Exception ex)
        {
            _logger.AccessTokenRefreshError(ex);
        }

        // Keep session metadata's refresh token in sync with the rotated value
        // so that later admin / back-channel logout revokes the *current* token
        // at the IdP, not the rotated-out one. Also when the ticket could not be written: the
        // token is valid at the IdP either way. A failure here leaves revocation pointing at the
        // previous token, but must not take the new tokens away from this request.
        if (_sessionManagement is not null
            && !string.IsNullOrEmpty(response.RefreshToken)
            && DistributedCacheTicketStore.GetSessionId(properties) is { } sessionId)
        {
            try
            {
                await _sessionManagement.UpdateRefreshTokenAsync(
                    sessionId, _sessionManagement.ProtectRefreshToken(response.RefreshToken));
            }
            catch (Exception ex)
            {
                _logger.RefreshedTokenMetadataSyncFailed(ex);
            }
        }

        _logger.AccessTokenRefreshed(response.ExpiresIn);
        _metrics?.RecordTokenRefresh(success: true);
        activity?.SetStatus(persisted ? ActivityStatusCode.Ok : ActivityStatusCode.Error, persisted ? null : "ticket_not_persisted");

        // Read the rotated set back off the updated properties (the IdP may have withheld a new
        // refresh/id token, in which case the ticket keeps the previous one). Callers cannot
        // re-read the ticket themselves: AuthenticateAsync caches its result per request.
        return AccessTokenResult.FromTicket(
            response.AccessToken,
            properties.GetTokenValue("refresh_token"),
            properties.GetTokenValue("id_token"),
            newExpiresAt);
    }

    /// <summary>
    /// Writes the refreshed ticket, retrying a failed write a few times. Returns whether it was
    /// written. A ticket that cannot be written does not take the new tokens away from the
    /// request that obtained them: it still gets the fresh access token, where serving the stale
    /// one would fail at the backend as soon as it expires. The session itself keeps the previous
    /// tokens; where the IdP rotates refresh tokens its next refresh is refused and it ends.
    /// </summary>
    private async Task<bool> PersistRefreshedTicketAsync(HttpContext context, ClaimsPrincipal principal, AuthenticationProperties properties)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await context.SignInAsync(CookieScheme, principal, properties);
                return true;
            }
            catch (Exception ex) when (attempt < TicketWriteAttempts)
            {
                _logger.RefreshedTicketWriteRetrying(attempt, ex);
                // Not the request's token, for the reason the grant is not tied to it.
                await Task.Delay(TicketWriteRetryDelay * attempt, _timeProvider, CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.RefreshedTicketNotPersisted(attempt, ex);
                return false;
            }
        }
    }

    /// <summary>
    /// Whether Porta's ticket store no longer holds the ticket that was just written - the write
    /// was dropped because the session was ended while the grant was under way. Answers
    /// <see langword="false"/> when that cannot be told: a replacement store, a ticket that
    /// names no key, or a failed read.
    /// </summary>
    private async Task<bool> RefreshedTicketIsGoneAsync(AuthenticationProperties properties)
    {
        if (_ticketStore is not DistributedCacheTicketStore store
            || DistributedCacheTicketStore.GetTicketKey(properties) is not { } ticketKey)
        {
            return false;
        }

        try
        {
            return await store.RetrieveAsync(ticketKey) is null;
        }
        catch (Exception ex)
        {
            // The write itself went through; one failed read is no reason to end the session.
            _logger.RefreshedTicketCheckFailed(ex);
            return false;
        }
    }

    private bool IsNearExpiry(DateTimeOffset? expiresAt)
    {
        if (expiresAt is null)
        {
            return false;
        }
        return _timeProvider.GetUtcNow().Add(_refreshSkew) >= expiresAt.Value;
    }

    private static string GetUserLockKey(HttpContext context, AuthenticateResult auth)
    {
        // The returned key is written into the distributed-cache keyspace (DistributedCacheRefreshLock)
        // and emitted in the lock-timeout log line, so every identifier is fingerprinted rather than
        // embedded raw: session ids are credential-equivalent and the `sub` is PII (SECURITY.md). The
        // SHA-256 fingerprint is deterministic, so the same user still maps to the same lock across
        // replicas and connections - preserving the single-flight refresh guarantee this method exists for.

        // Preferred: OIDC sub claim - stable across replicas and connections for the user.
        var principal = auth.Principal;
        var userId = principal?.FindFirst("sub")?.Value
            ?? context.User?.FindFirst("sub")?.Value
            // Also accept other commonly mapped identifier claim types so identity
            // providers that emit nameidentifier (post claim-mapping) still serialize.
            ?? principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value
            ?? context.User?.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (!string.IsNullOrEmpty(userId))
        {
            return LogRedaction.FingerprintLockComponent("user", userId);
        }

        // BFF session id is written onto the cookie properties at sign-in
        // (see AuthenticationServiceExtensions.OnTokenValidated). When the principal
        // has no `sub` (e.g. provider config drift), the cookie's BFF session id is
        // still stable for the user and serializes refreshes across their connections.
        if (DistributedCacheTicketStore.GetSessionId(auth.Properties) is { } bffSessionId)
        {
            return LogRedaction.FingerprintLockComponent("bff-session", bffSessionId);
        }

        // context.Session throws when no ISessionFeature is registered. The cookie
        // auth scheme doesn't require UseSession(), so guard the access.
        if (context.Features.Get<Microsoft.AspNetCore.Http.Features.ISessionFeature>() is { } sessionFeature
            && !string.IsNullOrEmpty(sessionFeature.Session?.Id))
        {
            return LogRedaction.FingerprintLockComponent("session", sessionFeature.Session.Id);
        }

        // Last resort. connection.Id makes each in-flight connection its own lock,
        // which re-introduces the stampede this method exists to prevent - but it's
        // strictly better than throwing. The `connection:` category survives in the
        // fingerprinted key so operators can spot the misconfiguration in the timeout log.
        return LogRedaction.FingerprintLockComponent("connection", context.Connection.Id);
    }

}

internal static partial class AccessTokenRefreshServiceLogging
{
    [LoggerMessage(EventId = 14400, Level = LogLevel.Warning,
        Message = "Refresh lock acquisition timed out for {LockKey}")]
    public static partial void RefreshLockTimeout(this ILogger logger, string lockKey);

    [LoggerMessage(EventId = 14401, Level = LogLevel.Information,
        Message = "Access token refreshed; expires in {ExpiresIn}s")]
    public static partial void AccessTokenRefreshed(this ILogger logger, int expiresIn);

    [LoggerMessage(EventId = 14402, Level = LogLevel.Warning,
        Message = "Token refresh returned null; serving stale access token")]
    public static partial void RefreshFailedReturningStale(this ILogger logger);

    [LoggerMessage(EventId = 14409, Level = LogLevel.Information,
        Message = "Token refresh skipped: the session was terminated while this request was in flight; signing it out")]
    public static partial void RefreshSkippedSessionTerminated(this ILogger logger);




    [LoggerMessage(EventId = 14404, Level = LogLevel.Warning,
        Message = "Refresh token rejected by IdP (invalid_grant); signing out the dead session")]
    public static partial void RefreshInvalidGrantSignedOut(this ILogger logger);

    [LoggerMessage(EventId = 14403, Level = LogLevel.Error,
        Message = "Unexpected error during access token refresh")]
    public static partial void AccessTokenRefreshError(this ILogger logger, Exception ex);

    [LoggerMessage(EventId = 14405, Level = LogLevel.Debug,
        Message = "Session claims refreshed from the new id_token returned with the token refresh")]
    public static partial void SessionClaimsRefreshedFromIdToken(this ILogger logger);

    [LoggerMessage(EventId = 14406, Level = LogLevel.Warning,
        Message = "Claims refresh skipped: the id_token returned with the token refresh could not be " +
                  "validated against the session (unparsable, or iss/sub mismatch per OIDC Core 12.2). " +
                  "The session keeps its previous claims; the rotated tokens were stored normally.")]
    public static partial void SessionClaimsRefreshSkipped(this ILogger logger);

    [LoggerMessage(EventId = 14414, Level = LogLevel.Warning,
        Message = "Writing the refreshed session ticket failed (attempt {Attempt}); retrying")]
    public static partial void RefreshedTicketWriteRetrying(this ILogger logger, int attempt, Exception ex);

    [LoggerMessage(EventId = 14415, Level = LogLevel.Error,
        Message = "Token refresh succeeded at the IdP, but the refreshed session ticket could not be written " +
                  "after {Attempts} attempts. This request uses the new tokens; the session keeps the previous " +
                  "ones, and where the IdP rotates refresh tokens its next refresh is refused and the user is signed out")]
    public static partial void RefreshedTicketNotPersisted(this ILogger logger, int attempts, Exception ex);

    [LoggerMessage(EventId = 14416, Level = LogLevel.Information,
        Message = "Token refresh discarded: the session was terminated while the refresh grant was at the IdP; signing it out")]
    public static partial void RefreshDiscardedSessionTerminated(this ILogger logger);

    [LoggerMessage(EventId = 14417, Level = LogLevel.Warning,
        Message = "Could not check whether the refreshed session ticket is still stored; treating the refresh as successful")]
    public static partial void RefreshedTicketCheckFailed(this ILogger logger, Exception ex);

    [LoggerMessage(EventId = 14420, Level = LogLevel.Warning,
        Message = "Recording the rotated refresh token in the session metadata failed; a later termination of this " +
                  "session revokes the previous refresh token at the IdP instead of the current one")]
    public static partial void RefreshedTokenMetadataSyncFailed(this ILogger logger, Exception ex);
}
