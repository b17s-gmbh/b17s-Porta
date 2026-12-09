using System.Globalization;

using b17s.Porta.Auth.Tokens;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace b17s.Porta.Auth.Providers;

/// <summary>
/// Builds an <see cref="AuthenticationContext"/> from the cookie auth ticket
/// populated by ASP.NET Core's OIDC handler. Tokens live on the ticket via
/// <c>SaveTokens = true</c>; refresh is delegated to <see cref="IAccessTokenRefreshService"/>.
/// </summary>
internal sealed class SessionAuthProvider(
    IAccessTokenRefreshService accessTokenRefresh,
    IApiTokenService apiTokenService,
    ILogger<SessionAuthProvider> logger,
    IHttpContextAccessor? httpContextAccessor = null) : IAuthenticationProvider
{
    private const string CookieScheme = CookieAuthenticationDefaults.AuthenticationScheme;

    /// <inheritdoc/>
    public async Task<AuthenticationContext> GetAuthContextAsync(HttpContext context, CancellationToken cancellationToken = default)
    {
        var auth = await context.AuthenticateAsync(CookieScheme);
        if (!auth.Succeeded || auth.Principal is null || auth.Properties is null)
        {
            return AuthenticationContext.Unauthenticated();
        }

        // Refreshes if near expiry. The result is the up-to-date access token.
        var refreshResult = await accessTokenRefresh.GetAccessTokenAsync(context);
        if (refreshResult.SessionTerminated)
        {
            // The IdP rejected the refresh token (invalid_grant) and the refresh service signed
            // the session out. The per-request-cached auth ticket still holds the old access
            // token, so falling through to the ticket fallback below would resurrect the revoked
            // session for this request. Fail closed instead.
            return AuthenticationContext.Unauthenticated();
        }

        // The cookie handler caches its AuthenticateAsync result per request, so a second
        // AuthenticateAsync here would return the pre-refresh ticket - including a
        // rotated-out refresh token that, if replayed against a strict-rotation IdP,
        // triggers invalid_grant / token-family revocation. The refresh service is the
        // only component that sees the rotated set, so it reports it on its result;
        // the (unrotated) request ticket fills any value it didn't supply.
        var properties = auth.Properties;
        var authContext = new AuthenticationContext
        {
            AccessToken = refreshResult.AccessToken ?? properties.GetTokenValue("access_token"),
            RefreshToken = refreshResult.RefreshToken ?? properties.GetTokenValue("refresh_token"),
            IdToken = refreshResult.IdToken ?? properties.GetTokenValue("id_token"),
            ExpiresAt = refreshResult.ExpiresAt ?? TokenExpiry.Parse(properties.GetTokenValue("expires_at")),
        };

        if (auth.Principal?.Identity?.IsAuthenticated == true)
        {
            PrincipalClaims.CopyTo(auth.Principal.Claims, authContext.Claims);
        }

        return authContext;
    }

    /// <inheritdoc/>
    /// <remarks>
    /// The refresh goes through <see cref="IAccessTokenRefreshService"/>, which holds the per-user
    /// lock and writes the rotated tokens back to the session. Calling the IdP directly from here
    /// would consume the refresh token without persisting its successor: with refresh-token
    /// rotation the session then holds a dead token and ends at the next refresh. That write-back
    /// needs the current request, so outside of one this returns <see langword="null"/> without
    /// contacting the IdP.
    /// </remarks>
    public async Task<AuthenticationContext?> RefreshAsync(AuthenticationContext current, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(current.RefreshToken))
        {
            logger.RefreshFailed("no refresh token in context");
            return null;
        }

        var httpContext = httpContextAccessor?.HttpContext;
        if (httpContext is null)
        {
            logger.RefreshFailed("no current request to persist the rotated tokens to");
            return null;
        }

        try
        {
            var result = await accessTokenRefresh.ForceRefreshTokensAsync(httpContext, current.AccessToken);
            if (result.SessionTerminated)
            {
                logger.RefreshFailed("session terminated (refresh token rejected or session ended)");
                return null;
            }

            // When no refresh took place the refresh service hands back the token off the
            // request's cached ticket, which can be older than current.AccessToken (rotated
            // earlier in this request) and so differ from it without being new. An
            // implementation that does not mark its fallbacks returns the token it started
            // with; only a different token is a refresh there.
            if (result.IsFallback
                || string.IsNullOrEmpty(result.AccessToken)
                || string.Equals(result.AccessToken, current.AccessToken, StringComparison.Ordinal))
            {
                logger.RefreshFailed("no new access token obtained");
                return null;
            }

            logger.SessionRefreshSucceeded(result.ExpiresAt);

            return new AuthenticationContext
            {
                AccessToken = result.AccessToken,
                // Never carry the old refresh token forward: after a rotation it is dead.
                RefreshToken = result.RefreshToken,
                IdToken = result.IdToken ?? current.IdToken,
                ExpiresAt = result.ExpiresAt,
                Claims = new Dictionary<string, string[]>(current.Claims),
                Headers = new Dictionary<string, string>(current.Headers),
                ServiceTokens = new Dictionary<string, string>(current.ServiceTokens),
            };
        }
        catch (Exception ex) when (!ex.IsCanceledBy(cancellationToken) && !ex.IsCanceledBy(httpContext.RequestAborted))
        {
            logger.SessionRefreshError(ex);
            return null;
        }
    }

    /// <inheritdoc/>
    public async Task InvalidateAsync(HttpContext context, CancellationToken cancellationToken = default)
    {
        await context.SignOutAsync(CookieScheme);
        await apiTokenService.InvalidateApiTokensAsync(context, cancellationToken);
    }

}

internal static partial class SessionAuthProviderLogging
{
    [LoggerMessage(EventId = 13700, Level = LogLevel.Warning,
        Message = "Token refresh failed: {Reason}")]
    public static partial void RefreshFailed(this ILogger logger, string reason);

    [LoggerMessage(EventId = 13701, Level = LogLevel.Information,
        Message = "Session token refresh successful, expires at {ExpiresAt}")]
    public static partial void SessionRefreshSucceeded(this ILogger logger, DateTimeOffset? expiresAt);

    [LoggerMessage(EventId = 13702, Level = LogLevel.Error,
        Message = "Session token refresh error")]
    public static partial void SessionRefreshError(this ILogger logger, Exception ex);
}
