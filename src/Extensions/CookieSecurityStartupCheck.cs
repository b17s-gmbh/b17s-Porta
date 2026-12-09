using b17s.Porta.Auth.Sessions;
using b17s.Porta.Configuration;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Extensions;

/// <summary>
/// Fails fast (outside Development) when the BFF auth pipeline is wired with a
/// transport-security downgrade that would expose the session cookie or OIDC
/// metadata over plaintext HTTP:
/// <list type="bullet">
///   <item><see cref="CookieSecurityConfiguration.SecurePolicy"/> is not
///   <c>Always</c> - the auth cookie may then be emitted without the
///   <c>Secure</c> attribute and leak over HTTP.</item>
///   <item><see cref="SessionAuthenticationConfiguration.RequireHttpsMetadata"/>
///   is <c>false</c> - OIDC discovery/metadata (and the handler's authority)
///   may be fetched over plaintext HTTP, opening a man-in-the-middle window.</item>
/// </list>
/// The shipped defaults are secure (<c>SecurePolicy=Always</c>,
/// <c>RequireHttpsMetadata=true</c>) and bad enum values are already rejected by
/// <see cref="SessionAuthenticationConfigurationValidator"/>; this guard catches the
/// case where an operator deliberately loosens a default. It warns instead of
/// throwing in Development so local loops against a non-HTTPS IdP keep working,
/// mirroring <see cref="HaConfigurationStartupCheck"/> and the OIDC startup checks.
///
/// Additionally warns (all environments) when the effective cookie
/// <c>ExpireTimeSpan</c> exceeds the sliding TTL of the session revocation
/// indexes - possible only when a consumer post-configures
/// <see cref="CookieAuthenticationOptions"/> directly - because the sub/email
/// revocation indexes could then expire while a session is still alive
/// (event <c>14704</c>).
/// </summary>
internal sealed class CookieSecurityStartupCheck(
    ILogger<CookieSecurityStartupCheck> logger,
    IHostEnvironment environment,
    IOptions<SessionAuthenticationConfiguration> options,
    IOptionsMonitor<CookieAuthenticationOptions>? cookieOptions = null,
    IOptionsMonitor<OpenIdConnectOptions>? oidcOptions = null,
    PortaHttpIdpMetadataAcknowledgement? httpMetadataAcknowledgement = null) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        var config = options.Value;
        var isDevelopment = environment.IsDevelopment();

        // What the handlers will run with, not what SessionAuthentication says: an application
        // can loosen any of these on the handler options directly (Configure/PostConfigure of
        // CookieAuthenticationOptions or OpenIdConnectOptions), which the configuration never sees.
        var effectiveCookie = cookieOptions?.Get(CookieAuthenticationDefaults.AuthenticationScheme);
        var effectiveOidc = oidcOptions?.Get(OpenIdConnectDefaults.AuthenticationScheme);

        // SecurePolicy != Always means the Secure attribute is conditional (SameAsRequest)
        // or omitted (None). Either way the cookie can travel over plaintext HTTP. The
        // value itself is already validated to be a defined CookieSecurePolicy.
        var securePolicy = effectiveCookie?.Cookie.SecurePolicy ?? config.Cookie.SecurePolicy;
        if (securePolicy != CookieSecurePolicy.Always)
        {
            if (isDevelopment)
            {
                logger.CookieSecurePolicyDowngradeDevelopment(securePolicy);
            }
            else
            {
                logger.CookieSecurePolicyDowngradeFatal(securePolicy);
                throw new InvalidOperationException(
                    $"Porta: SessionAuthentication.Cookie.SecurePolicy is '{securePolicy}' outside a " +
                    "Development environment. The session cookie carries the opaque auth ticket; with " +
                    "SecurePolicy other than 'Always' it can be emitted without the Secure attribute and " +
                    "leak over plaintext HTTP. Set SecurePolicy='Always' (the default). If you terminate " +
                    "TLS at a reverse proxy, keep 'Always' - it marks the cookie Secure regardless of the " +
                    "scheme the app sees. This downgrade is only permitted in Development.");
            }
        }

        // RequireHttpsMetadata=false lets the OIDC handler fetch discovery/metadata - and
        // accept an authority - over plaintext HTTP, which a network attacker can tamper with.
        if (!(effectiveOidc?.RequireHttpsMetadata ?? config.RequireHttpsMetadata))
        {
            if (isDevelopment)
            {
                logger.RequireHttpsMetadataDisabledDevelopment();
            }
            else if (httpMetadataAcknowledgement is not null)
            {
                logger.HttpIdpMetadataAcknowledged("SessionAuthentication", httpMetadataAcknowledgement.Reason);
            }
            else
            {
                logger.RequireHttpsMetadataDisabledFatal();
                throw new InvalidOperationException(
                    "Porta: SessionAuthentication.RequireHttpsMetadata is false outside a Development " +
                    "environment. OIDC discovery/metadata (and the handler's authority) would be reachable " +
                    "over plaintext HTTP, allowing a man-in-the-middle to tamper with signing keys and " +
                    "endpoints. Set RequireHttpsMetadata=true (the default), or call " +
                    "services.AcknowledgeHttpIdpMetadata(reason: \"…\") if the IdP is only reachable over " +
                    "http on a network you trust.");
            }
        }

        // HttpOnly=false hands the session cookie to every script on the page; one XSS then
        // takes over the session. Nothing in a BFF reads the cookie from script.
        if (!(effectiveCookie?.Cookie.HttpOnly ?? config.Cookie.HttpOnly))
        {
            if (isDevelopment)
            {
                logger.CookieHttpOnlyDisabledDevelopment();
            }
            else
            {
                logger.CookieHttpOnlyDisabledFatal();
                throw new InvalidOperationException(
                    "Porta: SessionAuthentication.Cookie.HttpOnly is false outside a Development " +
                    "environment. The session cookie would be readable by any script on the page, so a " +
                    "single cross-site scripting flaw hands over the session. Set HttpOnly=true (the " +
                    "default). This downgrade is only permitted in Development.");
            }
        }

        // PKCE binds the authorization code to this client instance. Without it an intercepted
        // code can be redeemed by whoever also knows the client secret - and by anyone, for an
        // IdP that treats the client as public. Warn-only: a few IdPs still reject the parameter.
        if (!(effectiveOidc?.UsePkce ?? config.UsePkce))
        {
            logger.PkceDisabled();
        }

        // Revocation-index lifetime cross-check. The session metadata and sub/email
        // revocation indexes slide on max(SessionTimeoutInMin, Cookie.ExpireTimeSpanMinutes)
        // and are refreshed on every ticket renewal, so with config-driven wiring they
        // always outlive the ticket. A consumer who post-configures
        // CookieAuthenticationOptions.ExpireTimeSpan directly past that window reopens
        // the gap: the indexes can expire while the cookie is still alive, and
        // back-channel logout by `sub` / admin terminate-by-email silently miss the
        // session. Warn-only (all environments): the deployment still authenticates
        // correctly, but a documented revocation path is degraded.
        if (effectiveCookie is not null)
        {
            var indexTtl = SessionManagementService.GetSessionEntryTtl(config);
            if (effectiveCookie.ExpireTimeSpan > indexTtl)
            {
                logger.SessionIndexTtlShorterThanCookieLifetime(
                    effectiveCookie.ExpireTimeSpan.TotalMinutes,
                    indexTtl.TotalMinutes);
            }
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

internal static partial class CookieSecurityStartupCheckLogging
{
    [LoggerMessage(EventId = 14700, Level = LogLevel.Warning,
        Message = "Porta: SessionAuthentication.Cookie.SecurePolicy is '{SecurePolicy}'. This is " +
                  "permitted in Development; in non-Development it would be a startup failure. The " +
                  "session cookie can then be emitted without the Secure attribute and leak over " +
                  "plaintext HTTP. Set SecurePolicy='Always' before deploying.")]
    public static partial void CookieSecurePolicyDowngradeDevelopment(this ILogger logger, CookieSecurePolicy securePolicy);

    [LoggerMessage(EventId = 14701, Level = LogLevel.Critical,
        Message = "Porta: SessionAuthentication.Cookie.SecurePolicy is '{SecurePolicy}' outside " +
                  "Development. Refusing to start - the session cookie could be emitted without the " +
                  "Secure attribute and leak over plaintext HTTP. Set SecurePolicy='Always'.")]
    public static partial void CookieSecurePolicyDowngradeFatal(this ILogger logger, CookieSecurePolicy securePolicy);

    [LoggerMessage(EventId = 14702, Level = LogLevel.Warning,
        Message = "Porta: SessionAuthentication.RequireHttpsMetadata is false. This is permitted in " +
                  "Development; in non-Development it would be a startup failure. OIDC discovery/metadata " +
                  "would be reachable over plaintext HTTP and tamperable by a man-in-the-middle. Set " +
                  "RequireHttpsMetadata=true before deploying.")]
    public static partial void RequireHttpsMetadataDisabledDevelopment(this ILogger logger);

    [LoggerMessage(EventId = 14703, Level = LogLevel.Critical,
        Message = "Porta: SessionAuthentication.RequireHttpsMetadata is false outside Development. " +
                  "Refusing to start - OIDC discovery/metadata would be reachable over plaintext HTTP " +
                  "and tamperable by a man-in-the-middle. Set RequireHttpsMetadata=true.")]
    public static partial void RequireHttpsMetadataDisabledFatal(this ILogger logger);

    [LoggerMessage(EventId = 14709, Level = LogLevel.Warning,
        Message = "Porta: SessionAuthentication.Cookie.HttpOnly is false. This is permitted in Development; " +
                  "in non-Development it would be a startup failure. The session cookie is readable by " +
                  "scripts on the page. Set HttpOnly=true before deploying.")]
    public static partial void CookieHttpOnlyDisabledDevelopment(this ILogger logger);

    [LoggerMessage(EventId = 14710, Level = LogLevel.Critical,
        Message = "Porta: SessionAuthentication.Cookie.HttpOnly is false outside Development. Refusing to " +
                  "start - the session cookie would be readable by scripts on the page. Set HttpOnly=true.")]
    public static partial void CookieHttpOnlyDisabledFatal(this ILogger logger);

    [LoggerMessage(EventId = 14711, Level = LogLevel.Warning,
        Message = "Porta: SessionAuthentication.UsePkce is false. The authorization code is not bound to " +
                  "this client; enable PKCE unless the IdP rejects it.")]
    public static partial void PkceDisabled(this ILogger logger);

    [LoggerMessage(EventId = 14704, Level = LogLevel.Warning,
        Message = "Porta: the effective cookie ExpireTimeSpan ({CookieLifetimeMinutes} min) exceeds the " +
                  "session revocation-index TTL ({IndexTtlMinutes} min, derived as " +
                  "max(SessionAuthentication.SessionTimeoutInMin, Cookie.ExpireTimeSpanMinutes)). The " +
                  "sub/email revocation indexes can expire while a session cookie is still valid, so " +
                  "back-channel logout by sub and admin terminate-by-email may miss live sessions. " +
                  "Raise SessionTimeoutInMin to at least {CookieLifetimeMinutes} or configure the cookie " +
                  "lifetime via SessionAuthentication.Cookie.ExpireTimeSpanMinutes.")]
    public static partial void SessionIndexTtlShorterThanCookieLifetime(
        this ILogger logger, double cookieLifetimeMinutes, double indexTtlMinutes);
}
