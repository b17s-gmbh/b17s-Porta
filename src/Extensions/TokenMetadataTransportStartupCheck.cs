using b17s.Porta.Auth.Tokens;

using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Extensions;

/// <summary>
/// The JWT-bearer and reference-token counterpart of the <c>RequireHttpsMetadata</c> rule in
/// <see cref="CookieSecurityStartupCheck"/>: outside Development, refuses to start when either
/// path is configured to fetch IdP metadata (and with it the signing keys, or the introspection
/// endpoint) over plaintext HTTP. Without it only the session path was guarded, so a JWT-only or
/// reference-token-only BFF could run in production with a tamperable trust anchor and no warning.
/// </summary>
internal sealed class TokenMetadataTransportStartupCheck(
    IServiceProvider services,
    ILogger<TokenMetadataTransportStartupCheck> logger) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        // What the JwtBearer handler will run with, when Porta registered it: an application can
        // loosen these on JwtBearerOptions directly, which JwtBearerAuthOptions never sees.
        var jwt = services.GetService<IOptions<JwtBearerAuthOptions>>()?.Value;
        var effectiveJwt = services.GetService<AuthenticationServiceExtensions.PortaJwtAuthenticationMarker>() is null
            ? null
            : services.GetService<IOptionsMonitor<JwtBearerOptions>>()?.Get(JwtBearerDefaults.AuthenticationScheme);

        // Each option type is only meaningful when its registration ran; an unregistered one
        // resolves to defaults (RequireHttpsMetadata = true) and passes.
        Check(
            "JwtBearerAuthOptions",
            effectiveJwt?.RequireHttpsMetadata ?? jwt?.RequireHttpsMetadata ?? true);
        Check(
            "ReferenceTokenAuthOptions",
            services.GetService<IOptions<ReferenceTokenAuthOptions>>()?.Value.RequireHttpsMetadata ?? true);

        if (jwt is not null)
        {
            var validation = effectiveJwt?.TokenValidationParameters;
            CheckJwtValidation(
                validateAudience: validation?.ValidateAudience ?? jwt.ValidateAudience,
                validateIssuer: validation?.ValidateIssuer ?? jwt.ValidateIssuer,
                validateLifetime: validation?.ValidateLifetime ?? jwt.ValidateLifetime);
        }

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    // A bearer token whose issuer or lifetime is not checked is accepted from any issuer whose
    // key the metadata lists, or for ever. Audience validation off is a warning only: resource
    // servers behind IdPs that issue no usable audience exist.
    private void CheckJwtValidation(bool validateAudience, bool validateIssuer, bool validateLifetime)
    {
        if (!validateAudience)
        {
            logger.JwtValidationDisabledWarning(nameof(JwtBearerAuthOptions.ValidateAudience));
        }

        var isDevelopment = services.GetService<IHostEnvironment>()?.IsDevelopment() == true;
        foreach (var (flag, enabled) in new[]
                 {
                     (nameof(JwtBearerAuthOptions.ValidateIssuer), validateIssuer),
                     (nameof(JwtBearerAuthOptions.ValidateLifetime), validateLifetime),
                 })
        {
            if (enabled)
            {
                continue;
            }

            if (isDevelopment)
            {
                logger.JwtValidationDisabledWarning(flag);
                continue;
            }

            // Only the issuer check has a legitimate replacement (a validator of the
            // application's own); nothing stands in for the lifetime check.
            if (flag == nameof(JwtBearerAuthOptions.ValidateIssuer)
                && services.GetService<PortaJwtIssuerValidationAcknowledgement>() is { } acknowledged)
            {
                logger.JwtIssuerValidationDisabledAcknowledged(acknowledged.Reason);
                continue;
            }

            logger.JwtValidationDisabledFatal(flag);
            throw new InvalidOperationException(
                $"Porta: JwtBearerAuthOptions.{flag} is false outside a Development environment. " +
                "Bearer tokens would be accepted without that check. Set it to true (the default)." +
                (flag == nameof(JwtBearerAuthOptions.ValidateIssuer)
                    ? " If the application validates the issuer itself, call " +
                      "services.AcknowledgeDisabledJwtIssuerValidation(reason: \"…\")."
                    : " This downgrade is only permitted in Development."));
        }
    }

    private void Check(string optionsName, bool requireHttpsMetadata)
    {
        if (requireHttpsMetadata)
        {
            return;
        }

        // Resolved here, not injected: these registrations also work in a plain service
        // collection without a host. No environment means "not Development".
        if (services.GetService<IHostEnvironment>()?.IsDevelopment() == true)
        {
            logger.TokenRequireHttpsMetadataDisabledDevelopment(optionsName);
            return;
        }

        if (services.GetService<PortaHttpIdpMetadataAcknowledgement>() is { } acknowledged)
        {
            logger.HttpIdpMetadataAcknowledged(optionsName, acknowledged.Reason);
            return;
        }

        logger.TokenRequireHttpsMetadataDisabledFatal(optionsName);
        throw new InvalidOperationException(
            $"Porta: {optionsName}.RequireHttpsMetadata is false outside a Development environment. " +
            "IdP metadata - and with it the keys or endpoints tokens are validated against - would be " +
            "fetched over plaintext HTTP, where a network attacker can replace it. Set " +
            "RequireHttpsMetadata=true (the default), or call " +
            "services.AcknowledgeHttpIdpMetadata(reason: \"…\") if the IdP is only reachable over http " +
            "on a network you trust.");
    }
}

internal static partial class TokenMetadataTransportStartupCheckLogging
{
    [LoggerMessage(EventId = 14705, Level = LogLevel.Warning,
        Message = "Porta: {OptionsName}.RequireHttpsMetadata is false. This is permitted in Development only; " +
                  "set RequireHttpsMetadata=true before deploying.")]
    public static partial void TokenRequireHttpsMetadataDisabledDevelopment(this ILogger logger, string optionsName);

    [LoggerMessage(EventId = 14706, Level = LogLevel.Critical,
        Message = "Porta: {OptionsName}.RequireHttpsMetadata is false outside Development. Refusing to start.")]
    public static partial void TokenRequireHttpsMetadataDisabledFatal(this ILogger logger, string optionsName);

    [LoggerMessage(EventId = 14712, Level = LogLevel.Warning,
        Message = "Porta: JwtBearerAuthOptions.{Flag} is false; bearer tokens are accepted without that check.")]
    public static partial void JwtValidationDisabledWarning(this ILogger logger, string flag);

    [LoggerMessage(EventId = 14713, Level = LogLevel.Critical,
        Message = "Porta: JwtBearerAuthOptions.{Flag} is false outside Development. Refusing to start.")]
    public static partial void JwtValidationDisabledFatal(this ILogger logger, string flag);

    [LoggerMessage(EventId = 14714, Level = LogLevel.Warning,
        Message = "Porta: {OptionsName}.RequireHttpsMetadata is false outside Development; IdP metadata is " +
                  "fetched over plaintext HTTP. Acknowledged: {Reason}")]
    public static partial void HttpIdpMetadataAcknowledged(this ILogger logger, string optionsName, string reason);

    [LoggerMessage(EventId = 14715, Level = LogLevel.Warning,
        Message = "Porta: JwtBearerAuthOptions.ValidateIssuer is false outside Development; the handler does " +
                  "not check the issuer of bearer tokens. Acknowledged: {Reason}")]
    public static partial void JwtIssuerValidationDisabledAcknowledged(this ILogger logger, string reason);
}
