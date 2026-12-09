using Microsoft.Extensions.DependencyInjection;

namespace b17s.Porta.Extensions;

/// <summary>
/// Opt-outs from startup checks that refuse a security downgrade outside Development. Each one
/// turns the refusal into a warning and changes nothing else; the <c>reason</c> is logged with
/// it, so the choice is visible at the call site and in the startup log.
/// </summary>
public static class SecurityAcknowledgementExtensions
{
    /// <summary>
    /// Acknowledges that IdP metadata is fetched over plaintext HTTP
    /// (<c>RequireHttpsMetadata = false</c> on the session, JWT bearer or reference-token
    /// options) outside a Development environment. For an IdP that is only reachable over
    /// <c>http</c> on a network you trust, such as a cluster-internal address behind a service
    /// mesh. Whoever can alter that traffic can replace the signing keys and endpoints tokens
    /// are validated against.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="reason">Why plaintext metadata is acceptable here (e.g. <c>"in-cluster IdP, mTLS by the mesh"</c>).</param>
    public static IServiceCollection AcknowledgeHttpIdpMetadata(this IServiceCollection services, string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        services.AddSingleton(new PortaHttpIdpMetadataAcknowledgement(reason));
        return services;
    }

    /// <summary>
    /// Acknowledges that the JWT bearer handler runs with <c>ValidateIssuer = false</c> outside a
    /// Development environment. For an application that validates the issuer itself, such as a
    /// multi-tenant API with one issuer per tenant
    /// (<c>TokenValidationParameters.IssuerValidator</c>, or a check in <c>OnTokenValidated</c>).
    /// Without such a check, a token from any issuer whose key the metadata lists is accepted.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="reason">Where the issuer is validated instead (e.g. <c>"per-tenant IssuerValidator"</c>).</param>
    public static IServiceCollection AcknowledgeDisabledJwtIssuerValidation(this IServiceCollection services, string reason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        services.AddSingleton(new PortaJwtIssuerValidationAcknowledgement(reason));
        return services;
    }
}

internal sealed record PortaHttpIdpMetadataAcknowledgement(string Reason);

internal sealed record PortaJwtIssuerValidationAcknowledgement(string Reason);
