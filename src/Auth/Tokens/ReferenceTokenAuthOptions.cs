namespace b17s.Porta.Auth.Tokens;

/// <summary>
/// Configuration options for reference token authentication
/// </summary>
public sealed class ReferenceTokenAuthOptions
{
    /// <summary>
    /// Header name containing the token (default: "Authorization")
    /// </summary>
    public string TokenHeaderName { get; set; } = "Authorization";

    /// <summary>
    /// Token prefix in the header (default: "Bearer ").
    /// Matched case-insensitively (ordinal), since RFC 7235 authentication
    /// scheme names are case-insensitive.
    /// </summary>
    public string TokenPrefix { get; set; } = "Bearer ";

    /// <summary>
    /// OIDC authority URL for introspection endpoint discovery
    /// </summary>
    public string Authority { get; set; } = string.Empty;

    /// <summary>
    /// Whether to require HTTPS for the OIDC metadata endpoint used to discover the introspection
    /// endpoint (default: true). Set to false only for local development against a non-HTTPS IdP.
    /// <para>
    /// A reference-token-only BFF controls plain-http discovery through this option without having
    /// to reach into the session-auth configuration type. The shared discovery layer requires HTTPS
    /// only while <em>both</em> this option and
    /// <see cref="b17s.Porta.Configuration.SessionAuthenticationConfiguration.RequireHttpsMetadata"/>
    /// ask for it; if either opts out, plain http is allowed for all discovery fetches. Because both
    /// default to true, each single-frontend BFF is driven by whichever path it configured (the other
    /// stays at the secure default), while in production - where no path opts out - HTTPS stays enforced.
    /// </para>
    /// </summary>
    public bool RequireHttpsMetadata { get; set; } = true;

    /// <summary>
    /// Client ID for introspection authentication
    /// </summary>
    public string ClientId { get; set; } = string.Empty;

    /// <summary>
    /// Client secret for introspection authentication
    /// </summary>
    public string ClientSecret { get; set; } = string.Empty;

    /// <summary>
    /// Whether to use HTTP Basic authentication for introspection (default: true)
    /// If false, client_id and client_secret will be sent in the request body.
    /// Ignored when <see cref="PrivateKeyJwt"/> is configured.
    /// </summary>
    public bool UseBasicAuthForIntrospection { get; set; } = true;

    /// <summary>
    /// <c>private_key_jwt</c> client authentication for the introspection call (RFC 7523 §2.2).
    /// When a key is configured, a short-lived signed client assertion is sent as
    /// <c>client_assertion</c> in the form body instead of a client secret.
    /// <para>
    /// Mutually exclusive with <see cref="ClientSecret"/>. <see cref="ClientId"/> is required unless the key
    /// is a Zitadel key file (which carries its own client id; <see cref="ClientId"/> must then be empty or
    /// match). The assertion audience defaults to the issuer from discovery.
    /// </para>
    /// </summary>
    public PrivateKeyJwtOptions PrivateKeyJwt { get; set; } = new();

    /// <summary>
    /// Token type hint for introspection (e.g., "access_token", "refresh_token")
    /// </summary>
    public string? TokenTypeHint { get; set; } = "access_token";

    /// <summary>
    /// Default cache duration for introspection results (default: 5 minutes)
    /// </summary>
    public TimeSpan DefaultCacheDuration { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Longest time an active introspection result is cached (default: 5 minutes). A token
    /// revoked at the IdP is accepted until its cached result runs out, so this is also the
    /// upper bound on how long a revocation takes to reach this application.
    /// </summary>
    public TimeSpan MaxCacheDuration { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Cache duration for negative introspection results - tokens the IdP reports as
    /// inactive, or whose response fails audience/issuer binding (default: 30 seconds).
    /// <para>
    /// Without negative caching, every request bearing a revoked or unknown token re-hits
    /// the introspection endpoint, letting an attacker spray random tokens to amplify load
    /// on the IdP. Setting this to <see cref="TimeSpan.Zero"/> disables negative caching.
    /// Keep the value short so a token that becomes valid (e.g. issuance race) is not
    /// rejected for long.
    /// </para>
    /// </summary>
    public TimeSpan NegativeCacheDuration { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Expected audience values. When <see cref="ValidateAudience"/> is true, the introspection
    /// response's <c>aud</c> claim must match one of these values; otherwise the token is rejected.
    /// Without this binding, any active token issued by the same authority for any other relying
    /// party would be accepted by this BFF (RFC 7662 audience confusion).
    /// </summary>
    public IList<string> ValidAudiences { get; set; } = [];

    /// <summary>
    /// Allow-list of <c>client_id</c> values that may have minted tokens accepted by this BFF.
    /// When non-empty, the introspection response's <c>client_id</c> claim must appear in this list.
    /// Use as an alternative or supplement to <see cref="ValidAudiences"/> when the IdP returns
    /// <c>client_id</c> but no <c>aud</c>.
    /// </summary>
    public IList<string> ValidClientIds { get; set; } = [];

    /// <summary>
    /// Expected issuer values. When <see cref="ValidateIssuer"/> is true, the introspection response's
    /// <c>iss</c> claim must match one of these values (or <see cref="Authority"/> when this list is empty).
    /// </summary>
    public IList<string> ValidIssuers { get; set; } = [];

    /// <summary>
    /// Whether to validate the <c>aud</c>/<c>client_id</c> claims on introspection responses (default: true).
    /// Disabling this re-introduces the audience-confusion class of vulnerability and is only safe when
    /// the introspection endpoint is dedicated to a single relying party.
    /// </summary>
    public bool ValidateAudience { get; set; } = true;

    /// <summary>
    /// Whether to validate the <c>iss</c> claim on introspection responses (default: true).
    /// </summary>
    public bool ValidateIssuer { get; set; } = true;
}
