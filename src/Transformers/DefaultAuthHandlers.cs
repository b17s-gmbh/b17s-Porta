using System.Net.Http.Headers;
using System.Text;

using b17s.Porta.Auth.Discovery;
using b17s.Porta.Auth.Tokens;
using b17s.Porta.Configuration;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Transformers;

/// <summary>
/// Built-in backend auth handler that adds no authentication.
/// Use for public APIs that don't require authentication.
/// </summary>
public sealed class NoneAuthHandler : IBackendAuthHandler
{
    /// <inheritdoc/>
    public string PolicyName => BackendAuthPolicies.None;

    /// <inheritdoc/>
    public Task ApplyAuthAsync(HttpRequestMessage request, BackendAuthContext context)
        // No authentication applied
        => Task.CompletedTask;
}

/// <summary>
/// Built-in backend auth handler that forwards the user's Bearer token.
/// Use for backends that accept the same OAuth tokens as the BFF.
/// </summary>
public sealed class BearerTokenAuthHandler(ILogger<BearerTokenAuthHandler> logger) : IBackendAuthHandler
{
    /// <inheritdoc/>
    public string PolicyName => BackendAuthPolicies.BearerToken;

    /// <inheritdoc/>
    public Task ApplyAuthAsync(HttpRequestMessage request, BackendAuthContext context)
    {
        if (string.IsNullOrEmpty(context.AccessToken))
        {
            // Fail closed. Sending the request without a credential turns a call on behalf of a
            // user into an anonymous one, and a backend that also serves anonymous callers answers
            // it - with other data than the user is entitled to, and no error anywhere.
            // Anonymous callers of an optional-auth endpoint never get here: their backend leg
            // is downgraded to None before the handler is picked.
            //
            // Deliberately not a BackendAuthConfigurationException, which BasicAuth and ApiKey
            // throw: BackendCaller reports that one as a configuration error (500) and every
            // other exception as a failed authentication (401). A missing user token is the
            // second kind - it belongs to this caller's sign-in, not to the deployment.
            // Changing the exception type changes the status.
            throw new InvalidOperationException("BearerToken policy requested but no access token is available.");
        }

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", context.AccessToken);
        logger.LogDebug("Forwarding Bearer token to backend");
        return Task.CompletedTask;
    }
}

/// <summary>
/// Built-in backend auth handler that applies HTTP Basic authentication using
/// credentials configured via <see cref="BackendServiceOptions"/>.
/// Per-backend credentials are resolved from <see cref="BackendServiceOptions.Backends"/>
/// using <see cref="BackendRequest.BackendName"/>. A request that names a backend with no
/// matching entry fails the call unless
/// <see cref="BackendServiceOptions.AllowGlobalBasicAuthFallback"/> is set; an unnamed request
/// always uses the global <see cref="BackendServiceOptions.BasicAuth"/> default.
/// </summary>
public sealed class BasicAuthHandler(
    IOptions<BackendServiceOptions> options,
    ILogger<BasicAuthHandler> logger) : IBackendAuthHandler
{
    private readonly BackendServiceOptions _options = options.Value;

    /// <inheritdoc/>
    public string PolicyName => BackendAuthPolicies.BasicAuth;

    /// <inheritdoc/>
    public Task ApplyAuthAsync(HttpRequestMessage request, BackendAuthContext context)
    {
        var backendName = context.BackendRequest.BackendName;
        var credentials = ResolveCredentials(backendName);

        if (!string.IsNullOrEmpty(credentials.Username))
        {
            if (string.IsNullOrEmpty(credentials.Password))
            {
                // Still sent (some backends accept blank passwords), but almost always a
                // misconfiguration - surface it rather than silently shipping "user:".
                logger.LogWarning(
                    "BasicAuth for backend '{Backend}' has a username but an empty password",
                    backendName ?? "<default>");
            }

            var encoded = Convert.ToBase64String(
                Encoding.UTF8.GetBytes($"{credentials.Username}:{credentials.Password}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", encoded);
            logger.LogDebug("Adding Basic Auth to backend request for backend '{Backend}'", backendName ?? "<default>");
        }
        else
        {
            // Fail closed. The endpoint declares that the backend is called with a credential;
            // sending the request without one lets a backend that also serves anonymous callers
            // answer it, and the misconfiguration goes unnoticed.
            throw new BackendAuthConfigurationException(
                $"BasicAuth policy requested for backend '{backendName ?? "<default>"}', but no credentials are " +
                "configured. Set BackendService:BasicAuth, or BackendService:Backends:<name> for a named backend " +
                "(BackendService:AllowGlobalBasicAuthFallback shares the global default with named backends).");
        }

        return Task.CompletedTask;
    }

    private BasicAuthOptions ResolveCredentials(string? backendName)
    {
        // Per-backend credentials always win.
        if (!string.IsNullOrEmpty(backendName)
            && _options.Backends.TryGetValue(backendName, out var perBackend)
            && !string.IsNullOrEmpty(perBackend.Username))
        {
            return perBackend;
        }

        // A request that explicitly names a backend but has no matching per-backend entry is
        // ambiguous. Falling back to the global default would forward credentials that may belong
        // to a different host. Fail closed unless the consumer opted into the shared-global fallback.
        if (!string.IsNullOrEmpty(backendName) && !_options.AllowGlobalBasicAuthFallback)
        {
            logger.LogWarning(
                "BasicAuth requested for backend '{Backend}' which has no per-backend credentials; " +
                "not falling back to the global default (set BackendServiceOptions.AllowGlobalBasicAuthFallback " +
                "to true to allow this). The backend call fails.",
                backendName);
            return new BasicAuthOptions();
        }

        // No backend name (single-backend / default config) or fallback explicitly allowed.
        return _options.BasicAuth;
    }
}

/// <summary>
/// Built-in backend auth handler that sends a fixed API key configured via
/// <see cref="BackendServiceOptions"/>. By default the key is sent as
/// <c>Authorization: Bearer &lt;token&gt;</c>; <see cref="ApiKeyOptions.Scheme"/> changes the
/// scheme (e.g. <c>Token</c>, <c>ApiKey</c>), and <see cref="ApiKeyOptions.HeaderName"/> switches
/// to a raw custom header (e.g. <c>X-Api-Key: &lt;token&gt;</c>) instead.
/// Per-backend keys are resolved from <see cref="BackendServiceOptions.ApiKeys"/> using
/// <see cref="BackendRequest.BackendName"/>. A request that names a backend with no matching
/// entry fails the call unless
/// <see cref="BackendServiceOptions.AllowGlobalApiKeyFallback"/> is set; an unnamed request
/// always uses the global <see cref="BackendServiceOptions.ApiKey"/> default.
/// Like BasicAuth, this is the BFF's own credential - it never carries the caller's identity,
/// so it is valid on every endpoint auth mode and needs no trusted-host allow-listing.
/// </summary>
public sealed class ApiKeyAuthHandler(
    IOptions<BackendServiceOptions> options,
    ILogger<ApiKeyAuthHandler> logger) : IBackendAuthHandler
{
    private readonly BackendServiceOptions _options = options.Value;

    /// <inheritdoc/>
    public string PolicyName => BackendAuthPolicies.ApiKey;

    /// <inheritdoc/>
    public Task ApplyAuthAsync(HttpRequestMessage request, BackendAuthContext context)
    {
        var backendName = context.BackendRequest.BackendName;
        var key = ResolveKey(backendName);

        if (string.IsNullOrEmpty(key?.Token))
        {
            // Fail closed, as BearerToken and BasicAuth do: a request without the key is one
            // many backends answer as anonymous.
            throw new BackendAuthConfigurationException(
                $"ApiKey policy requested for backend '{backendName ?? "<default>"}', but no key is configured. " +
                "Set BackendService:ApiKey, or BackendService:ApiKeys:<name> for a named backend " +
                "(BackendService:AllowGlobalApiKeyFallback shares the global default with named backends).");
        }

        if (!string.IsNullOrEmpty(key.HeaderName))
        {
            // Replace rather than append: a client-forwarded header of the same name must never
            // ride alongside (or ahead of) the configured key.
            request.Headers.Remove(key.HeaderName);
            if (!request.Headers.TryAddWithoutValidation(key.HeaderName, key.Token))
            {
                throw new BackendAuthConfigurationException(
                    $"ApiKey header '{key.HeaderName}' for backend '{backendName ?? "<default>"}' is not a valid request header.");
            }
            logger.LogDebug(
                "Adding API key header '{Header}' to backend request for backend '{Backend}'",
                key.HeaderName, backendName ?? "<default>");
        }
        else
        {
            var scheme = string.IsNullOrWhiteSpace(key.Scheme) ? "Bearer" : key.Scheme;
            request.Headers.Authorization = new AuthenticationHeaderValue(scheme, key.Token);
            logger.LogDebug(
                "Adding API key Authorization ({Scheme}) to backend request for backend '{Backend}'",
                scheme, backendName ?? "<default>");
        }

        return Task.CompletedTask;
    }

    private ApiKeyOptions? ResolveKey(string? backendName)
    {
        // Per-backend keys always win; a placeholder entry with no token is not authoritative.
        if (!string.IsNullOrEmpty(backendName)
            && _options.ApiKeys.TryGetValue(backendName, out var perBackend)
            && !string.IsNullOrEmpty(perBackend.Token))
        {
            return perBackend;
        }

        // A request that explicitly names a backend but has no matching per-backend entry is
        // ambiguous. Falling back to the global default would forward a key that may belong to a
        // different host. Fail closed unless the consumer opted into the shared-global fallback.
        if (!string.IsNullOrEmpty(backendName) && !_options.AllowGlobalApiKeyFallback)
        {
            logger.LogWarning(
                "ApiKey requested for backend '{Backend}' which has no per-backend key; not falling " +
                "back to the global default (set BackendServiceOptions.AllowGlobalApiKeyFallback to " +
                "true to allow this). The backend call fails.",
                backendName);
            return null;
        }

        return _options.ApiKey;
    }
}

/// <summary>
/// Built-in backend auth handler that authenticates with the BFF's OWN OAuth identity via the
/// client-credentials grant (RFC 6749 §4.4): it mints an access token from the configured token
/// endpoint and sends it as a Bearer credential. No user is involved - the token represents the
/// BFF itself - so the policy is valid on every endpoint auth mode and needs no trusted-host
/// allow-listing.
/// </summary>
/// <remarks>
/// Configuration is deliberately separate from <c>SessionAuthentication</c>: the machine-to-machine
/// client lives under <see cref="BackendServiceOptions.ClientCredentials"/> (global default) /
/// <see cref="BackendServiceOptions.ClientCredentialsBackends"/> (per-backend, keyed by
/// <see cref="BackendRequest.BackendName"/>), each requiring <c>TokenEndpoint</c>, <c>ClientId</c>
/// and <c>ClientSecret</c> or <c>PrivateKeyJwt</c>, with optional <c>Scope</c> / <c>Audience</c>. A named backend without
/// its own entry fails closed as a configuration error unless
/// <see cref="BackendServiceOptions.AllowGlobalClientCredentialsFallback"/> is set. Tokens are
/// cached process-wide by <see cref="IClientCredentialsTokenService"/> until shortly before expiry;
/// acquisition failures surface as backend-auth failures and are never cached.
/// </remarks>
public sealed class ClientCredentialsAuthHandler(
    IOptions<BackendServiceOptions> options,
    IClientCredentialsTokenService tokenService,
    ILogger<ClientCredentialsAuthHandler> logger) : IBackendAuthHandler
{
    private readonly BackendServiceOptions _options = options.Value;

    /// <inheritdoc/>
    public string PolicyName => BackendAuthPolicies.ClientCredentials;

    /// <inheritdoc/>
    public async Task ApplyAuthAsync(HttpRequestMessage request, BackendAuthContext context)
    {
        var backendName = context.BackendRequest.BackendName;
        var (config, configPath) = ResolveConfiguration(backendName);
        var usePrivateKeyJwt = config.PrivateKeyJwt.IsConfigured;

        string token;
        try
        {
            // ForceFreshCredential is set by BackendCaller's mint-fresh-on-401 retry: the cached
            // token was rejected by the backend, so bypass the cache and mint a fresh one.
            token = await tokenService.GetTokenAsync(
                new ClientCredentialsTokenRequest
                {
                    TokenEndpoint = config.TokenEndpoint,
                    ClientId = config.ClientId,
                    ClientSecret = usePrivateKeyJwt ? string.Empty : config.ClientSecret,
                    PrivateKeyJwt = usePrivateKeyJwt ? config.PrivateKeyJwt : null,
                    Scope = config.Scope,
                    Audience = config.Audience,
                },
                context.ForceFreshCredential,
                context.CancellationToken);
        }
        catch (ClientCredentialsConfigurationException ex)
        {
            // An unusable key is an operator problem (5xx-class), not a credential rejection.
            throw new BackendAuthConfigurationException($"{configPath}: {ex.Message}");
        }

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        logger.LogDebug(
            "Applied client-credentials auth for backend '{Backend}' ({ConfigPath})",
            backendName ?? "<default>", configPath);
    }

    private (ClientCredentialsOptions Config, string ConfigPath) ResolveConfiguration(string? backendName)
    {
        // Per-backend entries always win when present.
        if (!string.IsNullOrEmpty(backendName)
            && _options.ClientCredentialsBackends.TryGetValue(backendName, out var perBackend))
        {
            var perBackendPath = $"BackendService:ClientCredentialsBackends:{backendName}";
            Validate(perBackend, perBackendPath);
            return (perBackend, perBackendPath);
        }

        // A request that names a backend with no per-backend entry must not silently mint a token
        // with the global client, whose scopes may grant more than this backend should receive.
        // As with BasicAuth/ApiKey, a missing client-credentials
        // config is loud: the backend requires a token, so the call can never succeed anyway.
        if (!string.IsNullOrEmpty(backendName) && !_options.AllowGlobalClientCredentialsFallback)
        {
            throw new BackendAuthConfigurationException(
                $"ClientCredentials policy requested for backend '{backendName}', which has no " +
                "BackendService:ClientCredentialsBackends entry. Add one, or set " +
                "BackendService:AllowGlobalClientCredentialsFallback to true to share the global default.");
        }

        const string globalPath = "BackendService:ClientCredentials";
        Validate(_options.ClientCredentials, globalPath);
        return (_options.ClientCredentials, globalPath);
    }

    // Checks the configuration's shape only. The private_key_jwt key itself is loaded (and a Zitadel
    // key file's client id resolved) by the token service, whose failures ApplyAuthAsync translates.
    private static void Validate(ClientCredentialsOptions config, string configPath)
    {
        var usePrivateKeyJwt = config.PrivateKeyJwt.IsConfigured;

        var missing = new List<string>(3);
        if (string.IsNullOrEmpty(config.TokenEndpoint)) missing.Add(nameof(config.TokenEndpoint));
        // With private_key_jwt the client id may come from a Zitadel key file.
        if (!usePrivateKeyJwt && string.IsNullOrEmpty(config.ClientId)) missing.Add(nameof(config.ClientId));
        if (!usePrivateKeyJwt && string.IsNullOrEmpty(config.ClientSecret)) missing.Add($"{nameof(config.ClientSecret)} or {nameof(config.PrivateKeyJwt)}");

        if (missing.Count > 0)
        {
            throw new BackendAuthConfigurationException(
                $"ClientCredentials policy selected but {configPath} is incomplete: " +
                $"[{string.Join(", ", missing)}] not configured.");
        }

        if (usePrivateKeyJwt && !string.IsNullOrEmpty(config.ClientSecret))
        {
            throw new BackendAuthConfigurationException(
                $"{configPath} configures both ClientSecret and PrivateKeyJwt; configure exactly one.");
        }
    }
}

/// <summary>
/// Built-in backend auth handler that exchanges the user's access token (RFC 8693)
/// for a backend-specific token and applies it as a Bearer credential.
/// </summary>
/// <remarks>
/// Audience resolution order:
/// <list type="number">
/// <item><description><c>BackendRequest.TokenExchangeAudience</c> (set via <c>WithTokenExchange(audience)</c>)</description></item>
/// <item><description><c>BackendServiceOptions.TokenExchangeAudiences[BackendName]</c> (per-backend default)</description></item>
/// <item><description><c>BackendServiceOptions.DefaultTokenExchangeAudience</c> (global default)</description></item>
/// </list>
/// The handler requires <see cref="IApiTokenService"/> to be registered - this happens automatically
/// when <c>AddPortaAuthentication()</c> is called. Without it, the handler
/// throws and the backend caller answers with a 500 configuration error.
/// <para>
/// The underlying <see cref="ITokenExchangeService"/> needs the IdP token endpoint plus client
/// credentials. The handler resolves the token endpoint from the OIDC discovery document at
/// <see cref="SessionAuthenticationConfiguration.Authority"/> and the client id/secret from the same
/// session configuration, so endpoints that merely declare the policy (e.g. <c>.WithTokenExchange(audience)</c>)
/// work without restating the IdP wiring. When <see cref="IDiscoveryService"/> or the session
/// configuration are not registered (Porta core used without authentication), it falls back to whatever
/// the consumer pre-populated on the <see cref="ApiConfiguration"/>.
/// </para>
/// </remarks>
public sealed class TokenExchangeAuthHandler(
    IOptions<BackendServiceOptions> options,
    ILogger<TokenExchangeAuthHandler> logger,
    IHttpContextAccessor? httpContextAccessor = null,
    IDiscoveryService? discoveryService = null,
    IOptions<SessionAuthenticationConfiguration>? sessionConfig = null) : IBackendAuthHandler
{
    private readonly BackendServiceOptions _options = options.Value;
    private readonly SessionAuthenticationConfiguration? _sessionConfig = sessionConfig?.Value;

    /// <inheritdoc/>
    public string PolicyName => BackendAuthPolicies.TokenExchange;

    /// <inheritdoc/>
    public async Task ApplyAuthAsync(HttpRequestMessage request, BackendAuthContext context)
    {
        // Static configuration / dependency failures below throw BackendAuthConfigurationException
        // (a 5xx-class operator problem) so BackendCaller does not mislabel them as a user 401.
        var httpContext = httpContextAccessor?.HttpContext
            ?? throw new BackendAuthConfigurationException("Token exchange requested but no HttpContext is available.");

        // This handler is a singleton; resolve the scoped IApiTokenService from the current request
        // scope rather than the constructor, which would be a captive dependency.
        var apiTokenService = httpContext.RequestServices?.GetService<IApiTokenService>()
            ?? throw new BackendAuthConfigurationException(
                "Token exchange requested but IApiTokenService is not registered. " +
                "Call AddPortaAuthentication() to enable token exchange.");

        var backendRequest = context.BackendRequest;
        var audience = ResolveAudience(backendRequest);
        if (string.IsNullOrEmpty(audience))
        {
            throw new BackendAuthConfigurationException(
                "Token exchange policy was selected but no audience is configured. " +
                "Set one via .WithTokenExchange(audience), BackendServiceOptions.TokenExchangeAudiences[backendName], " +
                "or BackendServiceOptions.DefaultTokenExchangeAudience.");
        }

        var apiConfig = new ApiConfiguration
        {
            ApiAudience = audience,
            // A label for logs and traces only (the token cache is keyed by audience). Without
            // the query string, which can carry search terms or identifiers.
            ApiPath = WithoutQuery(backendRequest.Url),
            ClientId = _sessionConfig?.ClientId,
            ClientSecret = _sessionConfig?.ClientSecret,
            TokenEndpoint = await ResolveTokenEndpointAsync(context.CancellationToken)
        };

        var accessToken = await apiTokenService.GetApiTokenAsync(
            httpContext,
            apiConfig,
            context.AccessToken,
            context.CancellationToken);

        if (string.IsNullOrEmpty(accessToken))
        {
            // Fail closed - forwarding "Authorization: Bearer " (empty) is treated as
            // anonymous by many backends and silently downgrades the user's permissions.
            throw new InvalidOperationException("Token exchange failed to produce a token.");
        }

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        logger.LogDebug("Applied token exchange auth for audience: {Audience}", audience);
    }

    private static string WithoutQuery(string url)
    {
        var cut = url.IndexOfAny(['?', '#']);
        return cut < 0 ? url : url[..cut];
    }

    private string? ResolveAudience(BackendRequest request)
    {
        if (!string.IsNullOrEmpty(request.TokenExchangeAudience))
        {
            return request.TokenExchangeAudience;
        }

        if (!string.IsNullOrEmpty(request.BackendName)
            && _options.TokenExchangeAudiences.TryGetValue(request.BackendName, out var perBackend)
            && !string.IsNullOrEmpty(perBackend))
        {
            return perBackend;
        }

        return _options.DefaultTokenExchangeAudience;
    }

    /// <summary>
    /// Resolves the IdP token endpoint from the OIDC discovery document at the configured
    /// authority. Returns <c>null</c> when discovery or the session configuration is unavailable,
    /// or the authority is unset - leaving <see cref="ApiConfiguration.TokenEndpoint"/> empty so
    /// <see cref="ITokenExchangeService"/> surfaces the standard "token endpoint must be configured"
    /// failure rather than silently forwarding an unexchanged token.
    /// </summary>
    private async Task<string?> ResolveTokenEndpointAsync(CancellationToken cancellationToken)
    {
        var authority = _sessionConfig?.Authority;
        if (discoveryService is null || string.IsNullOrEmpty(authority))
        {
            return null;
        }

        var configuration = await discoveryService.GetConfigurationAsync(authority, cancellationToken);
        return configuration?.TokenEndpoint;
    }
}

/// <summary>
/// Thrown by a backend auth handler when it cannot apply authentication because of a server-side
/// configuration or dependency problem (e.g. token exchange selected with no audience configured, or
/// <c>IApiTokenService</c> not registered) - as opposed to a genuine rejection of the user's
/// credentials. The backend caller maps this to <see cref="BackendErrorType.ConfigurationError"/>
/// (a 5xx-class result) so operators aren't misled into chasing a user-auth failure.
/// Derives from <see cref="InvalidOperationException"/> for backwards compatibility with callers that
/// already catch that type.
/// </summary>
public sealed class BackendAuthConfigurationException(string message) : InvalidOperationException(message);
