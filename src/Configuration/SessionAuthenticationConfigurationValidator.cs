using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Configuration;

/// <summary>
/// Validates <see cref="SessionAuthenticationConfiguration"/> at startup so a
/// misconfigured BFF fails on boot instead of on the first OIDC redirect, where
/// the error surface is just an opaque IdP-side complaint.
///
/// Wired in <see cref="b17s.Porta.Extensions.AuthenticationServiceExtensions"/>
/// via <c>AddSingleton&lt;IValidateOptions&lt;SessionAuthenticationConfiguration&gt;&gt;</c>;
/// the options pipeline runs all registered validators the first time
/// <c>IOptions&lt;T&gt;.Value</c> is resolved, throwing
/// <see cref="OptionsValidationException"/> with the accumulated errors.
/// </summary>
internal sealed class SessionAuthenticationConfigurationValidator
    : IValidateOptions<SessionAuthenticationConfiguration>
{
    public ValidateOptionsResult Validate(string? name, SessionAuthenticationConfiguration options)
    {
        var errors = new List<string>();

        // Scope null falls back to the default; any other value is sent as written. Without
        // `openid` the request is plain OAuth: the IdP returns no ID token and the OpenID Connect
        // handler fails every sign-in, while the application starts without a complaint.
        // Compared case-insensitively so that a value some IdP may have accepted is not refused.
        if (options.Scope is not null
            && !options.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Contains("openid", StringComparer.OrdinalIgnoreCase))
        {
            errors.Add(
                $"SessionAuthentication.Scope must contain 'openid' (scopes are separated by spaces). " +
                $"Got: '{options.Scope}'. Without it the IdP issues no ID token and every sign-in fails.");
        }

        // Authority is treated opaquely: the configured value is what we send to the IdP and
        // compare byte-for-byte against the iss claim (RFC 7519). We do not normalise the
        // trailing slash because IdPs are strict about which form they emit, and silently
        // trimming or appending would shift drift from config-time to token-validation-time.
        // Validate only that the value is parseable as an absolute http(s) URL.
        if (string.IsNullOrWhiteSpace(options.Authority))
        {
            errors.Add("SessionAuthentication.Authority is required.");
        }
        else if (!Uri.TryCreate(options.Authority, UriKind.Absolute, out var authorityUri)
            || (authorityUri.Scheme != Uri.UriSchemeHttp && authorityUri.Scheme != Uri.UriSchemeHttps))
        {
            errors.Add(
                $"SessionAuthentication.Authority must be an absolute http(s) URL. " +
                $"Got: '{options.Authority}'.");
        }

        if (string.IsNullOrWhiteSpace(options.ClientId))
        {
            errors.Add("SessionAuthentication.ClientId is required.");
        }

        // ClientSecret is mandatory for the confidential-client / authorization-code
        // flow that the BFF runs by default. A public client would not be running
        // server-side with a session store, so an empty secret here is always a
        // misconfiguration rather than an intentional public-client choice.
        if (string.IsNullOrWhiteSpace(options.ClientSecret))
        {
            errors.Add("SessionAuthentication.ClientSecret is required for confidential-client flows.");
        }

        if (options.SessionTimeoutInMin <= 0)
        {
            errors.Add(
                $"SessionAuthentication.SessionTimeoutInMin must be > 0. " +
                $"Got: {options.SessionTimeoutInMin}.");
        }

        if (options.Cookie is null)
        {
            errors.Add("SessionAuthentication.Cookie must be set.");
        }

        else
        {
            if (!IsValidSecurePolicy(options.Cookie.SecurePolicy))
            {
                errors.Add(
                    $"SessionAuthentication.Cookie.SecurePolicy '{options.Cookie.SecurePolicy}' " +
                    "is not a valid value. Expected one of: Always, SameAsRequest, None.");
            }
            if (!IsValidSameSite(options.Cookie.SameSite))
            {
                errors.Add(
                    $"SessionAuthentication.Cookie.SameSite '{options.Cookie.SameSite}' " +
                    "is not a valid value. Expected one of: Strict, Lax, None.");
            }
            // SameSite=None requires Secure=Always: browsers silently drop SameSite=None
            // cookies that are not Secure, and any HTTP downgrade would expose the cookie.
            // Validate only when both individual fields are well-formed so consumers don't
            // see both "invalid value" and "incompatible combination" errors at once.
            if (IsValidSameSite(options.Cookie.SameSite)
                && IsValidSecurePolicy(options.Cookie.SecurePolicy)
                && options.Cookie.SameSite == SameSiteMode.None
                && options.Cookie.SecurePolicy != CookieSecurePolicy.Always)
            {
                errors.Add(
                    "SessionAuthentication.Cookie.SameSite='None' requires " +
                    "SessionAuthentication.Cookie.SecurePolicy='Always'. " +
                    $"Got SecurePolicy='{options.Cookie.SecurePolicy}'. Browsers drop " +
                    "SameSite=None cookies that are not marked Secure, and HTTP downgrade " +
                    "would expose the cookie. Either set SecurePolicy=Always or switch " +
                    "SameSite to Lax/Strict.");
            }
            if (options.Cookie.ExpireTimeSpanMinutes <= 0)
            {
                errors.Add(
                    $"SessionAuthentication.Cookie.ExpireTimeSpanMinutes must be > 0. " +
                    $"Got: {options.Cookie.ExpireTimeSpanMinutes}.");
            }
        }

        if (options.Challenge is null)
        {
            errors.Add("SessionAuthentication.Challenge must be set.");
        }
        else
        {
            if (!Enum.IsDefined(options.Challenge.Mode))
            {
                errors.Add($"SessionAuthentication.Challenge.Mode '{options.Challenge.Mode}' is not valid.");
            }

            if (options.Challenge.LoginPath is { } loginPath
                && (!loginPath.StartsWith('/') || loginPath.StartsWith("//", StringComparison.Ordinal)))
            {
                errors.Add("SessionAuthentication.Challenge.LoginPath must be a local absolute path beginning with one '/'.");
            }
        }

        if (options.SignInFailure is null)
        {
            errors.Add("SessionAuthentication.SignInFailure must be set.");
        }
        else if (options.SignInFailure.ErrorPath is { } errorPath
            && (!Middleware.RedirectUriValidation.IsSafeRelativeUri(errorPath)
                || errorPath.Any(static c => c is < (char)0x21 or > (char)0x7E)))
        {
            // Printable ASCII only: the path is written to a Location header as-is, and the
            // server rejects any other character there - at the moment a sign-in has just failed.
            errors.Add(
                "SessionAuthentication.SignInFailure.ErrorPath must be a local absolute path beginning with one '/' " +
                "and consist of printable ASCII characters only (percent-encode anything else).");
        }

        // KeyManagementOptions.NewKeyLifetime rejects lifetimes under one week, but only
        // when the value is applied - deep inside Data Protection key management on the
        // first protect/unprotect. Surface it here instead, where the message can point
        // at the actual config knob.
        if (options.DataProtection is null)
        {
            errors.Add("SessionAuthentication.DataProtection must be set.");
        }
        else if (options.DataProtection.KeyLifetimeDays < 7)
        {
            errors.Add(
                $"SessionAuthentication.DataProtection.KeyLifetimeDays must be >= 7. " +
                $"Got: {options.DataProtection.KeyLifetimeDays}. ASP.NET Core Data Protection " +
                "requires a new-key lifetime of at least one week.");
        }

        if (string.IsNullOrWhiteSpace(options.CookieName))
        {
            errors.Add("SessionAuthentication.CookieName is required.");
        }

        if (options.SessionKeys is null)
        {
            errors.Add("SessionAuthentication.SessionKeys must be set.");
        }

        // The OIDC handler refuses an http authority unless RequireHttpsMetadata is off, but only
        // when its options are first built - at the first request that touches the scheme.
        if (options.RequireHttpsMetadata
            && Uri.TryCreate(options.Authority, UriKind.Absolute, out var httpAuthority)
            && httpAuthority.Scheme == Uri.UriSchemeHttp)
        {
            errors.Add(
                "SessionAuthentication.Authority uses http while RequireHttpsMetadata is true. " +
                "Use an https authority (or, for local development only, set RequireHttpsMetadata=false).");
        }

        if (options.Resilience is null)
        {
            errors.Add("SessionAuthentication.Resilience must be set.");
        }
        else
        {
            // The resilience pipeline validates this itself, but only when the token client is
            // first built - on the first token call rather than at startup.
            if (options.Resilience.EnableCircuitBreaker)
            {
                var breaker = options.Resilience;
                if (breaker.RequestTimeoutSeconds > 0
                    && breaker.CircuitBreakerSamplingDurationSeconds < breaker.RequestTimeoutSeconds * 2)
                {
                    errors.Add(
                        $"SessionAuthentication.Resilience.CircuitBreakerSamplingDurationSeconds must be at least " +
                        $"twice RequestTimeoutSeconds ({breaker.RequestTimeoutSeconds * 2}). " +
                        $"Got: {breaker.CircuitBreakerSamplingDurationSeconds}.");
                }
            }

            if (options.Resilience.RequestTimeoutSeconds <= 0)
            {
                errors.Add(
                    $"SessionAuthentication.Resilience.RequestTimeoutSeconds must be > 0. " +
                    $"Got: {options.Resilience.RequestTimeoutSeconds}.");
            }
            // Polly rejects MaxRetryAttempts < 1 when the token pipeline is first
            // built, which would surface as an OptionsValidationException on the
            // first token call instead of at startup. Only validated when retries
            // are enabled - with EnableRetry=false the value is never applied.
            if (options.Resilience.EnableRetry && options.Resilience.MaxRetryAttempts < 1)
            {
                errors.Add(
                    $"SessionAuthentication.Resilience.MaxRetryAttempts must be >= 1 when " +
                    $"EnableRetry is true. Got: {options.Resilience.MaxRetryAttempts}. " +
                    "Set EnableRetry=false to disable retries.");
            }
        }

        return errors.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(errors);
    }

    private static bool IsValidSecurePolicy(CookieSecurePolicy value) =>
        Enum.IsDefined(value);

    // Unspecified omits the attribute and leaves the policy to the browser default.
    private static bool IsValidSameSite(SameSiteMode value) =>
        value is SameSiteMode.Strict or SameSiteMode.Lax or SameSiteMode.None;
}
