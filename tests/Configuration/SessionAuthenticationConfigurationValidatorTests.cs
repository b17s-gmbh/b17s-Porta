using b17s.Porta.Configuration;
using b17s.Porta.Extensions;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Configuration;

/// <summary>
/// Regression tests for the option validator that gates session-auth startup.
/// Covers required-field and range checks (Authority, ClientId, ClientSecret,
/// timeouts, key lifetime) plus the SameSite=None &rArr; SecurePolicy=Always
/// cross-field rule: browsers silently drop SameSite=None cookies that are not
/// Secure, and HTTP downgrade would expose the cookie if SecurePolicy were
/// SameAsRequest or None.
/// </summary>
public class SessionAuthenticationConfigurationValidatorTests
{
    private static SessionAuthenticationConfiguration ValidBaseline() => new()
    {
        Authority = "https://idp.example.com",
        ClientId = "bff",
        ClientSecret = "shh",
        SessionTimeoutInMin = 60,
        Cookie = new CookieSecurityConfiguration
        {
            SameSite = SameSiteMode.Strict,
            SecurePolicy = CookieSecurePolicy.Always,
            ExpireTimeSpanMinutes = 60,
        },
    };

    private static ValidateOptionsResult Validate(SessionAuthenticationConfiguration options)
        => new SessionAuthenticationConfigurationValidator().Validate(name: null, options);

    [Fact]
    public void Baseline_SecureDefaults_IsValid()
    {
        var result = Validate(ValidBaseline());

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }

    [Theory]
    [InlineData(CookieSecurePolicy.None)]
    [InlineData(CookieSecurePolicy.SameAsRequest)]
    public void SameSiteNone_WithoutSecureAlways_Fails(CookieSecurePolicy securePolicy)
    {
        var options = ValidBaseline();
        options.Cookie.SameSite = SameSiteMode.None;
        options.Cookie.SecurePolicy = securePolicy;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("SameSite='None'", StringComparison.Ordinal)
                && f.Contains("SecurePolicy='Always'", StringComparison.Ordinal));
    }

    [Fact]
    public void SameSiteNone_WithSecureAlways_IsValid()
    {
        var options = ValidBaseline();
        options.Cookie.SameSite = SameSiteMode.None;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;

        var result = Validate(options);

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }

    [Theory]
    [InlineData(SameSiteMode.Lax, CookieSecurePolicy.None)]
    [InlineData(SameSiteMode.Lax, CookieSecurePolicy.SameAsRequest)]
    [InlineData(SameSiteMode.Strict, CookieSecurePolicy.None)]
    [InlineData(SameSiteMode.Strict, CookieSecurePolicy.SameAsRequest)]
    public void NonNoneSameSite_DoesNotTriggerSecureAlwaysRule(SameSiteMode sameSite, CookieSecurePolicy securePolicy)
    {
        // Lax/Strict cookies are not subject to the SameSite=None+Secure browser rule,
        // so the cross-field validator must not flag them. Operators can still choose
        // to require HTTPS via SecurePolicy=Always - but it is not enforced here.
        var options = ValidBaseline();
        options.Cookie.SameSite = sameSite;
        options.Cookie.SecurePolicy = securePolicy;

        var result = Validate(options);

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }

    [Fact]
    public void InvalidSameSiteValue_DoesNotAlsoTriggerCrossFieldError()
    {
        // The cross-field check must only fire when both individual values are
        // well-formed; otherwise the user sees two errors for one mistake.
        var options = ValidBaseline();
        options.Cookie.SameSite = (SameSiteMode)99;
        options.Cookie.SecurePolicy = CookieSecurePolicy.None;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("SameSite '99'", StringComparison.Ordinal));
        Assert.DoesNotContain(
            result.Failures!,
            f => f.Contains("SameSite='None' requires", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void EnabledRetry_WithNonPositiveMaxRetryAttempts_Fails(int attempts)
    {
        // Polly rejects MaxRetryAttempts < 1 when the token pipeline is built,
        // which would otherwise surface as an OptionsValidationException on the
        // first token call instead of at startup.
        var options = ValidBaseline();
        options.Resilience.EnableRetry = true;
        options.Resilience.MaxRetryAttempts = attempts;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("Resilience.MaxRetryAttempts", StringComparison.Ordinal));
    }

    [Fact]
    public void DisabledRetry_IgnoresMaxRetryAttempts()
    {
        // With EnableRetry=false the attempt count is never applied, so a zero
        // value (a plausible way to express "no retries") must not fail startup.
        var options = ValidBaseline();
        options.Resilience.EnableRetry = false;
        options.Resilience.MaxRetryAttempts = 0;

        var result = Validate(options);

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(6)]
    [InlineData(-1)]
    public void KeyLifetimeDaysBelowSeven_Fails(int days)
    {
        // KeyManagementOptions.NewKeyLifetime rejects lifetimes under one week, but
        // only deep inside Data Protection key management on the first
        // protect/unprotect - the validator surfaces it at boot instead.
        var options = ValidBaseline();
        options.DataProtection.KeyLifetimeDays = days;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("DataProtection.KeyLifetimeDays", StringComparison.Ordinal));
    }

    [Fact]
    public void KeyLifetimeDaysOfExactlySeven_IsValid()
    {
        var options = ValidBaseline();
        options.DataProtection.KeyLifetimeDays = 7;

        var result = Validate(options);

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void MissingAuthority_Fails(string? authority)
    {
        var options = ValidBaseline();
        options.Authority = authority!;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("Authority is required", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("not a url")]
    [InlineData("idp.example.com")]
    [InlineData("ftp://idp.example.com")]
    public void MalformedAuthority_Fails(string authority)
    {
        // The malformed branch is distinct from the required branch: a present but
        // unparseable (or non-http) value must name the offending input so the
        // operator can spot the typo in config.
        var options = ValidBaseline();
        options.Authority = authority;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("absolute http(s) URL", StringComparison.Ordinal)
                && f.Contains($"'{authority}'", StringComparison.Ordinal));
    }

    [Fact]
    public void HttpAuthority_IsAccepted_OnlyWhenHttpsMetadataIsNotRequired()
    {
        // An http authority with RequireHttpsMetadata=true (the default) passes parsing but is
        // refused by the OIDC handler when its options are first built - at the first request.
        // The validator reports the contradiction at startup instead.
        var options = ValidBaseline();
        options.Authority = "http://localhost:8080/realms/dev";

        var required = Validate(options);
        Assert.False(required.Succeeded);
        Assert.Contains(required.Failures!, f => f.Contains("RequireHttpsMetadata", StringComparison.Ordinal));

        options.RequireHttpsMetadata = false;
        var relaxed = Validate(options);
        Assert.True(relaxed.Succeeded, string.Join("; ", relaxed.Failures ?? []));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void MissingClientId_Fails(string? clientId)
    {
        var options = ValidBaseline();
        options.ClientId = clientId!;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("ClientId is required", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void MissingClientSecret_Fails(string? clientSecret)
    {
        var options = ValidBaseline();
        options.ClientSecret = clientSecret!;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("ClientSecret is required", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void NonPositiveSessionTimeout_Fails(int minutes)
    {
        var options = ValidBaseline();
        options.SessionTimeoutInMin = minutes;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("SessionTimeoutInMin must be > 0", StringComparison.Ordinal));
    }

    [Fact]
    public void NullCookie_Fails()
    {
        // The property is non-nullable with a default, but configuration binding
        // can still null it out - the validator must catch that instead of letting
        // cookie setup NRE later.
        var options = ValidBaseline();
        options.Cookie = null!;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("Cookie must be set", StringComparison.Ordinal));
    }

    [Fact]
    public void NullDataProtection_Fails()
    {
        var options = ValidBaseline();
        options.DataProtection = null!;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("DataProtection must be set", StringComparison.Ordinal));
    }

    [Fact]
    public void InvalidSecurePolicyValue_Fails()
    {
        var options = ValidBaseline();
        options.Cookie.SecurePolicy = (CookieSecurePolicy)99;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("SecurePolicy '99'", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public void NonPositiveCookieExpireTimeSpan_Fails(int minutes)
    {
        var options = ValidBaseline();
        options.Cookie.ExpireTimeSpanMinutes = minutes;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("Cookie.ExpireTimeSpanMinutes must be > 0", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(-1.0)]
    public void NonPositiveRequestTimeout_Fails(double seconds)
    {
        var options = ValidBaseline();
        options.Resilience.EnableCircuitBreaker = false;
        options.Resilience.RequestTimeoutSeconds = seconds;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(
            result.Failures!,
            f => f.Contains("Resilience.RequestTimeoutSeconds must be > 0", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("profile email")]
    [InlineData("openidprofile")]
    public void ScopeWithoutOpenId_Fails(string scope)
    {
        var options = ValidBaseline();
        options.Scope = scope;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("SessionAuthentication.Scope must contain 'openid'", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("openid")]
    [InlineData("profile  openid email")]
    [InlineData(null)]
    public void ScopeWithOpenId_OrUnset_IsValid(string? scope)
    {
        var options = ValidBaseline();
        options.Scope = scope!;

        Assert.True(Validate(options).Succeeded);
    }

    [Fact]
    public void MultipleFailures_AreAllReported()
    {
        // The validator accumulates errors instead of failing fast so a fresh
        // (default-constructed) configuration surfaces every missing required
        // field in one startup exception.
        var result = Validate(new SessionAuthenticationConfiguration());

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("Authority is required", StringComparison.Ordinal));
        Assert.Contains(result.Failures!, f => f.Contains("ClientId is required", StringComparison.Ordinal));
        Assert.Contains(result.Failures!, f => f.Contains("ClientSecret is required", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("login-failed")]
    [InlineData("//evil.example/login-failed")]
    [InlineData("https://evil.example/login-failed")]
    public void SignInFailureErrorPath_NotALocalPath_Fails(string errorPath)
    {
        var options = ValidBaseline();
        options.SignInFailure.ErrorPath = errorPath;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("SignInFailure.ErrorPath", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("/anmeldung-fehlgeschlagen/über")]
    [InlineData("/login failed")]
    public void SignInFailureErrorPath_NotPrintableAscii_Fails(string errorPath)
    {
        // Written to a Location header as-is; the server rejects anything else there.
        var options = ValidBaseline();
        options.SignInFailure.ErrorPath = errorPath;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("printable ASCII", StringComparison.Ordinal));
    }

    [Fact]
    public void ResilienceTimeoutBeyondHalfTheBreakerSamplingWindow_FailsAtStartup()
    {
        // The resilience pipeline rejects this itself, but only when the token client is first
        // built - on the first token call.
        var options = ValidBaseline();
        options.Resilience.RequestTimeoutSeconds = 20;

        var result = Validate(options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("CircuitBreakerSamplingDurationSeconds", StringComparison.Ordinal));

        options.Resilience.EnableCircuitBreaker = false;
        Assert.True(Validate(options).Succeeded);
    }

    [Fact]
    public void SignInFailureErrorPath_LocalPath_IsValid()
    {
        var options = ValidBaseline();
        options.SignInFailure.ErrorPath = "/login-failed";

        Assert.True(Validate(options).Succeeded);
    }
}
