using System.Text.RegularExpressions;

using b17s.Porta.Configuration;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Transformers;

/// <summary>
/// Validates backend URLs against trusted hosts for user token forwarding.
/// Endpoint builders call <see cref="ValidateUrl"/> against configured URL templates at
/// startup; <see cref="IsTrusted"/> is additionally consulted at request time by the
/// backend caller before a user-derived token is attached to an outgoing request.
/// </summary>
internal interface ITrustedHostValidator
{
    /// <summary>
    /// Validates that a URL is in the trusted hosts list.
    /// Call this at startup when configuring endpoints with WithUserToken().
    /// </summary>
    /// <param name="url">The backend URL to validate</param>
    /// <param name="endpointName">The endpoint name (for error messages)</param>
    /// <exception cref="InvalidOperationException">Thrown if URL is not trusted</exception>
    void ValidateUrl(string url, string endpointName);

    /// <summary>
    /// Checks if a URL is trusted without throwing.
    /// </summary>
    bool IsTrusted(string url);
}

/// <summary>
/// Default implementation of trusted host validation.
/// Compiles patterns at construction time for efficient matching.
/// </summary>
internal sealed class TrustedHostValidator : ITrustedHostValidator
{
    private readonly List<Regex> _trustedPatterns = [];
    private readonly List<string> _trustedHosts = [];
    private readonly ILogger<TrustedHostValidator> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="TrustedHostValidator"/> class, compiling the
    /// configured <see cref="PortaCoreOptions.TrustedHosts"/> patterns into regular expressions for
    /// efficient matching at validation time.
    /// </summary>
    /// <param name="options">Porta core options supplying the trusted-host allow-list.</param>
    /// <param name="logger">Logger for diagnostic and audit messages.</param>
    public TrustedHostValidator(
        IOptions<PortaCoreOptions> options,
        ILogger<TrustedHostValidator> logger)
    {
        _logger = logger;
        _trustedHosts = options.Value.TrustedHosts;

        foreach (var host in _trustedHosts)
        {
            var pattern = ConvertToRegex(host);
            _trustedPatterns.Add(pattern);
            _logger.RegisteredTrustedHostPattern(host, pattern);
        }

        if (_trustedPatterns.Count > 0)
        {
            _logger.TrustedHostValidationEnabled(_trustedPatterns.Count);
        }
    }

    /// <inheritdoc/>
    public void ValidateUrl(string url, string endpointName)
    {
        if (_trustedPatterns.Count == 0)
        {
            throw new InvalidOperationException(
                $"Backend endpoint '{endpointName}' uses WithUserToken() but no trusted hosts are configured. " +
                $"Configure PortaCore:TrustedHosts in appsettings.json or call " +
                $"services.Configure<PortaCoreOptions>(o => o.TrustedHosts.Add(\"{TryGetAuthority(url) ?? url}\"))");
        }

        if (RouteUrlInterpolator.HasPlaceholderInAuthority(url))
        {
            throw new InvalidOperationException(
                $"Backend endpoint '{endpointName}': {RouteUrlInterpolator.AuthorityPlaceholderMessage(url)}");
        }

        if (!IsTrusted(url))
        {
            throw new InvalidOperationException(
                $"Backend endpoint '{endpointName}' URL '{url}' is not in the trusted hosts list. " +
                $"WithUserToken() forwards the user's OAuth token and should only be used with trusted internal services. " +
                $"Add the host to PortaCore:TrustedHosts or use a different auth policy. " +
                $"Configured trusted hosts: [{string.Join(", ", _trustedHosts)}]");
        }

        _logger.ValidatedTrustedHost(endpointName, url);
    }

    /// <inheritdoc/>
    public bool IsTrusted(string url)
    {
        if (_trustedPatterns.Count == 0)
        {
            return false;
        }

        var host = TryGetAuthority(url);
        return host is not null && _trustedPatterns.Any(p => p.IsMatch(host));
    }

    private static string? TryGetAuthority(string url)
    {
        try
        {
            var uri = new Uri(url);
            // A backend URL has no business carrying credentials in its authority, and one that
            // does is how host confusion is attempted. Never trusted, whatever the host.
            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                return null;
            }

            // Canonical scheme + host + port, default ports left out. Built from the parsed
            // parts, not cut out of the string: with GetLeftPart(Authority) a pattern that ends
            // in a wildcard matched `http://svc-a@attacker/` by its userinfo while the request
            // went to `attacker`.
            return uri.IsDefaultPort
                ? $"{uri.Scheme}://{uri.Host}"
                : $"{uri.Scheme}://{uri.Host}:{uri.Port}";
        }
        catch (UriFormatException)
        {
            // If the URL doesn't parse, we cannot safely compare it against the trusted-host
            // patterns. Reject (fail closed) rather than reconstructing the authority by hand:
            // naive string-slicing diverges from Uri canonicalization - for example it would
            // treat the userinfo in `https://trusted.example.com@evil.com` as the host instead
            // of `evil.com`. Authority-placeholder templates are already rejected up front by
            // HasPlaceholderInAuthority before validation reaches here.
            return null;
        }
    }

    /// <summary>
    /// Brings a configured entry into the form request URLs are compared in (see
    /// <see cref="TryGetAuthority"/>): scheme present, no trailing slash, no default port.
    /// </summary>
    /// <remarks>
    /// Only spellings that could not match anything are rewritten - a compared authority never
    /// ends in '/' and never carries the scheme's default port - so no entry matches more than
    /// the host it names. An entry with a real path, a query or a fragment is left alone (and
    /// keeps matching nothing); the options validator refuses it at startup.
    /// </remarks>
    internal static string NormalizePattern(string pattern)
    {
        pattern = pattern.Trim();

        if (!pattern.Contains("://"))
        {
            pattern = "https://" + pattern;
        }

        // "https://api.example.com/" is what a browser's address bar hands out.
        var authorityStart = pattern.IndexOf("://", StringComparison.Ordinal) + 3;
        var trimmed = pattern.TrimEnd('/');
        if (trimmed.Length >= authorityStart && trimmed.IndexOf('/', authorityStart) < 0)
        {
            pattern = trimmed;
        }

        // "https://api.example.com:443" names the same origin as "https://api.example.com".
        // Literal ports only: ":*" means "any explicit port" and stays as written.
        var defaultPort =
            pattern.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? ":443"
            : pattern.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ? ":80"
            : null;
        if (defaultPort is not null
            && pattern.EndsWith(defaultPort, StringComparison.Ordinal)
            // The colon must start a port, not sit inside an IPv6 literal ("https://[fe80::443]").
            && pattern.LastIndexOf(':') > pattern.LastIndexOf(']')
            && pattern.Length - defaultPort.Length > authorityStart)
        {
            pattern = pattern[..^defaultPort.Length];
        }

        return pattern;
    }

    private static Regex ConvertToRegex(string pattern)
    {
        pattern = NormalizePattern(pattern);

        // Escape regex special characters except *
        var escaped = Regex.Escape(pattern);

        // Convert wildcards: *.example.com -> [^./@:]+\.example\.com
        // A wildcard matches a single host label (or a port) only: no '.', or *.example.com
        // would match attacker.evil.example.com, and none of the characters that separate the
        // parts of an authority.
        escaped = escaped.Replace("\\*", "[^./@:]+");

        // Anchor the pattern
        return new Regex($"^{escaped}$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    }
}

// EventId range 14030-14039 is reserved for this category (14100+ belongs to
// the token services) so EventId-based filtering can tell them apart.
internal static partial class TrustedHostValidatorLogging
{
    [LoggerMessage(EventId = 14030, Level = LogLevel.Debug,
        Message = "Registered trusted host pattern: {Host} -> {Pattern}")]
    public static partial void RegisteredTrustedHostPattern(this ILogger<TrustedHostValidator> logger, string host, Regex pattern);

    [LoggerMessage(EventId = 14031, Level = LogLevel.Information,
        Message = "Trusted host validation enabled with {Count} patterns")]
    public static partial void TrustedHostValidationEnabled(this ILogger<TrustedHostValidator> logger, int count);

    [LoggerMessage(EventId = 14032, Level = LogLevel.Debug,
        Message = "Validated trusted host for endpoint '{Endpoint}': {Url}")]
    public static partial void ValidatedTrustedHost(this ILogger<TrustedHostValidator> logger, string endpoint, string url);
}
