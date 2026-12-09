using System.Globalization;

namespace b17s.Porta.Auth.Tokens;

/// <summary>Reads the <c>expires_at</c> token value stored on an auth ticket.</summary>
internal static class TokenExpiry
{
    /// <summary>The lifetime assumed for an access token whose response states no <c>expires_in</c>.</summary>
    internal const int DefaultLifetimeSeconds = 300;

    /// <summary>
    /// The lifetime to count on for a token response. <c>expires_in</c> is only RECOMMENDED
    /// (RFC 6749 §5.1, RFC 8693 §2.2.1); read as zero, a missing value marks the token as expired
    /// the moment it arrives, and whatever holds it fetches a new one on every use. A short
    /// lifetime is assumed instead.
    /// </summary>
    internal static int LifetimeSeconds(int expiresIn) => expiresIn > 0 ? expiresIn : DefaultLifetimeSeconds;

    internal static DateTimeOffset? Parse(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        // The OIDC handler writes "expires_at" in ISO 8601 (round-trippable) format.
        if (DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed))
        {
            return parsed;
        }

        // Tolerate Unix-seconds for callers that wrote tokens manually.
        if (long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var unixSeconds))
        {
            return DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
        }

        return null;
    }
}
