using System.Security.Claims;

namespace b17s.Porta.Auth.Providers;

/// <summary>
/// Copies a principal's claims into <see cref="AuthenticationContext.Claims"/>.
/// </summary>
/// <remarks>
/// The JWT handlers rename a set of token claims by default (<c>sub</c> becomes
/// <see cref="ClaimTypes.NameIdentifier"/>, <c>role</c> becomes <see cref="ClaimTypes.Role"/>, ...),
/// and whether they do is the application's choice (<c>MapInboundClaims</c>). Transformers and
/// backend auth handlers address claims by the name they have in the token, so a renamed claim
/// is listed under both: the type the principal carries it under, and its token name.
/// </remarks>
internal static class PrincipalClaims
{
    /// <summary>
    /// Claim property in which the token handlers record the name a claim had in the token when
    /// they rename it (<c>JwtSecurityTokenHandler.ShortClaimTypeProperty</c>).
    /// </summary>
    internal const string TokenNameProperty = "http://schemas.xmlsoap.org/ws/2005/05/identity/claimproperties/ShortTypeName";

    /// <summary>
    /// Adds the claims to <paramref name="target"/>, grouped by type so that multi-valued claims
    /// (several <c>role</c> claims) keep all their values.
    /// </summary>
    public static void CopyTo(IEnumerable<Claim> claims, Dictionary<string, string[]> target)
    {
        var grouped = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        foreach (var claim in claims)
        {
            Add(claim.Type, claim.Value);

            if (claim.Properties.TryGetValue(TokenNameProperty, out var tokenName) && !string.IsNullOrEmpty(tokenName))
            {
                Add(tokenName, claim.Value);
            }
        }

        foreach (var (type, values) in grouped)
        {
            target[type] = [.. values];
        }

        void Add(string type, string value)
        {
            if (!grouped.TryGetValue(type, out var values))
            {
                grouped[type] = values = [];
            }

            // The same value can arrive twice under one name: once renamed from the id_token and
            // once under its token name from UserInfo.
            if (!values.Contains(value, StringComparer.Ordinal))
            {
                values.Add(value);
            }
        }
    }
}
