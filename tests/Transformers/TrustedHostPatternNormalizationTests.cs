using b17s.Porta.Configuration;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// A <c>PortaCore.TrustedHosts</c> entry is compared with the scheme, host and port of a backend
/// URL, default port left out. Entries written with a trailing slash or with the scheme's default
/// port name the same origin and must match it; neither spelling may match anything else.
/// </summary>
public class TrustedHostPatternNormalizationTests
{
    private static TrustedHostValidator Build(params string[] trustedHosts) =>
        new(Options.Create(new PortaCoreOptions { TrustedHosts = [.. trustedHosts] }), NullLogger<TrustedHostValidator>.Instance);

    [Theory]
    [InlineData("https://api.example.com/", "https://api.example.com/users")]
    [InlineData("https://api.example.com//", "https://api.example.com/users")]
    [InlineData("api.example.com/", "https://api.example.com/users")]
    [InlineData(" https://api.example.com ", "https://api.example.com/users")]
    [InlineData("https://api.example.com:443", "https://api.example.com/users")]
    [InlineData("https://api.example.com:443/", "https://api.example.com:443/users")]
    [InlineData("api.example.com:443", "https://api.example.com/users")]
    [InlineData("http://api.example.com:80", "http://api.example.com/users")]
    [InlineData("https://*.example.com:443/", "https://api.example.com/users")]
    [InlineData("https://[::1]:443", "https://[::1]/users")]
    [InlineData("https://api.example.com:8443/", "https://api.example.com:8443/users")]
    public void EntryNamingTheOrigin_MatchesIt(string entry, string url)
        => Assert.True(Build(entry).IsTrusted(url));

    [Theory]
    // The default port of the *other* scheme is an ordinary port.
    [InlineData("https://api.example.com:80", "https://api.example.com/users")]
    [InlineData("http://api.example.com:443", "http://api.example.com/users")]
    [InlineData("https://api.example.com:443", "http://api.example.com/users")]
    // Normalising the port does not open other ports, hosts or schemes.
    [InlineData("https://api.example.com:443", "https://api.example.com:8443/users")]
    [InlineData("https://api.example.com:443", "https://api.example.com.evil.test/users")]
    [InlineData("https://api.example.com/", "https://api.example.com.evil.test/users")]
    [InlineData("https://api.example.com/", "https://api.example.com:8443/users")]
    [InlineData("https://api.example.com/", "http://api.example.com/users")]
    // A wildcard port means an explicit port, as before.
    [InlineData("https://api.example.com:*", "https://api.example.com/users")]
    // An entry with a real path keeps matching nothing (the options validator refuses it).
    [InlineData("https://api.example.com/v1", "https://api.example.com/v1/users")]
    [InlineData("https://api.example.com/v1/", "https://api.example.com/v1/users")]
    [InlineData("https://api.example.com/v1", "https://api.example.com/users")]
    public void Normalisation_DoesNotWidenAnEntry(string entry, string url)
        => Assert.False(Build(entry).IsTrusted(url));

    [Theory]
    [InlineData("https://api.example.com", "https://api.example.com")]
    [InlineData("https://api.example.com:8443", "https://api.example.com:8443")]
    [InlineData("*.example.com", "https://*.example.com")]
    [InlineData("https://api.example.com:*", "https://api.example.com:*")]
    [InlineData("svc-*", "https://svc-*")]
    [InlineData("http://localhost:5000", "http://localhost:5000")]
    // A port-like tail inside an IPv6 literal is part of the address.
    [InlineData("https://[fe80::443]", "https://[fe80::443]")]
    [InlineData("https://api.example.com/v1/", "https://api.example.com/v1/")]
    public void EntriesAlreadyInComparedForm_AreLeftAsWritten(string entry, string expected)
        => Assert.Equal(expected, TrustedHostValidator.NormalizePattern(entry));
}
