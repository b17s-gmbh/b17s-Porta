using b17s.Porta.Configuration;

using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Configuration;

/// <summary>
/// A <c>PortaCore.TrustedHosts</c> entry is matched by scheme, host and port. One that carries a
/// path, query or fragment can match no backend URL; startup must refuse it and name the entry to
/// write, instead of failing later with "URL is not in the trusted hosts list" next to an entry
/// that looks right. A bare trailing slash and the default port are normalised, not refused.
/// </summary>
public class PortaCoreOptionsTrustedHostEntryTests
{
    private static ValidateOptionsResult Validate(string entry)
        => new PortaCoreOptionsValidator().Validate(name: null, new PortaCoreOptions { TrustedHosts = [entry] });

    [Theory]
    [InlineData("https://api.example.com/v1", "https://api.example.com")]
    [InlineData("https://api.example.com/v1/", "https://api.example.com")]
    [InlineData("https://api.example.com:8443/api", "https://api.example.com:8443")]
    [InlineData("https://api.example.com:443/api", "https://api.example.com:443")]
    [InlineData("api.example.com/v1", "https://api.example.com")]
    [InlineData("https://*.example.com/*", "https://*.example.com")]
    [InlineData("https://api.example.com?x=1", "https://api.example.com")]
    [InlineData("https://api.example.com/?x=1", "https://api.example.com")]
    [InlineData("https://api.example.com#top", "https://api.example.com")]
    public void EntryWithPathQueryOrFragment_Fails_AndNamesWhatToWrite(string entry, string suggestion)
    {
        var result = Validate(entry);

        Assert.False(result.Succeeded);
        var failure = Assert.Single(result.Failures!);
        Assert.Contains($"'{entry}'", failure, StringComparison.Ordinal);
        Assert.Contains("path, query or fragment", failure, StringComparison.Ordinal);
        Assert.Contains($"Write '{suggestion}'", failure, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://api.example.com")]
    [InlineData("https://api.example.com/")]
    [InlineData("api.example.com/")]
    [InlineData("https://api.example.com:443")]
    [InlineData("https://api.example.com:443/")]
    [InlineData("https://api.example.com:8443")]
    [InlineData("https://*.example.com/")]
    [InlineData("https://[::1]:8443")]
    [InlineData("svc-*")]
    public void EntryNamingAnOrigin_IsValid(string entry)
    {
        var result = Validate(entry);

        Assert.True(result.Succeeded, string.Join("; ", result.Failures ?? []));
    }

    [Theory]
    [InlineData("https://")]
    [InlineData("https:///")]
    [InlineData("/")]
    [InlineData("https://?x=1")]
    public void EntryWithoutAHost_StillSaysSo(string entry)
    {
        var result = Validate(entry);

        Assert.False(result.Succeeded);
        Assert.Contains("names no host", Assert.Single(result.Failures!), StringComparison.Ordinal);
    }
}
