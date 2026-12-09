using b17s.Porta.Configuration;
using b17s.Porta.Tests.Fixtures;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// Where a backend call may go, what it may carry along, and what comes back to the client:
/// regressions for defects found in the 0.7 security review.
/// </summary>
public sealed class BackendDestinationHardeningTests
{
    [Theory]
    [InlineData("http://{service}/api/{**path}")]
    [InlineData("https://{tenant}.example.com/api")]
    [InlineData("https://api.example.com:{port}/api")]
    [InlineData("{scheme}://api.example.com/api")]
    public void Interpolate_TemplateWithPlaceholderInTheAuthority_Throws(string template)
    {
        // A route value is encoded as a path segment, which leaves a host name as it is: the
        // caller of `/proxy/attacker.example/x` would choose where the request - and the API key,
        // Basic credentials or client-credentials token attached to it - is sent.
        var routeValues = new Dictionary<string, object?>
        {
            ["service"] = "attacker.example",
            ["tenant"] = "attacker",
            ["port"] = "8443",
            ["scheme"] = "http",
            ["path"] = "x",
        };

        var ex = Assert.Throws<InvalidOperationException>(() => RouteUrlInterpolator.Interpolate(template, routeValues));
        Assert.Contains("placeholder in the scheme, host, or port", ex.Message);
    }

    [Theory]
    [InlineData("https://api.example.com/users/{id}")]
    [InlineData("https://api.example.com?tenant={id}")]
    [InlineData("/users/{id}")]
    public void Interpolate_PlaceholderAfterTheAuthority_IsFine(string template)
    {
        var url = RouteUrlInterpolator.Interpolate(template, new Dictionary<string, object?> { ["id"] = "42" });

        Assert.Contains("42", url);
    }

    [Theory]
    [InlineData("X_Forwarded_For")]
    [InlineData("x_forwarded_host")]
    [InlineData("X_Real_IP")]
    [InlineData("X-Forwarded_Proto")]
    public void ForwardingHeader_SpelledWithUnderscores_IsStillAForwardingHeader(string headerName)
    {
        // CGI-style backends expose `X_Forwarded_For` and `X-Forwarded-For` as the same variable.
        Assert.True(RawForwardHeaderFilter.IsForwardingHeader(headerName));
        Assert.True(RawForwardHeaderFilter.IsSensitiveClientHeader(headerName));
    }

    [Theory]
    [InlineData("*")]
    [InlineData("https://*")]
    [InlineData("*.*")]
    [InlineData("https://api.*")]
    [InlineData("https://api.example.*:8443")]
    [InlineData("")]
    [InlineData("https://")]
    public void TrustedHosts_PatternThatLeavesTheHostOpen_IsRefusedAtStartup(string pattern)
    {
        var result = new PortaCoreOptionsValidator().Validate(name: null, new PortaCoreOptions { TrustedHosts = [pattern] });

        Assert.True(result.Failed);
        Assert.Contains("TrustedHosts", result.FailureMessage);
    }

    [Theory]
    [InlineData("https://api.example.com")]
    [InlineData("*.example.com")]
    [InlineData("http://orders-service:8080")]
    [InlineData("http://svc-*")]
    [InlineData("https://api.example.com:*")]
    [InlineData("http://[::1]:5000")]
    public void TrustedHosts_OrdinaryPatterns_AreAccepted(string pattern)
    {
        var result = new PortaCoreOptionsValidator().Validate(name: null, new PortaCoreOptions { TrustedHosts = [pattern] });

        Assert.True(result.Succeeded, result.FailureMessage);
    }

    [Fact]
    public void CacheKey_SameSubjectFromAnotherIssuer_IsAnotherPartition()
    {
        var request = new BackendRequest { Method = "GET", Url = "http://svc/x" };
        var config = new BackendCallConfig("Leg", typeof(object))
        {
            Cache = new CacheSpec(TimeSpan.FromMinutes(5), VaryByUser: true, VaryBy: null, Invoke: null!),
        };

        string KeyFor(string issuer) => BackendCacheKey.Build(
            config,
            request,
            body: null,
            TestFixtures.CreateTransformerContext(
                authContext: TestFixtures.CreateAuthContext(userId: "42", additionalClaims: new() { ["iss"] = issuer }),
                cancellationToken: TestContext.Current.CancellationToken),
            "Aggregator");

        Assert.NotEqual(KeyFor("https://idp-a.example"), KeyFor("https://idp-b.example"));
    }

    [Fact]
    public void CacheKey_ContributorsCannotRunIntoEachOther()
    {
        // Joined with a bare separator, (subject "a", custom "b") and (subject "a|c:b", no
        // custom contributor) used to read the same.
        var request = new BackendRequest { Method = "GET", Url = "http://svc/x" };

        string KeyFor(string subject, Func<TransformerContext, string>? varyBy) => BackendCacheKey.Build(
            new BackendCallConfig("Leg", typeof(object))
            {
                Cache = new CacheSpec(TimeSpan.FromMinutes(5), VaryByUser: true, VaryBy: varyBy, Invoke: null!),
            },
            request,
            body: null,
            TestFixtures.CreateTransformerContext(
                authContext: TestFixtures.CreateAuthContext(userId: subject),
                cancellationToken: TestContext.Current.CancellationToken),
            "Aggregator");

        Assert.NotEqual(KeyFor("a", _ => "b"), KeyFor("a|c:b", null));
    }
}
