using b17s.Porta.Transformers;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// A parameter the endpoint fixed in its backend URL must not be overridden or extended by a
/// caller-supplied parameter of the same name; everything else is still forwarded.
/// </summary>
public class QueryStringMergeTests
{
    [Theory]
    // No query on the backend URL: forwarded as is.
    [InlineData("https://svc/items", "?page=2&q=a%20b", "https://svc/items?page=2&q=a%20b")]
    // Fixed parameter wins; unrelated ones are appended.
    [InlineData("https://svc/items?tenant=acme", "?tenant=other&page=2", "https://svc/items?tenant=acme&page=2")]
    // Name comparison ignores percent-encoding.
    [InlineData("https://svc/items?tenant=acme", "?ten%61nt=other&x=1", "https://svc/items?tenant=acme&x=1")]
    // Repeated attempts are all dropped.
    [InlineData("https://svc/items?api-version=1", "?api-version=2&api-version=3&q=x", "https://svc/items?api-version=1&q=x")]
    // A valueless fixed flag is protected too.
    [InlineData("https://svc/items?internal", "?internal=1&q=x", "https://svc/items?internal&q=x")]
    public void InboundParameters_NeverShadowTheEndpointsOwn(string backendUrl, string inbound, string expected)
    {
        Assert.Equal(expected, RouteUrlInterpolator.AppendQueryString(backendUrl, inbound));
    }

    [Theory]
    [InlineData("?TENANT=other", "https://svc/items?tenant=acme")]
    [InlineData("?Tenant=other&tenant=evil", "https://svc/items?tenant=acme")]
    [InlineData("?TEN%41NT=other&x=1", "https://svc/items?tenant=acme&x=1")]
    public void NamesDifferingOnlyInCase_AreDropped(string inbound, string expected)
        => Assert.Equal(expected, RouteUrlInterpolator.AppendQueryString("https://svc/items?tenant=acme", inbound));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void NoInboundQuery_LeavesTheUrlUntouched(string? inbound)
        => Assert.Equal("https://svc/items?tenant=acme", RouteUrlInterpolator.AppendQueryString("https://svc/items?tenant=acme", inbound));
}
