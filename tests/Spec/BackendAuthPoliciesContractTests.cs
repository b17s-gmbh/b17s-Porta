using b17s.Porta.Transformers;

namespace b17s.Porta.Tests.Spec;

/// <summary>
/// Spec §2.8 — BackendAuthPolicies constants and RequiresUserIdentity helper.
/// </summary>
public class BackendAuthPoliciesContractTests
{
    [Fact]
    public void Constants_HaveSpecifiedStringValues()
    {
        Assert.Equal("None", BackendAuthPolicies.None);
        Assert.Equal("BasicAuth", BackendAuthPolicies.BasicAuth);
        Assert.Equal("BearerToken", BackendAuthPolicies.BearerToken);
        Assert.Equal("TokenExchange", BackendAuthPolicies.TokenExchange);
    }

    [Fact]
    public void RequiresUserIdentity_TrueOnlyForBearerAndTokenExchange()
    {
        Assert.True(BackendAuthPolicies.RequiresUserIdentity(BackendAuthPolicies.BearerToken));
        Assert.True(BackendAuthPolicies.RequiresUserIdentity(BackendAuthPolicies.TokenExchange));

        Assert.False(BackendAuthPolicies.RequiresUserIdentity(BackendAuthPolicies.None));
        Assert.False(BackendAuthPolicies.RequiresUserIdentity(BackendAuthPolicies.BasicAuth));
    }

    // The handler registry resolves policy names case-insensitively. Every identity-aware guard
    // (trusted hosts, anonymous pairing, refresh-on-401) keys off RequiresUserIdentity, so a
    // differently-cased built-in name must not slip past them while still running the handler.
    [Theory]
    [InlineData("bearertoken", BackendAuthPolicies.BearerToken)]
    [InlineData("BEARERTOKEN", BackendAuthPolicies.BearerToken)]
    [InlineData("tokenExchange", BackendAuthPolicies.TokenExchange)]
    [InlineData("basicauth", BackendAuthPolicies.BasicAuth)]
    [InlineData("clientcredentials", BackendAuthPolicies.ClientCredentials)]
    public void BuiltInPolicyNames_AreCanonicalizedRegardlessOfCasing(string spelled, string canonical)
    {
        Assert.Equal(canonical, BackendAuthPolicies.Normalize(spelled));
        Assert.Equal(
            BackendAuthPolicies.RequiresUserIdentity(canonical),
            BackendAuthPolicies.RequiresUserIdentity(spelled));

        Assert.Equal(canonical, new BackendRequest { Method = "GET", Url = "https://backend.test/x", BackendAuthPolicy = spelled }.BackendAuthPolicy);
        Assert.Equal(canonical, new NamedBackendEndpoint { Name = "A", Method = "GET", UrlTemplate = "https://backend.test/x", BackendAuthPolicy = spelled }.BackendAuthPolicy);
    }

    [Fact]
    public void CustomPolicyNames_AreLeftUntouched()
    {
        Assert.Equal("HmacAuth", BackendAuthPolicies.Normalize("HmacAuth"));
        Assert.Null(BackendAuthPolicies.Normalize(null));
        Assert.False(BackendAuthPolicies.RequiresUserIdentity("HmacAuth"));
    }
}
