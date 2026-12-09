using b17s.Porta.Services;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// Regression for B4 (security review): both BFF.BackendCaller named HttpClients must
/// have auto-redirect disabled on their primary handler. TrustedHostValidator only
/// runs at startup against the configured UrlTemplate, so a backend returning
/// `302 Location: https://attacker/...` would otherwise cause the client to follow
/// without re-validating, leaking custom headers added by IBackendAuthHandler
/// (X-Api-Key, HMAC signatures, etc.) - .NET only strips Authorization on
/// cross-origin redirects, not arbitrary custom headers.
/// </summary>
public sealed class BackendCallerRedirectTests
{
    [Theory]
    [InlineData(PortaHttpClients.Backend)]
    [InlineData(PortaHttpClients.BackendWithRetries)]
    public void AddPortaCore_BackendCaller_DisablesAutoRedirect(string clientName)
    {
        var services = new ServiceCollection();
        services.AddPortaCore();
        using var provider = services.BuildServiceProvider();

        var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();
        using var handler = factory.CreateHandler(clientName);

        var primary = FindPrimaryHandler(handler);
        Assert.IsType<SocketsHttpHandler>(primary);
        Assert.False(((SocketsHttpHandler)primary).AllowAutoRedirect,
            $"'{clientName}' must have AllowAutoRedirect = false to prevent token exfiltration via compromised-backend 302 responses.");
    }

    /// <summary>
    /// The primary handler is pooled and shared by all users. With cookies on, it stores a
    /// backend's Set-Cookie and replays it on the next user's request to the same host.
    /// </summary>
    [Theory]
    [InlineData(PortaHttpClients.Backend)]
    [InlineData(PortaHttpClients.BackendWithRetries)]
    public void AddPortaCore_BackendCaller_KeepsNoCookies(string clientName)
    {
        var services = new ServiceCollection();
        services.AddPortaCore();
        using var provider = services.BuildServiceProvider();

        var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();
        using var handler = factory.CreateHandler(clientName);

        var primary = Assert.IsType<SocketsHttpHandler>(FindPrimaryHandler(handler));
        Assert.False(primary.UseCookies,
            $"'{clientName}' must have UseCookies = false: a shared cookie container leaks one user's backend cookies to the next.");
    }

    /// <summary>
    /// The clients that talk to the IdP post the client secret, refresh tokens and tokens under
    /// introspection. A followed 307/308 would repeat that body at the redirect target.
    /// </summary>
    [Fact]
    public void IdpClients_FollowNoRedirects_AndKeepNoCookies()
    {
        var services = new ServiceCollection();
        services.AddPortaTokenHttpClient();
        services.AddPortaReferenceTokenService(o => o.Authority = "https://idp.test");
        using var provider = services.BuildServiceProvider();
        var factory = provider.GetRequiredService<IHttpMessageHandlerFactory>();

        foreach (var clientName in new[] { PortaHttpClients.Token, PortaHttpClients.ReferenceTokenIntrospection })
        {
            using var handler = factory.CreateHandler(clientName);
            var primary = Assert.IsType<SocketsHttpHandler>(FindPrimaryHandler(handler));
            Assert.False(primary.AllowAutoRedirect, clientName);
            Assert.False(primary.UseCookies, clientName);
        }
    }

    private static HttpMessageHandler FindPrimaryHandler(HttpMessageHandler root)
    {
        var current = root;
        while (current is DelegatingHandler d && d.InnerHandler is not null)
        {
            current = d.InnerHandler;
        }
        return current;
    }
}
