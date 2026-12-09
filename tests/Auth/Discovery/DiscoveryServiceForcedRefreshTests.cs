using System.Collections.Concurrent;
using System.Net;
using System.Text;

using b17s.Porta.Auth.Discovery;
using b17s.Porta.Configuration;

using Microsoft.Extensions.Logging.Abstractions;

namespace b17s.Porta.Tests.Auth.Discovery;

/// <summary>
/// What a forced metadata refresh leaves behind for every other consumer of the discovery
/// service, and how many of them a burst of triggers can cause.
/// </summary>
public sealed class DiscoveryServiceForcedRefreshTests
{
    private const string Authority = "https://idp.test";

    [Fact]
    public async Task ForcedRefresh_ThenMetadataOutage_StillServesTheRefreshedConfiguration()
    {
        // The trigger of a forced refresh is open to anyone (a logout token with an unknown kid
        // on the back-channel endpoint). It used to drop the manager, so the next consumer had to
        // fetch again - and when the metadata endpoint was down right then, refresh, revocation,
        // token exchange and introspection had no configuration at all, although one had been
        // loaded moments before.
        var handler = new MetadataHandler();
        var sut = Build(handler);

        await sut.GetConfigurationAsync(Authority, TestContext.Current.CancellationToken);

        handler.TokenEndpoint = "https://idp.test/connect/token-after-rollover";
        Assert.NotNull(await sut.RefreshConfigurationAsync(Authority, TestContext.Current.CancellationToken));

        handler.Failing = true;
        var config = await sut.GetConfigurationAsync(Authority, TestContext.Current.CancellationToken);

        Assert.NotNull(config);
        Assert.Equal("https://idp.test/connect/token-after-rollover", config!.TokenEndpoint);
    }

    [Fact]
    public async Task ForcedRefresh_OtherConsumersGetTheRefreshedConfiguration_WithoutAnotherFetch()
    {
        var handler = new MetadataHandler();
        var sut = Build(handler);

        await sut.GetConfigurationAsync(Authority, TestContext.Current.CancellationToken);

        handler.TokenEndpoint = "https://idp.test/connect/token-after-rollover";
        var refreshed = await sut.RefreshConfigurationAsync(Authority, TestContext.Current.CancellationToken);
        var callsAfterRefresh = handler.TotalCalls;

        var config = await sut.GetConfigurationAsync(Authority, TestContext.Current.CancellationToken);

        Assert.Same(refreshed, config);
        Assert.Equal(callsAfterRefresh, handler.TotalCalls);
    }

    [Fact]
    public async Task ForcedRefresh_ConcurrentBurst_FetchesOnce()
    {
        // The throttle used to read the last-refresh time and write the new one as two steps, so
        // callers arriving together all saw the old value and all fetched. Many rounds, because
        // a single one only shows the race when the threads happen to interleave.
        const int rounds = 200;
        const int callers = 8;

        var handler = new MetadataHandler();
        var sut = Build(handler);

        for (var round = 0; round < rounds; round++)
        {
            var authority = $"https://idp-{round}.test";
            await sut.GetConfigurationAsync(authority, TestContext.Current.CancellationToken);
            var fetchesAfterPrime = handler.MetadataFetches(authority);

            using var start = new Barrier(callers);
            var results = await Task.WhenAll(Enumerable.Range(0, callers).Select(_ => Task.Factory.StartNew(
                () =>
                {
                    start.SignalAndWait(TestContext.Current.CancellationToken);
                    return sut.RefreshConfigurationAsync(authority, TestContext.Current.CancellationToken).GetAwaiter().GetResult();
                },
                TestContext.Current.CancellationToken,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default)));

            Assert.Equal(1, handler.MetadataFetches(authority) - fetchesAfterPrime);
            Assert.Single(results, r => r is not null);
        }
    }

    private static DiscoveryService Build(HttpMessageHandler handler)
    {
        var monitor = new StaticOptionsMonitor<SessionAuthenticationConfiguration>(
            new SessionAuthenticationConfiguration { RequireHttpsMetadata = false });
        return new DiscoveryService(new SingleClientFactory(new HttpClient(handler)), monitor, NullLogger<DiscoveryService>.Instance);
    }

    private sealed class MetadataHandler : HttpMessageHandler
    {
        private readonly ConcurrentDictionary<string, int> _calls = new();

        public volatile bool Failing;
        public volatile string? TokenEndpoint;

        public int TotalCalls => _calls.Values.Sum();

        public int MetadataFetches(string authority) =>
            _calls.GetValueOrDefault(authority + "/.well-known/openid-configuration");

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            _calls.AddOrUpdate(request.RequestUri!.ToString(), 1, (_, count) => count + 1);

            if (Failing)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError));
            }

            var issuer = request.RequestUri.GetLeftPart(UriPartial.Authority);
            var json = request.RequestUri.AbsolutePath.EndsWith("/jwks", StringComparison.Ordinal)
                ? """{"keys":[]}"""
                : $$"""
                {
                    "issuer": "{{issuer}}",
                    "authorization_endpoint": "{{issuer}}/connect/authorize",
                    "token_endpoint": "{{TokenEndpoint ?? issuer + "/connect/token"}}",
                    "jwks_uri": "{{issuer}}/.well-known/jwks",
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["RS256"]
                }
                """;

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            });
        }
    }

    private sealed class SingleClientFactory(HttpClient client) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => client;
    }

    private sealed class StaticOptionsMonitor<T>(T value) : Microsoft.Extensions.Options.IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }
}
