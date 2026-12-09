using System.Text;

using b17s.Porta.Tests.Fixtures;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Hosting;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// <c>CallBackendsInParallelSafeAsync</c> turns a failed call into a <c>null</c> result. A route
/// value the URL interpolator rejects (<c>%2F</c>, traversal) is not a failed call but a bad
/// request: swallowing it answered <c>/api/items/%252F</c> with 200 and that section missing,
/// where <c>AggregatingTransformer</c> and every single-backend route answer 400.
/// </summary>
public sealed class MultiBackendInvalidRouteValueTests
{
    private const string ItemUrl = "https://backend.test/items/{id}";

    [Theory]
    [InlineData("%2F")]
    [InlineData("..")]
    [InlineData("a%2e%2e")]
    public async Task SafeParallel_RejectedRouteValue_PropagatesInsteadOfBecomingNull(string routeValue)
    {
        var backend = new MockBackendCaller().SetupResponse("backend.test", new Item { Name = "x" });
        var context = TestFixtures.CreateTransformerContextWithNamedBackends(
            TestFixtures.CreateNamedBackends(("Item", "GET", ItemUrl, BackendAuthPolicies.None)),
            backendCaller: backend,
            routeValues: new() { ["id"] = routeValue },
            cancellationToken: TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<InvalidRouteValueException>(() => new SafeItemTransformer().TransformAsync(context));

        Assert.Empty(backend.RecordedCalls);
    }

    [Fact]
    public async Task SafeParallel_BodyBearingBase_RejectedRouteValue_Propagates()
    {
        var context = TestFixtures.CreateTransformerContextWithNamedBackends(
            TestFixtures.CreateNamedBackends(("Item", "GET", ItemUrl, BackendAuthPolicies.None)),
            routeValues: new() { ["id"] = "%2F" },
            cancellationToken: TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<InvalidRouteValueException>(
            () => new SafeItemTransformerWithBody().TransformAsync(null, context));
    }

    [Fact]
    public async Task SafeParallel_OrdinaryFailure_StillBecomesNull_AndSiblingsSurvive()
    {
        // Only the bad-request case propagates; partial success for real failures is unchanged.
        var backend = new MockBackendCaller(); // nothing configured: the call throws
        var context = TestFixtures.CreateTransformerContextWithNamedBackends(
            TestFixtures.CreateNamedBackends(("Item", "GET", ItemUrl, BackendAuthPolicies.None)),
            backendCaller: backend,
            routeValues: new() { ["id"] = "42" },
            cancellationToken: TestContext.Current.CancellationToken);

        var result = await new SafeItemTransformer().TransformAsync(context);

        Assert.Null(result.Item);
        Assert.Equal("static", result.Sibling);
    }

    [Fact]
    public async Task Endpoint_EncodedSlashRouteValue_Answers400_NotAPartial200()
    {
        var handler = new CountingHandler();
        using var bff = await CreateBffAsync(handler);
        var client = bff.GetTestServer().CreateClient();

        // The route value decodes to "%2F", which the interpolator rejects.
        var response = await client.GetAsync("/api/items/%252F", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(0, handler.CallCount);
    }

    [Fact]
    public async Task Endpoint_OrdinaryRouteValue_Answers200()
    {
        var handler = new CountingHandler();
        using var bff = await CreateBffAsync(handler);
        var client = bff.GetTestServer().CreateClient();

        var response = await client.GetAsync("/api/items/42", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("widget", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(1, handler.CallCount);
    }

    private static async Task<IHost> CreateBffAsync(CountingHandler handler)
    {
        var hostBuilder = new HostBuilder()
            .ConfigureWebHost(webHost =>
            {
                webHost.UseTestServer();
                webHost.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddPortaCore();
                    services.AddSingleton<IAuthenticationProvider, AnonymousAuthProvider>();
                    services.AddTransient<SafeItemTransformer>();
                    services.AddHttpClient(PortaHttpClients.Backend)
                        .ConfigurePrimaryHttpMessageHandler(() => handler);
                });
                webHost.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapTransformer<SafeItemTransformer, ItemView>()
                            .FromGet("/api/items/{id}")
                            .ToBackends(NamedBackendEndpoint.FromTuple("Item", "GET", ItemUrl, BackendAuthPolicies.None))
                            .AllowAnonymous()
                            .Build();
                    });
                });
            });

        return await hostBuilder.StartAsync();
    }

    public sealed class Item
    {
        public string Name { get; set; } = "";
    }

    public sealed class ItemView
    {
        public string? Item { get; set; }
        public string? Sibling { get; set; }
    }

    private sealed class Marker(string value)
    {
        public string Value { get; } = value;
    }

    /// <summary>Best-effort aggregation in the documented shape: failed calls read as null.</summary>
    public sealed class SafeItemTransformer : MultiBackendTransformer<ItemView>
    {
        public override async Task<ItemView> TransformAsync(TransformerContext context)
        {
            var results = await CallBackendsInParallelSafeAsync<object>(
            [
                async ct => (await CallNamedBackendAsync<Item>("Item", context, cancellationToken: ct)).Value,
                _ => Task.FromResult<object?>(new Marker("static")),
            ], context);

            return new ItemView
            {
                Item = (results[0] as Item)?.Name,
                Sibling = (results[1] as Marker)?.Value,
            };
        }
    }

    private sealed class SafeItemTransformerWithBody : MultiBackendTransformer<object, ItemView>
    {
        public override async Task<ItemView> TransformAsync(object? request, TransformerContext context)
        {
            var results = await CallBackendsInParallelSafeAsync<object>(
            [
                async ct => (await CallNamedBackendAsync<Item>("Item", context, cancellationToken: ct)).Value,
            ], context);

            return new ItemView { Item = (results[0] as Item)?.Name };
        }
    }

    private sealed class CountingHandler : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"name":"widget"}""", Encoding.UTF8, "application/json"),
            });
        }
    }

    private sealed class AnonymousAuthProvider : IAuthenticationProvider
    {
        public Task<AuthenticationContext> GetAuthContextAsync(HttpContext context, CancellationToken cancellationToken = default)
            => Task.FromResult(AuthenticationContext.Unauthenticated());

        public Task<AuthenticationContext?> RefreshAsync(AuthenticationContext current, CancellationToken cancellationToken = default)
            => Task.FromResult<AuthenticationContext?>(null);

        public Task InvalidateAsync(HttpContext context, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
