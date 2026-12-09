using b17s.Porta.Auth.Providers;
using b17s.Porta.Tests.Fixtures;
using b17s.Porta.Transformers;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Primitives;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// <c>context.RouteValues</c> is a copy of ASP.NET Core's route values, whose names are
/// case-insensitive; a copy with the default (ordinal) comparer made a lookup of <c>"id"</c> miss
/// route <c>{Id}</c>. <c>context.QueryParameters</c> matches names exactly - backends that tell
/// <c>id</c> and <c>Id</c> apart are common - unless the endpoint calls
/// <c>WithCaseInsensitiveQuery()</c>.
/// </summary>
public sealed class TransformerContextNameMatchingTests
{
    [Fact]
    public async Task RouteValues_AreLookedUpCaseInsensitively_QueryParametersExactly()
    {
        var transformer = new CapturingTransformer();
        using var bff = await StartAsync(transformer);

        var response = await bff.GetTestServer().CreateClient()
            .GetAsync("/api/items/42?ProductId=7&tag=a&Tag=b", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var context = transformer.LastContext!;
        Assert.Equal("42", context.RouteValues["id"]);
        Assert.Equal("42", context.RouteValues["ID"]);
        Assert.Equal("7", context.QueryParameters["ProductId"].ToString());
        Assert.False(context.QueryParameters.ContainsKey("productid"));
        // ASP.NET's own query parsing folds names that differ only in case into one entry, under
        // one of the client's spellings; the exact copy finds it under that spelling only.
        var tag = Assert.Single(context.QueryParameters, kv => kv.Key.Equals("tag", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(new[] { "a", "b" }, tag.Value.ToArray());
        Assert.False(context.QueryParameters.ContainsKey(tag.Key == "tag" ? "Tag" : "tag"));
    }

    [Fact]
    public void RouteValueCopy_IsCaseInsensitive_AndToleratesNamesThatDifferOnlyInCase()
    {
        var copy = TransformerContextValues.CopyRouteValues(
        [
            new("Id", "1"),
            new("id", "2"),
            new("slug", "x"),
        ]);

        Assert.Equal(2, copy.Count);
        Assert.Equal("2", copy["ID"]);
        Assert.Equal("x", copy["Slug"]);
    }

    private static async Task<IHost> StartAsync(CapturingTransformer transformer)
    {
        var hostBuilder = new HostBuilder()
            .ConfigureWebHost(webHost =>
            {
                webHost.UseTestServer();
                webHost.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddAuthorization();
                    services.AddSingleton<IAuthenticationProvider, AnonymousAuthProvider>();
                    services.AddSingleton<IBackendCaller>(new MockBackendCaller());
                    services.AddSingleton(transformer);
                });
                webHost.Configure(app =>
                {
                    app.UseRouting();
                    app.UseAuthorization();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints
                            .MapTransformer<CapturingTransformer, EchoResponse>()
                            .FromGet("/api/items/{Id}")
                            .ToGet("https://backend.test/items/{Id}")
                            .AllowAnonymous()
                            .Build();
                    });
                });
            });
        return await hostBuilder.StartAsync();
    }

    public sealed class EchoResponse
    {
        public string Echoed { get; set; } = "";
    }

    public sealed class CapturingTransformer : ITransformer<EchoResponse>
    {
        public TransformerContext? LastContext { get; private set; }

        public Task<EchoResponse> TransformAsync(TransformerContext context)
        {
            LastContext = context;
            return Task.FromResult(new EchoResponse { Echoed = "ok" });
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
