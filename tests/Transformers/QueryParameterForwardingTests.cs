using b17s.Porta.Auth.Providers;
using b17s.Porta.Tests.Fixtures;
using b17s.Porta.Transformers;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// A typed endpoint with a single backend appends the whole inbound query string to the backend
/// URL (the default, unchanged). <c>AllowForwardingQueryParameters([...])</c> restricts that to the
/// listed names, <c>ForwardNoQueryParameters()</c> to none - the query counterpart of
/// <c>AllowForwardingHeaders()</c>.
/// </summary>
public sealed class QueryParameterForwardingTests
{
    private const string Backend = "https://backend.test/products";

    [Fact]
    public async Task ByDefault_TheWholeQueryStringIsForwarded()
    {
        var backend = Backend200();
        using var bff = await StartAsync(endpoints => endpoints
            .MapPassThrough<EchoResponse>()
            .FromGet("/api/products")
            .ToGet(Backend)
            .AllowAnonymous()
            .Build(), backend);

        await GetAsync(bff, "/api/products?category=fruit&admin=true");

        Assert.Equal($"{Backend}?category=fruit&admin=true", Assert.Single(backend.RecordedCalls).Request.Url);
    }

    [Fact]
    public async Task AllowList_ForwardsOnlyTheListedNames_AsTheClientSentThem()
    {
        var backend = Backend200();
        using var bff = await StartAsync(endpoints => endpoints
            .MapPassThrough<EchoResponse>()
            .FromGet("/api/products")
            .ToGet(Backend)
            .AllowForwardingQueryParameters(["category", "tag"])
            .AllowAnonymous()
            .Build(), backend);

        await GetAsync(bff, "/api/products?admin=true&category=a%20b&tag=x&tag=y&debug");

        Assert.Equal($"{Backend}?category=a%20b&tag=x&tag=y", Assert.Single(backend.RecordedCalls).Request.Url);
    }

    [Fact]
    public async Task ForwardNoQueryParameters_CallsTheBackendUrlAsDeclared()
    {
        var backend = Backend200();
        using var bff = await StartAsync(endpoints => endpoints
            .MapPassThrough<EchoResponse>()
            .FromGet("/api/products")
            .ToGet($"{Backend}?tenant=acme")
            .ForwardNoQueryParameters()
            .AllowAnonymous()
            .Build(), backend);

        await GetAsync(bff, "/api/products?category=fruit&tenant=evil");

        Assert.Equal($"{Backend}?tenant=acme", Assert.Single(backend.RecordedCalls).Request.Url);
    }

    [Fact]
    public async Task EmptyAllowList_ForwardsNothing_AndALaterListOptsNamesBackIn()
    {
        var backend = Backend200();
        using var bff = await StartAsync(endpoints => endpoints
            .MapTransformer<ForwardingTransformer, EchoResponse>()
            .FromGet("/api/products")
            .ToGet(Backend)
            .AllowForwardingQueryParameters([])
            .AllowForwardingQueryParameters(["page"])
            .AllowAnonymous()
            .Build(), backend);

        await GetAsync(bff, "/api/products?page=2&sort=asc");

        Assert.Equal($"{Backend}?page=2", Assert.Single(backend.RecordedCalls).Request.Url);
    }

    [Fact]
    public async Task TheTransformerStillSeesEveryParameter()
    {
        var backend = Backend200();
        var transformer = new ForwardingTransformer();
        using var bff = await StartAsync(endpoints => endpoints
            .MapTransformer<ForwardingTransformer, EchoResponse>()
            .FromGet("/api/products")
            .ToGet(Backend)
            .ForwardNoQueryParameters()
            .AllowAnonymous()
            .Build(), backend, transformer);

        await GetAsync(bff, "/api/products?page=2");

        Assert.Equal(Backend, Assert.Single(backend.RecordedCalls).Request.Url);
        Assert.Equal("2", transformer.LastContext!.QueryParameters["page"].ToString());
    }

    [Fact]
    public async Task AllowListOnAnEndpointWithoutSingleBackend_FailsAtBuild()
    {
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => StartAsync(endpoints => endpoints
            .MapTransformer<NamedOnlyTransformer, EchoResponse>()
            .FromGet("/api/products")
            .ToBackends(b => b.ToGet("Products", Backend))
            .AllowForwardingQueryParameters(["page"])
            .AllowAnonymous()
            .Build(), Backend200()));

        Assert.Contains("AllowForwardingQueryParameters()", ex.Message, StringComparison.Ordinal);
        Assert.Contains("GET /api/products", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ForwardNoneOnAnEndpointWithoutSingleBackend_IsAccepted()
    {
        // States what a named-backend endpoint does anyway; nothing to refuse.
        using var bff = await StartAsync(endpoints => endpoints
            .MapTransformer<NamedOnlyTransformer, EchoResponse>()
            .FromGet("/api/products")
            .ToBackends(b => b.ToGet("Products", Backend))
            .ForwardNoQueryParameters()
            .AllowAnonymous()
            .Build(), Backend200());
    }

    [Fact]
    public void BlankName_IsRejected()
    {
        using var services = new ServiceCollection().BuildServiceProvider();
        var builder = new StubEndpointRouteBuilder(services).MapPassThrough<EchoResponse>();

        Assert.Throws<ArgumentException>(() => builder.AllowForwardingQueryParameters(["page", " "]));
    }

    [Theory]
    [InlineData("?a=1&b=2", null, "?a=1&b=2")]
    [InlineData(null, new[] { "a" }, null)]
    [InlineData("", new[] { "a" }, "")]
    [InlineData("?a=1&b=2", new string[0], null)]
    [InlineData("?a=1&b=2&A=3", new[] { "a" }, "?a=1")]
    [InlineData("?b=2", new[] { "a" }, null)]
    [InlineData("?%61=1&b=2", new[] { "a" }, "?%61=1")]
    [InlineData("?my+name=1&b=2", new[] { "my name" }, "?my+name=1")]
    [InlineData("?a&b=2", new[] { "a" }, "?a")]
    [InlineData("?filter[status]=x&filter=y", new[] { "filter" }, "?filter=y")]
    [InlineData("?a=1&&b=2", new[] { "b" }, "?b=2")]
    [InlineData("?admin=1;page=2", new[] { "page" }, null)]
    [InlineData("?page=1%3Badmin=true", new[] { "page" }, "?page=1%3Badmin=true")]
    public void Filter_KeepsWholePairsWhoseDecodedNameIsListed(string? inbound, string[]? allowed, string? expected)
    {
        var allowedSet = allowed is null ? null : new HashSet<string>(allowed, StringComparer.Ordinal);

        Assert.Equal(expected, ForwardedQueryParameters.Filter(inbound, allowedSet));
    }

    [Theory]
    [InlineData("?a=1&b=2&A=3", new[] { "a" }, "?a=1&A=3")]
    [InlineData("?%41=1&b=2", new[] { "a" }, "?%41=1")]
    [InlineData("?Tag=x&TAG=y&other=1", new[] { "tag" }, "?Tag=x&TAG=y")]
    public void Filter_WithACaseInsensitiveSet_KeepsEveryCasing_AsWritten(string inbound, string[] allowed, string expected)
    {
        // WithCaseInsensitiveQuery() builds the allow-list with OrdinalIgnoreCase.
        var allowedSet = new HashSet<string>(allowed, StringComparer.OrdinalIgnoreCase);

        Assert.Equal(expected, ForwardedQueryParameters.Filter(inbound, allowedSet));
    }

    private static MockBackendCaller Backend200()
        => new MockBackendCaller().SetupResponse(Backend, new EchoResponse { Echoed = "ok" }); // matched by prefix, query included

    private static async Task GetAsync(IHost bff, string path)
    {
        var response = await bff.GetTestServer().CreateClient().GetAsync(path, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static async Task<IHost> StartAsync(
        Action<IEndpointRouteBuilder> configureEndpoints,
        MockBackendCaller backend,
        ForwardingTransformer? transformer = null)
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
                    services.AddSingleton<IBackendCaller>(backend);
                    services.AddSingleton(transformer ?? new ForwardingTransformer());
                    services.AddScoped<NamedOnlyTransformer>();
                    // MapPassThrough's synthetic transformer; production code registers it via AddPortaCore.
                    services.AddTransient(typeof(BackendForwardingTransformer<>));
                });
                webHost.Configure(app =>
                {
                    app.UseRouting();
                    app.UseAuthorization();
                    app.UseEndpoints(configureEndpoints);
                });
            });
        return await hostBuilder.StartAsync();
    }

    public sealed class EchoResponse
    {
        public string Echoed { get; set; } = "";
    }

    public sealed class ForwardingTransformer : TransformerBase<EchoResponse>
    {
        public TransformerContext? LastContext { get; private set; }

        public override async Task<EchoResponse> TransformAsync(TransformerContext context)
        {
            LastContext = context;
            var result = await CallBackendAsync(context);
            return result.Value ?? new EchoResponse();
        }
    }

    public sealed class NamedOnlyTransformer : MultiBackendTransformer<EchoResponse>
    {
        public override Task<EchoResponse> TransformAsync(TransformerContext context)
            => Task.FromResult(new EchoResponse { Echoed = "ok" });
    }

    private sealed class StubEndpointRouteBuilder(IServiceProvider services) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider => services;
        public ICollection<EndpointDataSource> DataSources { get; } = [];
        public IApplicationBuilder CreateApplicationBuilder() => throw new NotSupportedException();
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
