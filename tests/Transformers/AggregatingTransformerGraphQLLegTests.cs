using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;

using b17s.Porta.Configuration;
using b17s.Porta.Tests.Fixtures;

using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.Caching.Hybrid;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// A GraphQL leg of an <see cref="AggregatingTransformer{TResponse}"/>, declared with
/// <c>WithGraphQL(query, dataPath, ...)</c>. These run against the real <see cref="BackendCaller"/>
/// (stubbed at the HTTP handler) because the defect was in what the leg did with a real GraphQL
/// response: it went through the plain body call, so the <c>{"data":{...}}</c> envelope was
/// deserialized straight into the response type (an all-default object reported as success), and
/// a resolver failure answered as <c>200 {"data":null,"errors":[...]}</c> counted as a success -
/// and, with <c>WithGraphQLCache</c>, was cached for the full TTL.
/// </summary>
public sealed class AggregatingTransformerGraphQLLegTests
{
    private const string GraphQLUrl = "https://backend.test/graphql";

    private const string ProductOk = """{"data":{"product":{"id":"p1","name":"Widget"}}}""";
    private const string ResolverFailure = """{"data":null,"errors":[{"message":"NullReferenceException at ProductResolver"}]}""";
    private const string PartialDataWithErrors =
        """{"data":{"product":{"id":"p1","name":"Widget"}},"errors":[{"message":"price resolver timed out"}]}""";

    // -----------------------------
    // Envelope handling (uncached leg)
    // -----------------------------

    [Fact]
    public async Task GraphQLLeg_ExtractsTheDataPath_IntoTheResponseType()
    {
        var handler = new SequenceHandler(ProductOk);

        var result = await RunAsync<ProductAggregator>(handler, provider: null);

        Assert.Equal(BackendCallOutcome.Success, result.Outcome);
        Assert.Equal("p1", result.Product!.Id);
        Assert.Equal("Widget", result.Product.Name);
    }

    [Fact]
    public async Task GraphQLLeg_SendsAGraphQLPost_WithQueryVariablesAndOperationName()
    {
        var handler = new SequenceHandler(ProductOk);

        // The endpoint is (wrongly) declared GET: a GraphQL leg is sent as POST regardless.
        await RunAsync<ProductAggregator>(handler, provider: null, endpointMethod: "GET", routeValues: new() { ["id"] = "p1" });

        var sent = Assert.Single(handler.Requests);
        Assert.Equal("POST", sent.Method);
        using var json = JsonDocument.Parse(sent.Body!);
        Assert.Equal(ProductAggregator.Query, json.RootElement.GetProperty("query").GetString());
        Assert.Equal("p1", json.RootElement.GetProperty("variables").GetProperty("id").GetString());
        Assert.Equal("GetProduct", json.RootElement.GetProperty("operationName").GetString());
    }

    [Fact]
    public async Task GraphQLLeg_NestedDataPath_IsExtracted()
    {
        var handler = new SequenceHandler("""{"data":{"catalog":{"featured":{"id":"p9","name":"Gadget"}}}}""");

        var result = await RunAsync<NestedPathAggregator>(handler, provider: null);

        Assert.Equal("p9", result.Product!.Id);
    }

    [Fact]
    public async Task GraphQLLeg_ErrorsOverHttp200_IsAFailedLeg_NotASuccessWithADefaultObject()
    {
        var handler = new SequenceHandler(ResolverFailure);

        var result = await RunAsync<ProductAggregator>(handler, provider: null);

        Assert.Equal(BackendCallOutcome.Failed, result.Outcome);
        Assert.Null(result.Product);
    }

    [Fact]
    public async Task GraphQLLeg_PartialDataWithErrors_IsAFailedLeg()
    {
        var handler = new SequenceHandler(PartialDataWithErrors);

        var result = await RunAsync<ProductAggregator>(handler, provider: null);

        Assert.Equal(BackendCallOutcome.Failed, result.Outcome);
        Assert.Null(result.Product);
    }

    [Fact]
    public async Task GraphQLLeg_NullAtTheDataPath_WithoutErrors_IsReturnedNull()
    {
        var handler = new SequenceHandler("""{"data":{"product":null}}""");

        var result = await RunAsync<ProductAggregator>(handler, provider: null);

        Assert.Equal(BackendCallOutcome.ReturnedNull, result.Outcome);
    }

    [Fact]
    public async Task GraphQLLeg_TransportFailure_IsAFailedLeg()
    {
        var handler = new SequenceHandler((HttpStatusCode.InternalServerError, "oops"));

        var result = await RunAsync<ProductAggregator>(handler, provider: null);

        Assert.Equal(BackendCallOutcome.Failed, result.Outcome);
    }

    // -----------------------------
    // WithGraphQLCache
    // -----------------------------

    [Fact]
    public async Task CachedGraphQLLeg_ErrorResponseOverHttp200_IsNeverCached()
    {
        using var provider = BuildCacheProvider();
        // A transient resolver failure, then the backend recovers.
        var handler = new SequenceHandler(ResolverFailure, ProductOk);

        var first = await RunAsync<CachedProductAggregator>(handler, provider);
        var second = await RunAsync<CachedProductAggregator>(handler, provider);
        var third = await RunAsync<CachedProductAggregator>(handler, provider);

        Assert.Equal(BackendCallOutcome.Failed, first.Outcome);
        Assert.Null(first.Product);

        // The failure was not stored: the next request reaches the backend and gets the data...
        Assert.Equal(BackendCallOutcome.Success, second.Outcome);
        Assert.Equal("Widget", second.Product!.Name);

        // ...and only that successful result is cached.
        Assert.Equal("Widget", third.Product!.Name);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task CachedGraphQLLeg_PartialDataWithErrors_IsNeverCached()
    {
        using var provider = BuildCacheProvider();
        var handler = new SequenceHandler(PartialDataWithErrors, PartialDataWithErrors);

        await RunAsync<CachedProductAggregator>(handler, provider);
        await RunAsync<CachedProductAggregator>(handler, provider);

        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task CachedGraphQLLeg_CachesTheExtractedValue_BackendCalledOnce()
    {
        using var provider = BuildCacheProvider();
        var handler = new SequenceHandler(ProductOk);

        var first = await RunAsync<CachedProductAggregator>(handler, provider);
        var second = await RunAsync<CachedProductAggregator>(handler, provider);

        Assert.Equal("Widget", first.Product!.Name);
        Assert.Equal("Widget", second.Product!.Name);
        Assert.Equal("p1", second.Product.Id);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task CachedGraphQLLeg_DifferentVariables_AreDifferentEntries()
    {
        using var provider = BuildCacheProvider();
        var handler = new SequenceHandler(
            ProductOk,
            """{"data":{"product":{"id":"p2","name":"Gadget"}}}""");

        var p1 = await RunAsync<CachedProductAggregator>(handler, provider, routeValues: new() { ["id"] = "p1" });
        var p2 = await RunAsync<CachedProductAggregator>(handler, provider, routeValues: new() { ["id"] = "p2" });
        var p1Again = await RunAsync<CachedProductAggregator>(handler, provider, routeValues: new() { ["id"] = "p1" });

        Assert.Equal("Widget", p1.Product!.Name);
        Assert.Equal("Gadget", p2.Product!.Name);
        Assert.Equal("Widget", p1Again.Product!.Name);
        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public void CacheKey_GraphQLLeg_VariesByDataPath()
    {
        var request = new BackendRequest { Method = "POST", Url = GraphQLUrl };
        var body = GraphQLExtensions.CreateRequest("{ a b }");
        var ctx = TestFixtures.CreateTransformerContext(cancellationToken: TestContext.Current.CancellationToken);

        var a = BackendCacheKey.Build(KeyConfig(dataPath: "a"), request, body, ctx, "T");
        var b = BackendCacheKey.Build(KeyConfig(dataPath: "b"), request, body, ctx, "T");

        Assert.NotEqual(a, b);
    }

    // -----------------------------
    // Declaration rules
    // -----------------------------

    [Fact]
    public async Task LegPostingItsQueryThroughWithBody_WithGraphQLCache_IsRejected_BeforeAnyBackendCall()
    {
        // Such a leg is a plain HTTP call: a GraphQL error response (HTTP 200) would count as a
        // success and be cached for the whole TTL.
        using var provider = BuildCacheProvider();
        var handler = new SequenceHandler(ProductOk);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => RunAsync<WithBodyGraphQLCacheAggregator>(handler, provider));

        Assert.Contains("WithGraphQL(", ex.Message);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void LegPostingItsQueryThroughWithBody_WithGraphQLCache_FailsTheBootCheck()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddHybridCache();
        using var app = builder.Build();

        var ex = Assert.Throws<InvalidOperationException>(() =>
            app.MapTransformer<WithBodyGraphQLCacheAggregator, LegResult>()
                .FromGet("/product")
                .ToBackends(NamedBackendEndpoint.FromTuple("Catalog", "POST", GraphQLUrl, BackendAuthPolicies.None))
                .AllowAnonymous()
                .Build());

        Assert.Contains("WithGraphQL(", ex.Message);
    }

    [Fact]
    public void WithGraphQLCache_OnAWithGraphQLLeg_PassesTheBootCheck_InEitherOrder()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddHybridCache();
        using var app = builder.Build();

        var thrown = Record.Exception(() =>
        {
            app.MapTransformer<CachedProductAggregator, LegResult>()
                .FromGet("/product/{id}")
                .ToBackends(NamedBackendEndpoint.FromTuple("Catalog", "POST", GraphQLUrl, BackendAuthPolicies.None))
                .AllowAnonymous()
                .Build();
            app.MapTransformer<CacheDeclaredFirstAggregator, LegResult>()
                .FromGet("/product2/{id}")
                .ToBackends(NamedBackendEndpoint.FromTuple("Catalog", "POST", GraphQLUrl, BackendAuthPolicies.None))
                .AllowAnonymous()
                .Build();
        });

        Assert.Null(thrown);
    }

    [Fact]
    public async Task GraphQLLeg_CachedWithPlainWithCache_IsRejected()
    {
        // Declared GET so the verb guard alone would have let it through; the leg is sent as POST.
        using var provider = BuildCacheProvider();
        var handler = new SequenceHandler(ProductOk);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => RunAsync<PlainCacheOnGraphQLAggregator>(handler, provider, endpointMethod: "GET"));

        Assert.Contains("WithGraphQLCache", ex.Message);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void WithGraphQL_AndWithBody_CannotBeCombined()
    {
        var afterBody = Assert.Throws<InvalidOperationException>(() =>
            new AggregatorBuilder().Backend<Product>("Catalog")
                .WithBody(_ => new { })
                .WithGraphQL("{ product { id } }", dataPath: "product"));
        var afterGraphQL = Assert.Throws<InvalidOperationException>(() =>
            new AggregatorBuilder().Backend<Product>("Catalog")
                .WithGraphQL("{ product { id } }", dataPath: "product")
                .WithBody(_ => new { }));

        Assert.Contains("WithBody", afterBody.Message);
        Assert.Contains("WithBody", afterGraphQL.Message);
    }

    [Theory]
    [InlineData("", "product")]
    [InlineData("{ product { id } }", "")]
    [InlineData("{ product { id } }", " ")]
    public void WithGraphQL_RequiresAQueryAndADataPath(string query, string dataPath)
    {
        Assert.Throws<ArgumentException>(() =>
            new AggregatorBuilder().Backend<Product>("Catalog").WithGraphQL(query, dataPath));
    }

    // -----------------------------
    // Helpers
    // -----------------------------

    private static ServiceProvider BuildCacheProvider()
    {
        var services = new ServiceCollection();
        services.AddHybridCache();
        return services.BuildServiceProvider();
    }

    private static BackendCallConfig KeyConfig(string dataPath) => new("Catalog", typeof(Product))
    {
        // Invoke delegates are unused by BackendCacheKey.Build.
        Cache = new CacheSpec(TimeSpan.FromMinutes(5), VaryByUser: false, VaryBy: null, Invoke: null!, AllowPost: true),
        GraphQL = new GraphQLLegSpec("{ a b }", dataPath, VariablesFactory: null, OperationName: null, Invoke: null!),
    };

    private static async Task<LegResult> RunAsync<TTransformer>(
        SequenceHandler handler,
        IServiceProvider? provider,
        string endpointMethod = "POST",
        Dictionary<string, object?>? routeValues = null)
        where TTransformer : AggregatingTransformer<LegResult>, new()
    {
        var registry = new BackendAuthHandlerRegistry();
        registry.Register(new NoneAuthHandler());
        var caller = new BackendCaller(
            new SingleHandlerHttpClientFactory(handler),
            registry,
            new ContentSerializer(),
            metrics: null,
            logger: NullLogger<BackendCaller>.Instance,
            coreOptions: Options.Create(new PortaCoreOptions()));

        var context = new TransformerContext
        {
            AuthContext = TestFixtures.CreateAuthContext(),
            BackendCaller = caller,
            HttpContext = TestFixtures.CreateHttpContext(serviceProvider: provider ?? new ServiceCollection().BuildServiceProvider()),
            RouteValues = routeValues ?? new() { ["id"] = "p1" },
            QueryParameters = new Dictionary<string, StringValues>(),
            RequestHeaders = new Dictionary<string, StringValues>(),
            Properties = new Dictionary<string, object>
            {
                ["NamedBackends"] = TestFixtures.CreateNamedBackends(("Catalog", endpointMethod, GraphQLUrl, BackendAuthPolicies.None)),
            },
            Logger = NullLogger.Instance,
            CancellationToken = TestContext.Current.CancellationToken,
        };

        return await new TTransformer().TransformAsync(context);
    }

    public sealed class Product
    {
        public string Id { get; set; } = "";
        public string Name { get; set; } = "";
    }

    public sealed class LegResult
    {
        public Product? Product { get; set; }
        public GraphQLResponse? Envelope { get; set; }
        public BackendCallOutcome Outcome { get; set; }
    }

    public abstract class ProductAggregatorBase : AggregatingTransformer<LegResult>
    {
        public const string Query = "query GetProduct($id: ID!) { product(id: $id) { id name } }";

        protected override LegResult MapResults(AggregatorResults results, TransformerContext context) => new()
        {
            Product = results.Get<Product>("Catalog"),
            Outcome = results.GetOutcome("Catalog"),
        };
    }

    private sealed class ProductAggregator : ProductAggregatorBase
    {
        protected override void Configure(AggregatorBuilder builder)
            => builder.Backend<Product>("Catalog")
                .WithGraphQL(Query, dataPath: "product",
                    variables: ctx => new { id = ctx.RouteValues["id"] },
                    operationName: "GetProduct");
    }

    private sealed class NestedPathAggregator : ProductAggregatorBase
    {
        protected override void Configure(AggregatorBuilder builder)
            => builder.Backend<Product>("Catalog")
                .WithGraphQL("{ catalog { featured { id name } } }", dataPath: "catalog.featured");
    }

    public sealed class CachedProductAggregator : ProductAggregatorBase
    {
        protected override void Configure(AggregatorBuilder builder)
            => builder.Backend<Product>("Catalog")
                .WithGraphQL(Query, dataPath: "product", variables: ctx => new { id = ctx.RouteValues["id"] })
                .WithGraphQLCache(TimeSpan.FromMinutes(5));
    }

    public sealed class CacheDeclaredFirstAggregator : ProductAggregatorBase
    {
        protected override void Configure(AggregatorBuilder builder)
            => builder.Backend<Product>("Catalog")
                .WithGraphQLCache(TimeSpan.FromMinutes(5))
                .WithGraphQL(Query, dataPath: "product", variables: ctx => new { id = ctx.RouteValues["id"] });
    }

    public sealed class WithBodyGraphQLCacheAggregator : AggregatingTransformer<LegResult>
    {
        protected override void Configure(AggregatorBuilder builder)
            => builder.Backend<GraphQLResponse>("Catalog")
                .WithBody(_ => GraphQLExtensions.CreateRequest(ProductAggregatorBase.Query))
                .WithGraphQLCache(TimeSpan.FromMinutes(5));

        protected override LegResult MapResults(AggregatorResults results, TransformerContext context) => new()
        {
            Envelope = results.Get<GraphQLResponse>("Catalog"),
            Outcome = results.GetOutcome("Catalog"),
        };
    }

    private sealed class PlainCacheOnGraphQLAggregator : ProductAggregatorBase
    {
        protected override void Configure(AggregatorBuilder builder)
            => builder.Backend<Product>("Catalog")
                .WithGraphQL(Query, dataPath: "product")
                .WithCache(TimeSpan.FromMinutes(5));
    }

    private sealed class SingleHandlerHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    /// <summary>
    /// Answers each request with the next configured response (the last one repeats) and records
    /// what was sent.
    /// </summary>
    private sealed class SequenceHandler : HttpMessageHandler
    {
        private readonly (HttpStatusCode Status, string Body)[] _responses;
        private int _next = -1;

        public SequenceHandler(params string[] okBodies)
            => _responses = [.. okBodies.Select(b => (HttpStatusCode.OK, b))];

        public SequenceHandler(params (HttpStatusCode Status, string Body)[] responses) => _responses = responses;

        public ConcurrentQueue<(string Method, string? Body)> Requests { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Enqueue((request.Method.Method, body));

            var index = Math.Min(Interlocked.Increment(ref _next), _responses.Length - 1);
            var (status, responseBody) = _responses[index];
            return new HttpResponseMessage(status)
            {
                Content = new StringContent(responseBody, Encoding.UTF8, "application/json"),
            };
        }
    }
}
