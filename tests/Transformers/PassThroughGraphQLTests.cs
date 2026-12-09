using System.Net.Http.Json;
using System.Net.Mime;
using System.Text.Json;

using b17s.Porta.Tests.Integration;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// <c>MapPassThrough&lt;T&gt;().ToGraphQL(url)</c> could never work: a pass-through endpoint sends
/// no request body, so the GraphQL backend received an empty POST. The overload taking the query
/// and data path posts the operation through <c>CallGraphQLAsync</c>; the old one is obsolete.
/// Driven over real HTTP so what the backend receives is asserted, not what a mock was handed.
/// </summary>
public sealed class PassThroughGraphQLTests : IDisposable
{
    private const string BackendBase = "http://backend.test";
    private const string ProductQuery = "query Product($id: ID!) { product(id: $id) { sku title } }";

    private readonly FakeBackend _backend = new(BackendBase);

    public void Dispose() => _backend.Dispose();

    [Fact]
    public async Task ObsoleteUrlOnlyForm_PostsAnEmptyBody()
    {
        // Documents why the one-argument form is obsolete: nothing tells the backend what to run.
        _backend.MapPost("/graphql", ctx => ctx.Response.WriteAsJsonAsync(new { errors = new[] { new { message = "Must provide query string." } } }));

#pragma warning disable CS0618 // the obsolete overload is the subject of this test
        using var bff = await new PortaTestHost()
            .WithBackend(_backend)
            .MapEndpoints(endpoints => endpoints
                .MapPassThrough<Product>()
                .FromGet("/api/products/{id}")
                .ToGraphQL($"{BackendBase}/graphql")
                .AllowAnonymous()
                .Build())
            .StartAsync();
#pragma warning restore CS0618

        await bff.CreateAuthenticatedClient().GetAsync("/api/products/p9", TestContext.Current.CancellationToken);

        var recorded = Assert.Single(_backend.ReceivedRequests);
        Assert.Equal("POST", recorded.Method);
        Assert.Empty(recorded.BodyBytes);
    }

    [Fact]
    public void UrlOnlyForm_IsObsolete_AndNamesTheReplacement()
    {
        var method = typeof(PassThroughEndpointBuilder<Product>).GetMethod(
            nameof(PassThroughEndpointBuilder<Product>.ToGraphQL), [typeof(string)]);

        var obsolete = Assert.Single(method!.GetCustomAttributes(typeof(ObsoleteAttribute), inherit: false));
        Assert.Contains("ToGraphQL(url, query, dataPath", ((ObsoleteAttribute)obsolete).Message, StringComparison.Ordinal);
        Assert.False(((ObsoleteAttribute)obsolete).IsError);
    }

    [Fact]
    public async Task QueryForm_PostsTheOperation_AndReturnsTheValueAtDataPath()
    {
        _backend.MapPost("/graphql", async ctx =>
        {
            ctx.Response.ContentType = MediaTypeNames.Application.Json;
            await ctx.Response.WriteAsync("""{"data":{"product":{"sku":"p9","title":"Difference Engine"}}}""");
        });

        using var bff = await StartAsync(builder => builder
            .ToGraphQL(
                $"{BackendBase}/graphql",
                ProductQuery,
                dataPath: "product",
                variables: ctx => new { id = ctx.RouteValues["id"] },
                operationName: "Product"));

        var response = await bff.CreateAuthenticatedClient()
            .GetAsync("/api/products/p9?locale=en", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var product = await response.Content.ReadFromJsonAsync<Product>(TestContext.Current.CancellationToken);
        Assert.Equal("p9", product!.Sku);
        Assert.Equal("Difference Engine", product.Title);

        var recorded = Assert.Single(_backend.ReceivedRequests);
        Assert.Equal("POST", recorded.Method);
        Assert.Equal("/graphql", recorded.Path);
        // The inbound query string is forwarded as on every single-backend typed endpoint.
        Assert.Equal("?locale=en", recorded.QueryString);
        using var envelope = JsonDocument.Parse(recorded.Body);
        Assert.Equal(ProductQuery, envelope.RootElement.GetProperty("query").GetString());
        Assert.Equal("p9", envelope.RootElement.GetProperty("variables").GetProperty("id").GetString());
        Assert.Equal("Product", envelope.RootElement.GetProperty("operationName").GetString());
    }

    [Fact]
    public async Task QueryForm_GraphQLErrors_AreAnsweredWithTheMappedStatus()
    {
        _backend.MapPost("/graphql", async ctx =>
        {
            ctx.Response.ContentType = MediaTypeNames.Application.Json;
            await ctx.Response.WriteAsync(
                """{"data":null,"errors":[{"message":"Product not found","extensions":{"code":"NOT_FOUND"}}]}""");
        });

        using var bff = await StartAsync(builder => builder
            .ToGraphQL($"{BackendBase}/graphql", ProductQuery, dataPath: "product"));

        var response = await bff.CreateAuthenticatedClient()
            .GetAsync("/api/products/p9", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<Dictionary<string, string>>(TestContext.Current.CancellationToken);
        Assert.Equal("Product not found", body!["error"]);
    }

    [Fact]
    public async Task QueryForm_BackendHttpError_IsRelayedWithItsMappedStatus()
    {
        _backend.MapPost("/graphql", ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return Task.CompletedTask;
        });

        using var bff = await StartAsync(builder => builder
            .ToGraphQL($"{BackendBase}/graphql", ProductQuery, dataPath: "product"));

        var response = await bff.CreateAuthenticatedClient()
            .GetAsync("/api/products/p9", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
    }

    [Fact]
    public async Task ALaterToCall_ReplacesTheGraphQLBackend_AndItsOperation()
    {
        _backend.MapGet("/products/p9", ctx => ctx.Response.WriteAsJsonAsync(new Product { Sku = "p9", Title = "REST" }));

        using var bff = await StartAsync(builder => builder
            .ToGraphQL($"{BackendBase}/graphql", ProductQuery, dataPath: "product")
            .ToGet($"{BackendBase}/products/{{id}}"));

        var response = await bff.CreateAuthenticatedClient()
            .GetAsync("/api/products/p9", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var recorded = Assert.Single(_backend.ReceivedRequests);
        Assert.Equal("GET", recorded.Method);
        Assert.Empty(recorded.BodyBytes);
    }

    [Theory]
    [InlineData("", "product")]
    [InlineData(ProductQuery, " ")]
    public void QueryForm_RejectsABlankQueryOrDataPath(string query, string dataPath)
    {
        using var services = new ServiceCollection().BuildServiceProvider();
        var builder = new StubEndpointRouteBuilder(services).MapPassThrough<Product>();

        Assert.ThrowsAny<ArgumentException>(() => builder.ToGraphQL($"{BackendBase}/graphql", query, dataPath));
    }

    private sealed class StubEndpointRouteBuilder(IServiceProvider services) : Microsoft.AspNetCore.Routing.IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider => services;
        public ICollection<Microsoft.AspNetCore.Routing.EndpointDataSource> DataSources { get; } = [];
        public Microsoft.AspNetCore.Builder.IApplicationBuilder CreateApplicationBuilder() => throw new NotSupportedException();
    }

    private Task<IHost> StartAsync(Func<PassThroughEndpointBuilder<Product>, PassThroughEndpointBuilder<Product>> configure)
        => new PortaTestHost()
            .WithBackend(_backend)
            .MapEndpoints(endpoints => configure(endpoints
                    .MapPassThrough<Product>()
                    .FromGet("/api/products/{id}"))
                .AllowAnonymous()
                .Build())
            .StartAsync();

    public sealed class Product
    {
        public string? Sku { get; set; }
        public string? Title { get; set; }
    }
}
