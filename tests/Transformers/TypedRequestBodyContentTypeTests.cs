using System.Collections.Concurrent;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Serialization;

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
using Microsoft.Extensions.Logging;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// A typed endpoint with a request type reads its body as JSON and nothing else. A body sent with
/// another Content-Type used to be skipped like an absent one - the transformer got
/// <c>request = null</c> and called the backend without the payload - and is answered with 415 now.
/// The 415 is kept to real media-type faults: a serializer that cannot handle the request type
/// (an <see cref="InvalidOperationException"/> from System.Text.Json) is a server bug and a 500.
/// </summary>
public sealed class TypedRequestBodyContentTypeTests
{
    private const string BackendUrl = "https://backend.test/orders";
    private const int RequestRejectedEventId = 14046;
    private const int TransformerErrorEventId = 14041;

    [Theory]
    [InlineData("text/plain")]
    [InlineData("application/x-www-form-urlencoded")]
    [InlineData("application/xml")]
    public async Task BodyWithNonJsonContentType_Is415_AndNeverReachesTheTransformer(string mediaType)
    {
        using var fixture = await StartAsync();
        var (bff, transformer, backend) = (fixture.Bff, fixture.Transformer, fixture.Backend);

        var content = new StringContent("""{"item":"book"}""", Encoding.UTF8, mediaType);
        var response = await bff.GetTestServer().CreateClient()
            .PostAsync("/api/orders", content, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
        Assert.False(transformer.Invoked);
        Assert.Empty(backend.RecordedCalls);
    }

    [Fact]
    public async Task BodyWithoutContentType_Is415()
    {
        using var fixture = await StartAsync();
        var (bff, transformer) = (fixture.Bff, fixture.Transformer);

        var content = new ByteArrayContent(Encoding.UTF8.GetBytes("""{"item":"book"}"""));
        Assert.Null(content.Headers.ContentType);
        var response = await bff.GetTestServer().CreateClient()
            .PostAsync("/api/orders", content, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
        Assert.False(transformer.Invoked);
    }

    [Fact]
    public async Task ChunkedBodyWithNonJsonContentType_Is415()
    {
        using var fixture = await StartAsync();
        var (bff, transformer) = (fixture.Bff, fixture.Transformer);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/orders")
        {
            Content = new StreamContent(new MemoryStream(Encoding.UTF8.GetBytes("item=book"))),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
        request.Headers.TransferEncodingChunked = true;
        var response = await bff.GetTestServer().CreateClient().SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
        Assert.False(transformer.Invoked);
    }

    [Fact]
    public async Task RequestWithoutBody_StillReachesTheTransformerWithNull()
    {
        using var fixture = await StartAsync();
        var (bff, transformer) = (fixture.Bff, fixture.Transformer);

        var response = await bff.GetTestServer().CreateClient()
            .PostAsync("/api/orders", content: null, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(transformer.Invoked);
        Assert.Null(transformer.LastRequest);
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("DELETE")]
    public async Task JsonContentTypeWithEmptyBody_ReachesTheTransformerWithNull(string method)
    {
        // Many HTTP clients send Content-Type: application/json on every request, including
        // body-less DELETEs and POST triggers with Content-Length: 0. No body is no body.
        using var fixture = await StartAsync(method);
        var (bff, transformer) = (fixture.Bff, fixture.Transformer);

        using var request = new HttpRequestMessage(new HttpMethod(method), "/api/orders")
        {
            Content = new ByteArrayContent([]),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Content.Headers.ContentLength = 0;
        var response = await bff.GetTestServer().CreateClient().SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(transformer.Invoked);
        Assert.Null(transformer.LastRequest);
    }

    [Fact]
    public async Task EmptyChunkedBodyWithJsonContentType_Is400()
    {
        // A chunked request announces a body. With nothing in it, it is malformed JSON.
        using var fixture = await StartAsync();
        var (bff, transformer) = (fixture.Bff, fixture.Transformer);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/orders")
        {
            Content = new StreamContent(new MemoryStream()),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Headers.TransferEncodingChunked = true;
        var response = await bff.GetTestServer().CreateClient().SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.False(transformer.Invoked);
    }

    [Fact]
    public async Task ChunkedJsonBody_IsRead()
    {
        using var fixture = await StartAsync();
        var (bff, transformer) = (fixture.Bff, fixture.Transformer);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/orders")
        {
            Content = new StreamContent(new MemoryStream(Encoding.UTF8.GetBytes("""{"item":"book"}"""))),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        request.Headers.TransferEncodingChunked = true;
        var response = await bff.GetTestServer().CreateClient().SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("book", transformer.LastRequest?.Item);
    }

    [Theory]
    [InlineData("application/json")]
    [InlineData("application/json; charset=utf-8")]
    [InlineData("application/json; charset=UTF-8")]
    [InlineData("application/json; charset=utf-16")]
    [InlineData("application/vnd.orders+json")]
    public async Task JsonBody_IsRead(string contentType)
    {
        using var fixture = await StartAsync();
        var (bff, transformer) = (fixture.Bff, fixture.Transformer);

        var encoding = contentType.Contains("utf-16", StringComparison.Ordinal) ? Encoding.Unicode : Encoding.UTF8;
        var content = new ByteArrayContent(encoding.GetBytes("""{"item":"book"}"""));
        content.Headers.TryAddWithoutValidation("Content-Type", contentType);
        var response = await bff.GetTestServer().CreateClient()
            .PostAsync("/api/orders", content, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("book", transformer.LastRequest?.Item);
    }

    [Fact]
    public async Task NonJsonBody_RejectionIsLogged()
    {
        using var fixture = await StartAsync();
        var (bff, logs) = (fixture.Bff, fixture.Logs);

        await bff.GetTestServer().CreateClient().PostAsync(
            "/api/orders", new StringContent("hello", Encoding.UTF8, "text/plain"), TestContext.Current.CancellationToken);

        Assert.Single(logs.Entries, e => e.EventId.Id == RequestRejectedEventId);
    }

    [Fact]
    public async Task RequestTypeTheSerializerCannotHandle_Is500_NotBlamedOnTheClient()
    {
        // Two properties mapped to one JSON name: System.Text.Json refuses the type with an
        // InvalidOperationException - the same exception type ReadFromJsonAsync uses for an
        // undecodable charset. This is a server bug and must not be answered as a 415.
        var logs = new CapturingLoggerProvider();
        var backend = new MockBackendCaller().SetupResponse(BackendUrl, new OrderResponse { Status = "ok" });
        using var bff = await StartHostAsync(
            endpoints => endpoints
                .MapTransformer<CollidingTransformer, CollidingRequest, OrderResponse>()
                .FromPost("/api/orders")
                .ToPost(BackendUrl)
                .AllowAnonymous()
                .Build(),
            services => services.AddScoped<CollidingTransformer>(),
            backend,
            logs);

        var response = await bff.GetTestServer().CreateClient()
            .PostAsJsonAsync("/api/orders", new { a = "x" }, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        var error = Assert.Single(logs.Entries, e => e.EventId.Id == TransformerErrorEventId);
        Assert.IsType<InvalidOperationException>(error.Exception);
        Assert.DoesNotContain(logs.Entries, e => e.EventId.Id == RequestRejectedEventId);
    }

    private sealed record Fixture(IHost Bff, RecordingTransformer Transformer, MockBackendCaller Backend, CapturingLoggerProvider Logs)
        : IDisposable
    {
        public void Dispose() => Bff.Dispose();
    }

    private static async Task<Fixture> StartAsync(string method = "POST")
    {
        var logs = new CapturingLoggerProvider();
        var transformer = new RecordingTransformer();
        var backend = new MockBackendCaller().SetupResponse(BackendUrl, new OrderResponse { Status = "ok" });
        var bff = await StartHostAsync(
            endpoints =>
            {
                var builder = endpoints.MapTransformer<RecordingTransformer, OrderRequest, OrderResponse>();
                (method == "DELETE" ? builder.FromDelete("/api/orders") : builder.FromPost("/api/orders"))
                    .ToPost(BackendUrl)
                    .AllowAnonymous()
                    .Build();
            },
            services => services.AddSingleton(transformer),
            backend,
            logs);
        return new Fixture(bff, transformer, backend, logs);
    }

    private static async Task<IHost> StartHostAsync(
        Action<IEndpointRouteBuilder> configureEndpoints,
        Action<IServiceCollection> configureServices,
        MockBackendCaller backend,
        CapturingLoggerProvider logs)
    {
        var hostBuilder = new HostBuilder()
            .ConfigureWebHost(webHost =>
            {
                webHost.UseTestServer();
                webHost.ConfigureServices(services =>
                {
                    services.AddLogging(logging => logging.SetMinimumLevel(LogLevel.Trace).AddProvider(logs));
                    services.AddRouting();
                    services.AddAuthorization();
                    services.AddSingleton<IAuthenticationProvider, AnonymousAuthProvider>();
                    services.AddSingleton<IBackendCaller>(backend);
                    configureServices(services);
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

    public sealed class OrderRequest
    {
        public string? Item { get; set; }
    }

    public sealed class OrderResponse
    {
        public string Status { get; set; } = "";
    }

    public sealed class CollidingRequest
    {
        [JsonPropertyName("a")]
        public string? First { get; set; }

        [JsonPropertyName("a")]
        public string? Second { get; set; }
    }

    public sealed class RecordingTransformer : ITransformer<OrderRequest, OrderResponse>
    {
        public bool Invoked { get; private set; }
        public OrderRequest? LastRequest { get; private set; }

        public Task<OrderResponse> TransformAsync(OrderRequest? request, TransformerContext context)
        {
            Invoked = true;
            LastRequest = request;
            return Task.FromResult(new OrderResponse { Status = "ok" });
        }
    }

    public sealed class CollidingTransformer : ITransformer<CollidingRequest, OrderResponse>
    {
        public Task<OrderResponse> TransformAsync(CollidingRequest? request, TransformerContext context)
            => Task.FromResult(new OrderResponse { Status = "ok" });
    }

    private sealed class AnonymousAuthProvider : IAuthenticationProvider
    {
        public Task<AuthenticationContext> GetAuthContextAsync(HttpContext context, CancellationToken cancellationToken = default)
            => Task.FromResult(AuthenticationContext.Unauthenticated());

        public Task<AuthenticationContext?> RefreshAsync(AuthenticationContext current, CancellationToken cancellationToken = default)
            => Task.FromResult<AuthenticationContext?>(null);

        public Task InvalidateAsync(HttpContext context, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed record LogEntry(LogLevel Level, EventId EventId, string Message, Exception? Exception);

    private sealed class CapturingLoggerProvider : ILoggerProvider
    {
        public ConcurrentBag<LogEntry> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(Entries);
        public void Dispose() { }

        private sealed class CapturingLogger(ConcurrentBag<LogEntry> sink) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => sink.Add(new LogEntry(logLevel, eventId, formatter(state, exception), exception));
        }
    }
}
