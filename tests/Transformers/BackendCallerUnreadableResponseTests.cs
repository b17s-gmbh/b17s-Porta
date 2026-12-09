using System.Net;
using System.Net.Http.Headers;
using System.Text;

using b17s.Porta.Configuration;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// What a backend answers is input the BFF does not control. A response the typed paths cannot
/// read must come back as a <c>502</c> <see cref="BackendErrorType.InvalidResponse"/> result,
/// never as an exception that the endpoint turns into a <c>500</c> - and no value of
/// <see cref="PortaCoreOptions.MaxBackendResponseBytes"/> may make the read itself throw.
/// </summary>
public sealed class BackendCallerUnreadableResponseTests
{
    private static readonly BackendRequest Request = new() { Method = "GET", Url = "https://backend.test/items" };

    // ---- charset the runtime knows but does not decode ----------------------------------

    [Fact]
    public async Task ErrorStatus_WithCharsetTheRuntimeRefuses_KeepsTheBackendsStatus()
    {
        // On a non-2xx the body is only read for the log; not being able to decode it must not
        // replace the backend's own answer.
        var caller = CreateCaller(new ByteHandler(HttpStatusCode.NotFound, "gone", "text/plain; charset=utf-7"));

        var result = await caller.CallAsync<Item>(Request, TestContext.Current.CancellationToken);

        Assert.False(result.IsSuccess);
        Assert.Equal(404, result.StatusCode);
    }

    [Fact]
    public async Task GraphQL_ErrorStatus_WithCharsetTheRuntimeRefuses_KeepsTheBackendsStatus()
    {
        var caller = CreateCaller(new ByteHandler(HttpStatusCode.NotFound, "gone", "text/plain; charset=utf-7"));

        var result = await caller.CallGraphQLAsync<Item>(
            Request, "{ item { id } }", variables: null, dataPath: "item",
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.False(result.IsSuccess);
        Assert.Equal(404, result.HttpStatusCode);
    }

    // ---- MaxBackendResponseBytes <= 0 (no cap) decodes like the capped path ----------------

    [Theory]
    [InlineData(0)]
    [InlineData(10 * 1024 * 1024)]
    public async Task UnknownCharset_IsReadAsUtf8_WithAndWithoutACap(long maxBytes)
    {
        // With a cap an unknown label always fell back to UTF-8; without one ReadAsStringAsync
        // threw InvalidOperationException - a 500 - for the same response.
        var caller = CreateCaller(
            new ByteHandler(HttpStatusCode.OK, """{"id":"a"}""", "application/json; charset=no-such-charset"),
            maxBackendResponseBytes: maxBytes);

        var result = await caller.CallAsync<Item>(Request, TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess, result.Error);
        Assert.Equal("a", result.Value!.Id);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10 * 1024 * 1024)]
    public async Task ByteOrderMark_IsConsumed_WithAndWithoutACap(long maxBytes)
    {
        var body = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes("""{"id":"ü"}""")).ToArray();
        var caller = CreateCaller(new RawBytesHandler(body, "application/json"), maxBackendResponseBytes: maxBytes);

        var result = await caller.CallAsync<Item>(Request, TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess, result.Error);
        Assert.Equal("ü", result.Value!.Id);
    }

    // ---- null where the response type has no null ---------------------------------------

    // The built-in serializer already refuses these (JsonException / InvalidOperationException,
    // both mapped); pinned so the null guard below cannot change that.
    [Theory]
    [InlineData("application/json", "null")]
    [InlineData("application/xml", """<int xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true" />""")]
    public async Task NullBody_ForAValueType_IsAnUnreadableResponse(string contentType, string body)
    {
        var caller = CreateCaller(new ByteHandler(HttpStatusCode.OK, body, contentType));

        var result = await caller.CallAsync<int>(Request, TestContext.Current.CancellationToken);

        Assert.False(result.IsSuccess);
        Assert.Equal(502, result.StatusCode);
        Assert.Equal(BackendErrorType.InvalidResponse, result.ErrorType);
    }

    [Fact]
    public async Task NullFromACustomSerializer_ForAValueType_IsAnUnreadableResponse()
    {
        var caller = CreateCaller(
            new ByteHandler(HttpStatusCode.OK, "anything", "application/json"),
            serializer: new NullSerializer());

        var result = await caller.CallAsync<int>(Request, TestContext.Current.CancellationToken);

        Assert.False(result.IsSuccess);
        Assert.Equal(502, result.StatusCode);
        Assert.Equal(BackendErrorType.InvalidResponse, result.ErrorType);
    }

    [Fact]
    public async Task NullBody_ForAReferenceOrNullableType_StaysASuccess()
    {
        var caller = CreateCaller(new ByteHandler(HttpStatusCode.OK, "null", "application/json"));

        var reference = await caller.CallAsync<Item>(Request, TestContext.Current.CancellationToken);
        var nullable = await caller.CallAsync<int?>(Request, TestContext.Current.CancellationToken);

        Assert.True(reference.IsSuccess);
        Assert.Null(reference.Value);
        Assert.True(nullable.IsSuccess);
        Assert.Null(nullable.Value);
    }

    // ---- MaxBackendResponseBytes at the top of its range ---------------------------------

    [Theory]
    [InlineData(long.MaxValue)]
    [InlineData(long.MaxValue - 1)]
    [InlineData((long)int.MaxValue + 1)]
    public async Task VeryLargeResponseCap_ReadsTheBody(long maxBytes)
    {
        var caller = CreateCaller(
            new ByteHandler(HttpStatusCode.OK, """{"id":"a"}""", "application/json"), maxBackendResponseBytes: maxBytes);

        var result = await caller.CallAsync<Item>(Request, TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess, result.Error);
        Assert.Equal("a", result.Value!.Id);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(long.MaxValue)]
    public async Task NoOrHugeCap_BodyBeyondWhatABufferHolds_IsTooLarge(long maxBytes)
    {
        // A declared length a byte buffer cannot hold is refused up front, as any body over a cap.
        var handler = new RawBytesHandler("{}"u8.ToArray(), "application/json", declaredLength: (long)Array.MaxLength + 1);
        var caller = CreateCaller(handler, maxBackendResponseBytes: maxBytes);

        var result = await caller.CallAsync<Item>(Request, TestContext.Current.CancellationToken);

        Assert.False(result.IsSuccess);
        Assert.Equal(502, result.StatusCode);
        Assert.Equal("Backend response exceeds maximum allowed size", result.Error);
    }

    private static BackendCaller CreateCaller(
        HttpMessageHandler handler,
        long maxBackendResponseBytes = 10 * 1024 * 1024,
        IContentSerializer? serializer = null)
    {
        var registry = new BackendAuthHandlerRegistry();
        registry.Register(new NoneAuthHandler());

        return new BackendCaller(
            new SingleHandlerHttpClientFactory(handler),
            registry,
            serializer ?? new ContentSerializer(),
            metrics: null,
            logger: NullLogger<BackendCaller>.Instance,
            coreOptions: Options.Create(new PortaCoreOptions { MaxBackendResponseBytes = maxBackendResponseBytes }));
    }

    private sealed record Item
    {
        public string Id { get; init; } = "";
    }

    private sealed class SingleHandlerHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    // Raw bytes plus a Content-Type the test controls completely, charset included.
    private sealed class ByteHandler(HttpStatusCode status, string body, string contentType) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var content = new ByteArrayContent(Encoding.ASCII.GetBytes(body));
            content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
            return Task.FromResult(new HttpResponseMessage(status) { Content = content });
        }
    }

    private sealed class RawBytesHandler(byte[] body, string contentType, long? declaredLength = null) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var content = new ByteArrayContent(body);
            content.Headers.ContentType = MediaTypeHeaderValue.Parse(contentType);
            if (declaredLength is { } length)
            {
                content.Headers.ContentLength = length;
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content });
        }
    }

    private sealed class NullSerializer : IContentSerializer
    {
        public string Serialize<T>(T value, ContentType contentType) => string.Empty;
        public string Serialize(object value, Type type, ContentType contentType) => string.Empty;
        public T? Deserialize<T>(string content, ContentType contentType) => default;
        public object? Deserialize(string content, Type type, ContentType contentType) => null;
    }
}
