using System.Net;
using System.Text;

using b17s.Porta.Extensions;
using b17s.Porta.Transformers;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http.Resilience;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// <c>WithTimeout(t)</c> together with <c>WithRetries(n)</c>, through the backend clients exactly
/// as <c>AddPortaCore</c> registers them (only the primary handler and the back-off delay are
/// replaced).
/// <para>
/// Before the fix <c>BackendCaller</c> also set <c>HttpClient.Timeout = t</c> on the retry client.
/// That timeout spans the whole resilience pipeline, so it expired together with the first
/// attempt's timeout: the call ended in 504 after one attempt and a timeout was never retried.
/// </para>
/// <para>
/// Also covered: a raw call whose body is a one-shot stream must not be retried at all - a retry
/// cannot re-send the stream and used to surface as an InvalidOperationException (500) instead of
/// the backend's own answer.
/// </para>
/// </summary>
public sealed class BackendCallerTimeoutWithRetriesTests
{
    private static readonly TimeSpan AttemptTimeout = TimeSpan.FromMilliseconds(400);

    [Fact]
    public async Task TypedCall_AttemptThatTimesOut_IsRetried()
    {
        var backend = new ScriptedBackend(hangOnCalls: 1, HttpStatusCode.OK);
        await using var provider = BuildServices(backend);
        using var scope = provider.CreateScope();
        var caller = scope.ServiceProvider.GetRequiredService<IBackendCaller>();

        var result = await caller.CallAsync(
            Request("GET") with { Timeout = AttemptTimeout, EnableRetries = true, MaxRetryAttempts = 2 },
            TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess, $"Expected the retry to succeed, got {result.StatusCode} {result.Error}");
        Assert.Equal(2, backend.CallCount);
    }

    [Fact]
    public async Task RawCall_AttemptThatTimesOut_IsRetried()
    {
        var backend = new ScriptedBackend(hangOnCalls: 1, HttpStatusCode.OK);
        await using var provider = BuildServices(backend);
        using var scope = provider.CreateScope();
        var caller = scope.ServiceProvider.GetRequiredService<IBackendCaller>();

        using var result = await caller.CallRawAsync(
            Request("GET") with { Timeout = AttemptTimeout, EnableRetries = true, MaxRetryAttempts = 2 },
            TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess, $"Expected the retry to succeed, got {result.StatusCode} {result.Error}");
        Assert.Equal(200, result.StatusCode);
        Assert.Equal(2, backend.CallCount);
    }

    [Fact]
    public async Task WithRetries_EveryAttemptTimesOut_EndsIn504_WithinTheTotalBudget()
    {
        // The total budget is twice the attempt timeout, so a backend that never answers is
        // given up on after the second attempt at the latest - not after n attempts.
        var backend = new ScriptedBackend(hangOnCalls: int.MaxValue, HttpStatusCode.OK);
        await using var provider = BuildServices(backend);
        using var scope = provider.CreateScope();
        var caller = scope.ServiceProvider.GetRequiredService<IBackendCaller>();

        var result = await caller.CallAsync(
            Request("GET") with { Timeout = AttemptTimeout, EnableRetries = true, MaxRetryAttempts = 3 },
            TestContext.Current.CancellationToken);

        Assert.Equal(504, result.StatusCode);
        Assert.Equal(BackendErrorType.Timeout, result.ErrorType);
        Assert.Equal(2, backend.CallCount);
    }

    [Fact]
    public async Task WithoutRetries_TheTimeoutStillEndsTheSingleAttempt()
    {
        var backend = new ScriptedBackend(hangOnCalls: 1, HttpStatusCode.OK);
        await using var provider = BuildServices(backend);
        using var scope = provider.CreateScope();
        var caller = scope.ServiceProvider.GetRequiredService<IBackendCaller>();

        var result = await caller.CallAsync(
            Request("GET") with { Timeout = AttemptTimeout },
            TestContext.Current.CancellationToken);

        Assert.Equal(504, result.StatusCode);
        Assert.Equal(1, backend.CallCount);
    }

    [Fact]
    public async Task RawCall_OneShotBody_IsNotRetried_AndReturnsTheBackendsStatus()
    {
        // PUT is idempotent, so the pipeline would retry the 503.
        var backend = new ScriptedBackend(hangOnCalls: 0, HttpStatusCode.ServiceUnavailable, HttpStatusCode.OK);
        await using var provider = BuildServices(backend);
        using var scope = provider.CreateScope();
        var caller = scope.ServiceProvider.GetRequiredService<IBackendCaller>();

        using var body = new OneShotStream("upload-bytes"u8.ToArray());
        using var result = await caller.CallRawAsync(
            Request("PUT") with { EnableRetries = true, MaxRetryAttempts = 2 },
            body, "application/octet-stream", TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess, $"Expected the backend's response, got {result.StatusCode} {result.Error}");
        Assert.Equal(503, result.StatusCode);
        Assert.Equal(1, backend.CallCount);
        Assert.Equal(["upload-bytes"], backend.Bodies);
    }

    [Fact]
    public async Task RawCall_SeekableBody_IsRetried_WithTheWholeBody()
    {
        var backend = new ScriptedBackend(hangOnCalls: 0, HttpStatusCode.ServiceUnavailable, HttpStatusCode.OK);
        await using var provider = BuildServices(backend);
        using var scope = provider.CreateScope();
        var caller = scope.ServiceProvider.GetRequiredService<IBackendCaller>();

        using var body = new MemoryStream("upload-bytes"u8.ToArray());
        using var result = await caller.CallRawAsync(
            Request("PUT") with { EnableRetries = true, MaxRetryAttempts = 2 },
            body, "application/octet-stream", TestContext.Current.CancellationToken);

        Assert.Equal(200, result.StatusCode);
        Assert.Equal(["upload-bytes", "upload-bytes"], backend.Bodies);
    }

    private static BackendRequest Request(string method) => new()
    {
        Method = method,
        Url = "https://backend.test/data",
    };

    private static ServiceProvider BuildServices(HttpMessageHandler backend)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddPortaCore();

        services.AddHttpClient(PortaHttpClients.Backend)
            .ConfigurePrimaryHttpMessageHandler(() => backend);
        services.AddHttpClient(PortaHttpClients.BackendWithRetries)
            .ConfigurePrimaryHttpMessageHandler(() => backend);

        // Porta's own configuration of the pipeline stays in place; only the back-off (2s,
        // exponential, jittered by default) is shortened so the tests do not sleep through it.
        services.Configure<HttpStandardResilienceOptions>(
            $"{PortaHttpClients.BackendWithRetries}-standard",
            options =>
            {
                options.Retry.Delay = TimeSpan.FromMilliseconds(10);
                options.Retry.BackoffType = Polly.DelayBackoffType.Constant;
                options.Retry.UseJitter = false;
            });

        return services.BuildServiceProvider();
    }

    /// <summary>
    /// Never answers the first <paramref name="hangOnCalls"/> calls (until the attempt is
    /// cancelled), then returns the given statuses in order, repeating the last.
    /// </summary>
    private sealed class ScriptedBackend(int hangOnCalls, params HttpStatusCode[] statuses) : HttpMessageHandler
    {
        private int _calls;

        public int CallCount => _calls;
        public List<string> Bodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var call = Interlocked.Increment(ref _calls);
            if (request.Content is not null)
            {
                // Copied, not buffered, as a socket handler does: a second copy of a one-shot
                // stream then fails the way it does against a real backend.
                using var sent = new MemoryStream();
                await request.Content.CopyToAsync(sent, cancellationToken);
                Bodies.Add(Encoding.UTF8.GetString(sent.ToArray()));
            }

            if (call <= hangOnCalls)
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }

            var index = call - hangOnCalls - 1;
            return new HttpResponseMessage(statuses[Math.Min(index, statuses.Length - 1)])
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json"),
            };
        }
    }

    /// <summary>A forward-only stream, like the inbound request body of a raw-forward endpoint.</summary>
    private sealed class OneShotStream(byte[] data) : Stream
    {
        private readonly MemoryStream _inner = new(data);

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
