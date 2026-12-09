using System.Collections.Concurrent;
using System.Net;

using b17s.Porta.Extensions;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace b17s.Porta.Tests.Integration;

/// <summary>
/// Raw-forward uploads over real sockets: a Kestrel BFF streaming the request body to a Kestrel
/// backend through the real <c>SocketsHttpHandler</c>. TestServer cannot stand in here - it has no
/// request body size limit, and the failure under test only takes its real shape (Kestrel's
/// <see cref="BadHttpRequestException"/> wrapped in an <see cref="HttpRequestException"/>) when
/// the body is read inside an actual HTTP send.
/// </summary>
public sealed class RawForwardKestrelUploadTests
{
    private const int MaxRequestBodySize = 1024;

    [Fact]
    public async Task UploadOverTheServerLimit_AnswersWith413_AndIsNotReportedAsABackendFailure()
    {
        // Before the fix: 502 "Backend service unavailable", an Error log and a backend-failure
        // metric - for a request the server itself refused.
        await using var backend = await UploadBackend.StartAsync();
        var logs = new LogCollector();
        using var bff = await StartBffAsync(backend.BaseAddress, logs);
        using var client = new HttpClient { BaseAddress = new Uri(AddressOf(bff)) };

        using var content = new ByteArrayContent(new byte[4 * MaxRequestBodySize]);
        using var response = await client.PostAsync("/upload", content, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.DoesNotContain(logs.Entries, e => e.Level >= LogLevel.Error);
        Assert.DoesNotContain(logs.Entries, e => e.Message.Contains("Backend call failed", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ChunkedUploadOverTheServerLimit_AnswersWith413()
    {
        // Without a Content-Length the limit trips mid-stream, after the forward has begun.
        await using var backend = await UploadBackend.StartAsync();
        var logs = new LogCollector();
        using var bff = await StartBffAsync(backend.BaseAddress, logs);
        using var client = new HttpClient { BaseAddress = new Uri(AddressOf(bff)) };

        using var request = new HttpRequestMessage(HttpMethod.Post, "/upload")
        {
            Content = new ByteArrayContent(new byte[4 * MaxRequestBodySize]),
        };
        request.Headers.TransferEncodingChunked = true;
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.DoesNotContain(logs.Entries, e => e.Level >= LogLevel.Error);
    }

    [Fact]
    public async Task UploadWithContentLength_ReachesTheBackendWithContentLength_NotChunked()
    {
        // Before the fix every forwarded body was sent chunked, whatever the client declared.
        await using var backend = await UploadBackend.StartAsync();
        using var bff = await StartBffAsync(backend.BaseAddress, new LogCollector());
        using var client = new HttpClient { BaseAddress = new Uri(AddressOf(bff)) };

        using var content = new ByteArrayContent(new byte[300]);
        using var response = await client.PostAsync("/upload", content, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        var upload = Assert.Single(backend.Uploads);
        Assert.Equal(300, upload.ContentLength);
        Assert.Null(upload.TransferEncoding);
        Assert.Equal(300, upload.BytesRead);
    }

    [Fact]
    public async Task ChunkedUpload_IsStillForwardedChunked()
    {
        await using var backend = await UploadBackend.StartAsync();
        using var bff = await StartBffAsync(backend.BaseAddress, new LogCollector());
        using var client = new HttpClient { BaseAddress = new Uri(AddressOf(bff)) };

        using var request = new HttpRequestMessage(HttpMethod.Post, "/upload")
        {
            Content = new ByteArrayContent(new byte[300]),
        };
        request.Headers.TransferEncodingChunked = true;
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        var upload = Assert.Single(backend.Uploads);
        Assert.Null(upload.ContentLength);
        Assert.Equal("chunked", upload.TransferEncoding);
        Assert.Equal(300, upload.BytesRead);
    }

    [Fact]
    public async Task UploadWhoseBodyAMiddlewareReplaced_IsForwardedChunked_NotWithTheStaleLength()
    {
        // Request decompression swaps the body for the decompressed stream and leaves
        // Content-Length at the compressed size. Declaring that length to the backend would
        // fail the call: the body that follows is longer.
        await using var backend = await UploadBackend.StartAsync();
        using var bff = await StartBffAsync(backend.BaseAddress, new LogCollector(), decompressRequests: true);
        using var client = new HttpClient { BaseAddress = new Uri(AddressOf(bff)) };

        using var compressed = new MemoryStream();
        await using (var gzip = new System.IO.Compression.GZipStream(compressed, System.IO.Compression.CompressionLevel.Optimal, leaveOpen: true))
        {
            await gzip.WriteAsync(new byte[600], TestContext.Current.CancellationToken);
        }

        using var content = new ByteArrayContent(compressed.ToArray());
        content.Headers.ContentEncoding.Add("gzip");
        Assert.True(content.Headers.ContentLength < 600);

        using var response = await client.PostAsync("/upload", content, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        var upload = Assert.Single(backend.Uploads);
        Assert.Equal(600, upload.BytesRead);
        Assert.Null(upload.ContentLength);
        Assert.Equal("chunked", upload.TransferEncoding);
    }

    [Fact]
    public async Task UploadWithContentLength_BehindMiddlewareThatLeavesTheBodyAlone_KeepsItsLength()
    {
        // Decompression is in the pipeline but has nothing to do for an uncompressed upload.
        await using var backend = await UploadBackend.StartAsync();
        using var bff = await StartBffAsync(backend.BaseAddress, new LogCollector(), decompressRequests: true);
        using var client = new HttpClient { BaseAddress = new Uri(AddressOf(bff)) };

        using var content = new ByteArrayContent(new byte[300]);
        using var response = await client.PostAsync("/upload", content, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.Equal(300, Assert.Single(backend.Uploads).ContentLength);
    }

    private static string AddressOf(IHost host)
        => host.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();

    private static async Task<IHost> StartBffAsync(string backendBaseAddress, LogCollector logs, bool decompressRequests = false)
    {
        var hostBuilder = new HostBuilder()
            .ConfigureLogging(logging =>
            {
                logging.SetMinimumLevel(LogLevel.Debug);
                logging.AddProvider(logs);
            })
            .ConfigureWebHost(webHost =>
            {
                webHost.UseKestrel(options =>
                {
                    options.Listen(IPAddress.Loopback, 0);
                    options.Limits.MaxRequestBodySize = MaxRequestBodySize;
                });
                webHost.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddPortaCore();
                    services.AddRequestDecompression();
                });
                webHost.Configure(app =>
                {
                    if (decompressRequests)
                    {
                        app.UseRequestDecompression();
                    }

                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapRawForward()
                            .FromPost("/upload")
                            .ToPost($"{backendBaseAddress}/upload")
                            .AllowAnonymous()
                            .Build();
                    });
                });
            });

        return await hostBuilder.StartAsync();
    }

    /// <summary>A Kestrel backend that records how each upload was framed.</summary>
    private sealed class UploadBackend : IAsyncDisposable
    {
        private readonly IHost _host;

        private UploadBackend(IHost host, ConcurrentQueue<Upload> uploads)
        {
            _host = host;
            Uploads = uploads;
        }

        public ConcurrentQueue<Upload> Uploads { get; }

        public string BaseAddress => AddressOf(_host);

        public static async Task<UploadBackend> StartAsync()
        {
            var uploads = new ConcurrentQueue<Upload>();
            var host = await new HostBuilder()
                .ConfigureWebHost(webHost =>
                {
                    webHost.UseKestrel(options => options.Listen(IPAddress.Loopback, 0));
                    webHost.ConfigureServices(services => services.AddRouting());
                    webHost.Configure(app =>
                    {
                        app.UseRouting();
                        app.UseEndpoints(endpoints => endpoints.MapPost("/upload", async context =>
                        {
                            long bytesRead = 0;
                            var buffer = new byte[4096];
                            int read;
                            while ((read = await context.Request.Body.ReadAsync(buffer, context.RequestAborted)) > 0)
                            {
                                bytesRead += read;
                            }

                            var transferEncoding = context.Request.Headers.TransferEncoding.ToString();
                            uploads.Enqueue(new Upload(
                                context.Request.ContentLength,
                                transferEncoding.Length == 0 ? null : transferEncoding,
                                bytesRead));
                            await context.Response.WriteAsync("ok", context.RequestAborted);
                        }));
                    });
                })
                .StartAsync();

            return new UploadBackend(host, uploads);
        }

        public async ValueTask DisposeAsync()
        {
            await _host.StopAsync();
            _host.Dispose();
        }
    }

    private sealed record Upload(long? ContentLength, string? TransferEncoding, long BytesRead);

    private sealed record LogEntry(string Category, LogLevel Level, string Message);

    private sealed class LogCollector : ILoggerProvider
    {
        public ConcurrentQueue<LogEntry> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) => new Collector(categoryName, Entries);

        public void Dispose()
        {
        }

        private sealed class Collector(string category, ConcurrentQueue<LogEntry> entries) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => entries.Enqueue(new LogEntry(category, logLevel, formatter(state, exception)));
        }
    }
}
