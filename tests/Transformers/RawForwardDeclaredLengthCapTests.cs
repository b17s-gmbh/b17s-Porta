using System.Net;

using b17s.Porta.Configuration;
using b17s.Porta.Extensions;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// A backend response that declares a <c>Content-Length</c> above
/// <see cref="PortaCoreOptions.MaxRawForwardResponseBytes"/> is refused with a clean 502 before
/// anything is relayed. Before the fix only the running total was checked while streaming: a body
/// larger than one copy buffer had its first chunk - with the backend's 200 and headers - already
/// on the wire when the cap tripped, so the documented 502 could not be sent and the connection
/// was aborted instead.
/// </summary>
public sealed class RawForwardDeclaredLengthCapTests
{
    // Above one 80 KiB copy buffer, so the first chunk alone stays under the cap.
    private const int Cap = 100 * 1024;

    [Fact]
    public async Task DeclaredLengthAboveTheCap_AnswersWith502_BeforeRelayingAnything()
    {
        using var bff = await CreateBffAsync(new FixedSizeBackend(2 * Cap));
        var client = bff.GetTestServer().CreateClient();

        using var response = await client.GetAsync("/raw/file", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains("Backend response too large", body);
        // Nothing of the backend's response made it out.
        Assert.False(response.Headers.Contains("X-Backend"));
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task DeclaredLengthAtTheCap_IsRelayed()
    {
        using var bff = await CreateBffAsync(new FixedSizeBackend(Cap));
        var client = bff.GetTestServer().CreateClient();

        using var response = await client.GetAsync("/raw/file", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
        Assert.Equal(Cap, body.Length);
    }

    [Fact]
    public async Task HeadResponse_DeclaringALargeLength_IsRelayed()
    {
        // A HEAD response carries the length of the body a GET would return, and no body.
        using var bff = await CreateBffAsync(new FixedSizeBackend(2 * Cap));
        var client = bff.GetTestServer().CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Head, "/raw/file");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.Contains("X-Backend"));
    }

    private static async Task<IHost> CreateBffAsync(HttpMessageHandler backend)
    {
        var hostBuilder = new HostBuilder()
            .ConfigureWebHost(webHost =>
            {
                webHost.UseTestServer();
                webHost.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddPortaCore(o =>
                    {
                        o.MaxRawForwardResponseBytes = Cap;
                        o.RawForwardReadIdleTimeout = TimeSpan.Zero;
                    });
                    services.AddHttpClient(PortaHttpClients.Backend)
                        .ConfigurePrimaryHttpMessageHandler(() => backend);
                });
                webHost.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        endpoints.MapRawForward()
                            .FromAny("/raw/file")
                            .ToAny("https://backend.test/file")
                            .AllowAnonymous()
                            .Build();
                    });
                });
            });

        return await hostBuilder.StartAsync();
    }

    /// <summary>Answers 200 with a body of the given size and the matching Content-Length.</summary>
    private sealed class FixedSizeBackend(int bodyBytes) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK);
            response.Headers.TryAddWithoutValidation("X-Backend", "files");
            if (request.Method == HttpMethod.Head)
            {
                // No body, but the length a GET would have.
                response.Content = new ByteArrayContent([]);
                response.Content.Headers.ContentLength = bodyBytes;
            }
            else
            {
                response.Content = new ByteArrayContent(new byte[bodyBytes]);
            }

            return Task.FromResult(response);
        }
    }
}
