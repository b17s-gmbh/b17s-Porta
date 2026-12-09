using System.Net;
using System.Net.Http.Headers;
using System.Text;

using b17s.Porta.Auth.Providers;
using b17s.Porta.Configuration;
using b17s.Porta.Extensions;
using b17s.Porta.Transformers;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace b17s.Porta.Tests.Transformers;

/// <summary>
/// A header the transformer adds in <c>ModifyRequest</c> must not reach the backend mixed with a
/// value the client sent under the same name, and <c>StripClientHeaders</c> must keep a header
/// the integrator owns from arriving from the client when the transformer does not set it.
/// Before the fix the client's headers were on the request while the hook ran, so
/// <c>Headers.Add("X-Tenant-Id", tenant)</c> appended: the backend received
/// <c>victim,real-tenant</c>, or <c>victim</c> alone for a user without a tenant claim.
/// </summary>
public sealed class RawForwardClientHeaderSpoofingTests
{
    [Fact]
    public async Task TransformerAdd_DoesNotJoinTheClientsValue()
    {
        var backend = new HeaderCaptureHandler();
        using var bff = await CreateBffAsync<TenantHeaderTransformer>(backend, b => b);
        var client = bff.GetTestServer().CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/proxy/data?tenant=real-tenant");
        request.Headers.TryAddWithoutValidation("X-Tenant-Id", "victim");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.Equal(["real-tenant"], backend.Values("X-Tenant-Id"));
    }

    [Fact]
    public async Task TransformerAdd_DropsEveryClientValue_WhenTheClientRepeatsTheHeader()
    {
        var backend = new HeaderCaptureHandler();
        using var bff = await CreateBffAsync<TenantHeaderTransformer>(backend, b => b);
        var client = bff.GetTestServer().CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/proxy/data?tenant=real-tenant");
        request.Headers.TryAddWithoutValidation("X-Tenant-Id", ["victim", "other-victim"]);
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.Equal(["real-tenant"], backend.Values("X-Tenant-Id"));
    }

    [Fact]
    public async Task StripClientHeaders_KeepsTheHeaderOut_WhenTheTransformerDoesNotSetIt()
    {
        // No ?tenant=... -> the transformer's `if` is skipped, as for a user without the claim.
        var backend = new HeaderCaptureHandler();
        using var bff = await CreateBffAsync<TenantHeaderTransformer>(
            backend, b => b.StripClientHeaders(["X-Tenant-Id"]));
        var client = bff.GetTestServer().CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/proxy/data");
        request.Headers.TryAddWithoutValidation("x-tenant-id", "victim");
        request.Headers.TryAddWithoutValidation("X-Other", "kept");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.Empty(backend.Values("X-Tenant-Id"));
        Assert.Equal(["kept"], backend.Values("X-Other"));
    }

    [Fact]
    public async Task StripClientHeaders_StillSendsWhatTheTransformerSets()
    {
        var backend = new HeaderCaptureHandler();
        using var bff = await CreateBffAsync<TenantHeaderTransformer>(
            backend, b => b.StripClientHeaders(["X-Tenant-Id"]));
        var client = bff.GetTestServer().CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/proxy/data?tenant=real-tenant");
        request.Headers.TryAddWithoutValidation("X-Tenant-Id", "victim");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.Equal(["real-tenant"], backend.Values("X-Tenant-Id"));
    }

    [Fact]
    public async Task StripClientHeaders_AddsToTheGlobalList_AndWinsOverTheAllowList()
    {
        var backend = new HeaderCaptureHandler();
        using var bff = await CreateBffAsync<DefaultRawForwardTransformer>(
            backend,
            b => b.AllowForwardingHeaders(["Authorization"]).StripClientHeaders(["Authorization", "X-User-Id"]),
            o => o.DefaultRawForwardHeaderPassThrough.StrippedClientHeaders.Add("X-Tenant-Id"));
        var client = bff.GetTestServer().CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/proxy/data");
        request.Headers.TryAddWithoutValidation("X-Tenant-Id", "victim");
        request.Headers.TryAddWithoutValidation("X-User-Id", "victim");
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer client-token");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.Empty(backend.Values("X-Tenant-Id"));
        Assert.Empty(backend.Values("X-User-Id"));
        Assert.Empty(backend.Values("Authorization"));
    }

    [Fact]
    public async Task WithoutStripOrTransformer_ANonSensitiveClientHeaderIsForwarded()
    {
        // The documented baseline the two mechanisms above exist for.
        var backend = new HeaderCaptureHandler();
        using var bff = await CreateBffAsync<DefaultRawForwardTransformer>(backend, b => b);
        var client = bff.GetTestServer().CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/proxy/data");
        request.Headers.TryAddWithoutValidation("X-Tenant-Id", "from-client");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.Equal(["from-client"], backend.Values("X-Tenant-Id"));
    }

    [Fact]
    public async Task TransformerCanCombineOnPurpose_BySettingOneValue()
    {
        var backend = new HeaderCaptureHandler();
        using var bff = await CreateBffAsync<CombiningTransformer>(backend, b => b);
        var client = bff.GetTestServer().CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/proxy/data");
        request.Headers.TryAddWithoutValidation("X-Trace-Path", "edge");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.Equal(["edge, bff"], backend.Values("X-Trace-Path"));
    }

    [Fact]
    public async Task TransformerReplaceAndRemove_AreHonoured()
    {
        var backend = new HeaderCaptureHandler();
        using var bff = await CreateBffAsync<ReplacingTransformer>(backend, b => b);
        var client = bff.GetTestServer().CreateClient();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/proxy/data");
        request.Headers.TryAddWithoutValidation("X-Replaced", "client");
        request.Headers.TryAddWithoutValidation("X-Removed", "client");
        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        response.EnsureSuccessStatusCode();
        Assert.Equal(["server"], backend.Values("X-Replaced"));
        Assert.Empty(backend.Values("X-Removed"));
    }

    [Fact]
    public void SeparateClientAndTransformerHeaders_ReportsOnlyUntouchedHeadersAsClientOwned()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://backend.test/");
        request.Headers.TryAddWithoutValidation("X-Untouched", "client");
        request.Headers.TryAddWithoutValidation("X-Appended", "client");
        var snapshot = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-Untouched"] = ["client"],
            ["X-Appended"] = ["client"],
        };

        // What a transformer does: one append, one new header.
        request.Headers.Add("X-Appended", "server");
        request.Headers.Add("X-New", "server");

        var forwarded = RawForwardHeaderFilter.SeparateClientAndTransformerHeaders(
            request.Headers, snapshot, out var clientOwned);

        Assert.Equal(["X-Untouched"], clientOwned);
        Assert.Equal(["client"], forwarded["X-Untouched"]);
        Assert.Equal(["server"], forwarded["X-Appended"]);
        Assert.Equal(["server"], forwarded["X-New"]);
    }

    private static async Task<IHost> CreateBffAsync<TTransformer>(
        HeaderCaptureHandler backend,
        Func<RawForwardEndpointBuilder<TTransformer>, RawForwardEndpointBuilder<TTransformer>> configure,
        Action<PortaCoreOptions>? configureCore = null)
        where TTransformer : class, IRawTransformer
    {
        var hostBuilder = new HostBuilder()
            .ConfigureWebHost(webHost =>
            {
                webHost.UseTestServer();
                webHost.ConfigureServices(services =>
                {
                    services.AddRouting();
                    services.AddPortaCore(o => configureCore?.Invoke(o));
                    services.AddSingleton<IAuthenticationProvider, AnonymousAuthProvider>();
                    services.AddPortaRawForwardTransformer<TTransformer>();
                    services.AddHttpClient(PortaHttpClients.Backend)
                        .ConfigurePrimaryHttpMessageHandler(() => backend);
                });
                webHost.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints =>
                    {
                        configure(endpoints.MapRawForward<TTransformer>()
                                .FromGet("/proxy/data")
                                .ToBackend("GET", "https://backend.test/data")
                                .AllowAnonymous())
                            .Build();
                    });
                });
            });

        return await hostBuilder.StartAsync();
    }

    /// <summary>
    /// The documented pattern: add the header when there is a value for it. The tenant comes
    /// from the query string here, standing in for a claim the user may or may not have.
    /// </summary>
    private sealed class TenantHeaderTransformer : RawForwardTransformer
    {
        protected override void ModifyRequest(HttpRequestMessage request, TransformerContext context)
        {
            var tenantId = context.QueryParameters.TryGetValue("tenant", out var value) ? value.ToString() : null;
            if (!string.IsNullOrEmpty(tenantId))
            {
                request.Headers.Add("X-Tenant-Id", tenantId);
            }
        }
    }

    private sealed class CombiningTransformer : RawForwardTransformer
    {
        protected override void ModifyRequest(HttpRequestMessage request, TransformerContext context)
        {
            var fromClient = context.RequestHeaders.TryGetValue("X-Trace-Path", out var value) ? value.ToString() : null;
            request.Headers.Remove("X-Trace-Path");
            request.Headers.Add("X-Trace-Path", string.IsNullOrEmpty(fromClient) ? "bff" : $"{fromClient}, bff");
        }
    }

    private sealed class ReplacingTransformer : RawForwardTransformer
    {
        protected override void ModifyRequest(HttpRequestMessage request, TransformerContext context)
        {
            request.Headers.Remove("X-Replaced");
            request.Headers.Add("X-Replaced", "server");
            request.Headers.Remove("X-Removed");
        }
    }

    private sealed class HeaderCaptureHandler : HttpMessageHandler
    {
        private HttpRequestHeaders? _headers;

        public string[] Values(string name)
            => _headers is not null && _headers.TryGetValues(name, out var values) ? values.ToArray() : [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            _headers = request.Headers;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json"),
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
