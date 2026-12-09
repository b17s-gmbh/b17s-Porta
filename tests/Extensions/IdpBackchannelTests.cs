using System.Collections.Concurrent;

using b17s.Porta.Extensions;

using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Extensions;

/// <summary>
/// The OpenIdConnect handler redeems the authorization code with a client of its own - client
/// secret, code and code verifier in the form - and the JwtBearer handler fetches its metadata
/// with one. Left to the framework these follow redirects: a 307/308 from the token endpoint
/// repeats the form at the redirect target.
/// </summary>
public sealed class IdpBackchannelTests
{
    [Fact]
    public async Task OidcBackchannel_DoesNotRepeatTheTokenRequestAtARedirectTarget()
    {
        await using var idp = await RedirectingIdp.StartAsync();
        using var provider = SessionServices().BuildServiceProvider();
        var options = provider.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
            .Get(OpenIdConnectDefaults.AuthenticationScheme);

        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_secret"] = "test-secret",
            ["code"] = "the-code",
        });
        using var response = await options.Backchannel.PostAsync(
            idp.Url("/token"), form, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TemporaryRedirect, response.StatusCode);
        Assert.Equal(["/token"], idp.RequestedPaths);
    }

    [Fact]
    public async Task JwtBackchannel_DoesNotFollowRedirects()
    {
        await using var idp = await RedirectingIdp.StartAsync();
        using var provider = JwtServices().BuildServiceProvider();
        var options = provider.GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(JwtBearerDefaults.AuthenticationScheme);

        using var response = await options.Backchannel.GetAsync(
            idp.Url("/token"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.TemporaryRedirect, response.StatusCode);
        Assert.Equal(["/token"], idp.RequestedPaths);
    }

    [Fact]
    public void Backchannels_CapTheResponseSize()
    {
        using var session = SessionServices().BuildServiceProvider();
        using var jwt = JwtServices().BuildServiceProvider();

        Assert.Equal(
            AuthenticationServiceExtensions.MaxIdpResponseBytes,
            session.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
                .Get(OpenIdConnectDefaults.AuthenticationScheme).Backchannel.MaxResponseContentBufferSize);
        Assert.Equal(
            AuthenticationServiceExtensions.MaxIdpResponseBytes,
            jwt.GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
                .Get(JwtBearerDefaults.AuthenticationScheme).Backchannel.MaxResponseContentBufferSize);
    }

    [Fact]
    public void AHandlerSetByTheApplication_IsUsed()
    {
        // Whether registered before or after AddPortaAuthentication.
        var before = new RecordingHandler();
        var after = new RecordingHandler();

        var services = new ServiceCollection();
        services.Configure<OpenIdConnectOptions>(
            OpenIdConnectDefaults.AuthenticationScheme, o => o.BackchannelHttpHandler = before);
        SessionServices(services);
        using var first = services.BuildServiceProvider();

        services = SessionServices();
        services.Configure<OpenIdConnectOptions>(
            OpenIdConnectDefaults.AuthenticationScheme, o => o.BackchannelHttpHandler = after);
        using var second = services.BuildServiceProvider();

        Send(first);
        Send(second);

        Assert.Equal(1, before.Requests);
        Assert.Equal(1, after.Requests);

        static void Send(ServiceProvider provider) =>
            provider.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
                .Get(OpenIdConnectDefaults.AuthenticationScheme)
                .Backchannel.Send(new HttpRequestMessage(HttpMethod.Get, "https://idp.example.com/"));
    }

    [Fact]
    public void ABackchannelSetByTheApplication_IsKept()
    {
        using var own = new HttpClient();
        var services = SessionServices();
        services.Configure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, o => o.Backchannel = own);
        using var provider = services.BuildServiceProvider();

        Assert.Same(own, provider.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>()
            .Get(OpenIdConnectDefaults.AuthenticationScheme).Backchannel);
    }

    private static ServiceCollection SessionServices(ServiceCollection? services = null)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["SessionAuthentication:Authority"] = "https://idp.example.com",
            ["SessionAuthentication:ClientId"] = "test-client",
            ["SessionAuthentication:ClientSecret"] = "test-secret",
        }).Build();

        services ??= new ServiceCollection();
        services.AddLogging();
        services.AddMetrics();
        services.AddPortaAuthentication(config);
        return services;
    }

    private static ServiceCollection JwtServices()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddPortaJwtAuthentication(o =>
        {
            o.Authority = "https://idp.example.com";
            o.ValidAudiences = ["api"];
        });
        return services;
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            return new HttpResponseMessage(HttpStatusCode.OK);
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    /// <summary>Answers <c>/token</c> with a 307 to <c>/elsewhere</c> on a real loopback socket.</summary>
    private sealed class RedirectingIdp : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly ConcurrentQueue<string> _paths = new();

        private RedirectingIdp(WebApplication app) => _app = app;

        public IReadOnlyList<string> RequestedPaths => [.. _paths];

        public string Url(string path) =>
            _app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single() + path;

        public static async Task<RedirectingIdp> StartAsync()
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            var app = builder.Build();
            var idp = new RedirectingIdp(app);

            app.Run(context =>
            {
                idp._paths.Enqueue(context.Request.Path);
                if (context.Request.Path == "/token")
                {
                    context.Response.StatusCode = StatusCodes.Status307TemporaryRedirect;
                    context.Response.Headers.Location = "/elsewhere";
                }

                return Task.CompletedTask;
            });

            await app.StartAsync();
            return idp;
        }

        public ValueTask DisposeAsync() => _app.DisposeAsync();
    }
}
