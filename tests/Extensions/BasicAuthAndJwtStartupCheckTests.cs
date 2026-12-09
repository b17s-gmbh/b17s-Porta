using b17s.Porta.Auth.Tokens;
using b17s.Porta.Extensions;
using b17s.Porta.Middleware;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Extensions;

public sealed class BasicAuthAndJwtStartupCheckTests
{
    [Fact]
    public void EndpointMarkedRequireBasicAuth_WithoutTheMiddleware_RefusesToStart()
    {
        // [RequireBasicAuth] is plain metadata: without UseBasicAuth() nothing enforces it and
        // the endpoint is served to anyone.
        var sut = BasicAuthCheck(new BasicAuthPipelineMarker(), new RequireBasicAuthAttribute());

        var ex = Assert.Throws<InvalidOperationException>(sut.Verify);
        Assert.Contains("UseBasicAuth()", ex.Message);
    }

    [Fact]
    public void EndpointMarkedRequireBasicAuth_WithTheMiddleware_Starts()
    {
        var sut = BasicAuthCheck(new BasicAuthPipelineMarker { MiddlewareRegistered = true }, new RequireBasicAuthAttribute());

        sut.Verify();
    }

    [Fact]
    public void NoEndpointMarkedRequireBasicAuth_Starts()
    {
        var sut = BasicAuthCheck(new BasicAuthPipelineMarker());

        sut.Verify();
    }

    // The three tests above hand the check its endpoints. These run a real host: the mapped
    // endpoints only reach routing when the pipeline is built, which a check that runs too
    // early (a hosted service's StartAsync) never sees.
    [Fact]
    public async Task RealHost_EndpointMarkedRequireBasicAuth_WithoutTheMiddleware_RefusesToStart()
    {
        await using var app = BuildApp();
        app.MapGet("/internal", () => "secret").WithMetadata(new RequireBasicAuthAttribute());

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => app.StartAsync(TestContext.Current.CancellationToken));
        Assert.Contains("UseBasicAuth()", ex.Message);
    }

    [Fact]
    public async Task RealHost_EndpointMarkedRequireBasicAuth_WithTheMiddleware_Starts()
    {
        await using var app = BuildApp();
        app.UseRouting();
        app.UseBasicAuth();
        app.MapGet("/internal", () => "secret").WithMetadata(new RequireBasicAuthAttribute());

        await app.StartAsync(TestContext.Current.CancellationToken);
        await app.StopAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task RealHost_NoEndpointMarkedRequireBasicAuth_Starts()
    {
        await using var app = BuildApp();
        app.MapGet("/open", () => "open");

        await app.StartAsync(TestContext.Current.CancellationToken);
        await app.StopAsync(TestContext.Current.CancellationToken);
    }

    private static WebApplication BuildApp()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddPortaCore();
        return builder.Build();
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task JwtIssuerOrLifetimeValidationOff_OutsideDevelopment_RefusesToStart(bool validateIssuer, bool validateLifetime)
    {
        var sut = JwtCheck(new JwtBearerAuthOptions
        {
            Authority = "https://idp.example.com",
            ValidateIssuer = validateIssuer,
            ValidateLifetime = validateLifetime,
        });

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => sut.StartAsync(TestContext.Current.CancellationToken));
        Assert.Contains(validateIssuer ? "ValidateLifetime" : "ValidateIssuer", ex.Message);
    }

    [Fact]
    public async Task JwtIssuerValidationOff_Acknowledged_Starts()
    {
        // A multi-tenant API that validates the issuer itself.
        var sut = JwtCheck(
            new JwtBearerAuthOptions { Authority = "https://idp.example.com", ValidateIssuer = false },
            services => services.AcknowledgeDisabledJwtIssuerValidation(reason: "per-tenant IssuerValidator"));

        await sut.StartAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task JwtLifetimeValidationOff_IsNotCoveredByTheIssuerAcknowledgement()
    {
        var sut = JwtCheck(
            new JwtBearerAuthOptions { Authority = "https://idp.example.com", ValidateLifetime = false },
            services => services.AcknowledgeDisabledJwtIssuerValidation(reason: "per-tenant IssuerValidator"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => sut.StartAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JwtRequireHttpsMetadataOff_OutsideDevelopment_StartsOnlyWhenAcknowledged(bool acknowledged)
    {
        var sut = JwtCheck(
            new JwtBearerAuthOptions { Authority = "http://idp.internal", RequireHttpsMetadata = false },
            services =>
            {
                if (acknowledged)
                {
                    services.AcknowledgeHttpIdpMetadata(reason: "in-cluster IdP");
                }
            });

        if (acknowledged)
        {
            await sut.StartAsync(TestContext.Current.CancellationToken);
        }
        else
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(
                () => sut.StartAsync(TestContext.Current.CancellationToken));
            Assert.Contains("AcknowledgeHttpIdpMetadata", ex.Message);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void Acknowledgements_RequireAReason(string? reason)
    {
        var services = new ServiceCollection();

        Assert.ThrowsAny<ArgumentException>(() => services.AcknowledgeHttpIdpMetadata(reason!));
        Assert.ThrowsAny<ArgumentException>(() => services.AcknowledgeDisabledJwtIssuerValidation(reason!));
    }

    [Fact]
    public async Task JwtAudienceValidationOff_OnlyWarns()
    {
        // Resource servers behind IdPs that issue no usable audience exist.
        var sut = JwtCheck(new JwtBearerAuthOptions { Authority = "https://idp.example.com", ValidateAudience = false });

        await sut.StartAsync(TestContext.Current.CancellationToken);
    }

    [Theory]
    [InlineData("issuer")]
    [InlineData("lifetime")]
    [InlineData("https")]
    public async Task JwtHandlerOptionsLoosenedDirectly_OutsideDevelopment_Throws(string what)
    {
        // JwtBearerAuthOptions says nothing is wrong; the handler's own options, set directly, do.
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddPortaJwtAuthentication(o =>
        {
            o.Authority = "https://idp.example.com";
            o.ValidAudiences = ["api"];
        });
        services.PostConfigure<Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerOptions>(
            Microsoft.AspNetCore.Authentication.JwtBearer.JwtBearerDefaults.AuthenticationScheme,
            o =>
            {
                switch (what)
                {
                    case "issuer": o.TokenValidationParameters.ValidateIssuer = false; break;
                    case "lifetime": o.TokenValidationParameters.ValidateLifetime = false; break;
                    default: o.RequireHttpsMetadata = false; break;
                }
            });
        using var provider = services.BuildServiceProvider();
        var sut = new TokenMetadataTransportStartupCheck(provider, NullLogger<TokenMetadataTransportStartupCheck>.Instance);

        await Assert.ThrowsAsync<InvalidOperationException>(() => sut.StartAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ABearerSchemeTheApplicationRegisteredItself_IsNotPortasToJudge()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthentication().AddJwtBearer(o => o.TokenValidationParameters.ValidateIssuer = false);
        using var provider = services.BuildServiceProvider();
        var sut = new TokenMetadataTransportStartupCheck(provider, NullLogger<TokenMetadataTransportStartupCheck>.Instance);

        await sut.StartAsync(TestContext.Current.CancellationToken);
    }

    private static BasicAuthPipelineStartupCheck BasicAuthCheck(BasicAuthPipelineMarker marker, params object[] endpointMetadata)
    {
        var endpoint = new RouteEndpoint(
            _ => Task.CompletedTask,
            RoutePatternFactory.Parse("/internal"),
            order: 0,
            new EndpointMetadataCollection(endpointMetadata),
            displayName: "internal");

        var services = new ServiceCollection();
        services.AddSingleton<EndpointDataSource>(new DefaultEndpointDataSource(endpoint));

        return new BasicAuthPipelineStartupCheck(
            NullLogger<BasicAuthPipelineStartupCheck>.Instance, services.BuildServiceProvider(), marker);
    }

    private static TokenMetadataTransportStartupCheck JwtCheck(
        JwtBearerAuthOptions options, Action<IServiceCollection>? configure = null)
    {
        // No IHostEnvironment registered: treated as "not Development".
        var services = new ServiceCollection();
        services.AddSingleton(Options.Create(options));
        configure?.Invoke(services);

        return new TokenMetadataTransportStartupCheck(
            services.BuildServiceProvider(), NullLogger<TokenMetadataTransportStartupCheck>.Instance);
    }
}
