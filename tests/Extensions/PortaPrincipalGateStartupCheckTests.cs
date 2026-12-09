using System.Text.Encodings.Web;

using b17s.Porta.Extensions;
using b17s.Porta.Transformers;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace b17s.Porta.Tests.Extensions;

/// <summary>
/// Verifies the startup guard that warns when a Porta endpoint requires an authenticated principal
/// but no ASP.NET Core authentication scheme is registered to populate <c>HttpContext.User</c>.
/// </summary>
public sealed class PortaPrincipalGateStartupCheckTests
{
    private const int NoSchemeEventId = 14707;

    [Fact]
    public void Warns_WhenEndpointRequiresPrincipal_ButNoSchemeRegistered()
    {
        var logger = new CapturingLogger<PortaPrincipalGateStartupCheck>();
        var sut = new PortaPrincipalGateStartupCheck(
            logger,
            BuildServices(requiresPrincipal: true, withScheme: false));

        sut.Verify();

        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Critical && e.Id.Id == NoSchemeEventId);
    }

    [Fact]
    public void Silent_WhenEndpointRequiresPrincipal_AndSchemeRegistered()
    {
        var logger = new CapturingLogger<PortaPrincipalGateStartupCheck>();
        var sut = new PortaPrincipalGateStartupCheck(
            logger,
            BuildServices(requiresPrincipal: true, withScheme: true));

        sut.Verify();

        Assert.DoesNotContain(logger.Entries, e => e.Id.Id == NoSchemeEventId);
    }

    [Fact]
    public void Silent_WhenOnlyAnonymousEndpoints_AndNoScheme()
    {
        // Precision: an AllowAnonymous Porta endpoint stamps "does not require a principal", so the
        // legitimate "AddPortaCore + AllowAnonymous, no scheme" shape must not be flagged.
        var logger = new CapturingLogger<PortaPrincipalGateStartupCheck>();
        var sut = new PortaPrincipalGateStartupCheck(
            logger,
            BuildServices(requiresPrincipal: false, withScheme: false));

        sut.Verify();

        Assert.DoesNotContain(logger.Entries, e => e.Id.Id == NoSchemeEventId);
    }

    // The tests above hand the check its endpoints. This one runs a real host: the mapped
    // endpoints only reach routing when the pipeline is built.
    [Fact]
    public async Task RealHost_Warns_WhenMappedEndpointRequiresPrincipal_ButNoSchemeRegistered()
    {
        var logger = new CapturingLogger<PortaPrincipalGateStartupCheck>();
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddPortaCore();
        builder.Services.AddSingleton<ILogger<PortaPrincipalGateStartupCheck>>(logger);
        await using var app = builder.Build();
        app.MapGet("/api/data", () => "data").WithMetadata(new PortaPrincipalRequirementMetadata(true));

        await app.StartAsync(TestContext.Current.CancellationToken);
        await app.StopAsync(TestContext.Current.CancellationToken);

        Assert.Contains(logger.Entries, e => e.Level == LogLevel.Critical && e.Id.Id == NoSchemeEventId);
    }

    private static IServiceProvider BuildServices(bool requiresPrincipal, bool withScheme)
    {
        var endpoint = new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new PortaPrincipalRequirementMetadata(requiresPrincipal)),
            "test-endpoint");

        var services = new ServiceCollection();
        services.AddSingleton<EndpointDataSource>(new FakeEndpointDataSource([endpoint]));
        if (withScheme)
        {
            services.AddAuthentication("Test")
                .AddScheme<AuthenticationSchemeOptions, NoopHandler>("Test", _ => { });
            services.AddLogging();
        }

        return services.BuildServiceProvider();
    }

    private sealed class FakeEndpointDataSource(IReadOnlyList<Endpoint> endpoints) : EndpointDataSource
    {
        public override IReadOnlyList<Endpoint> Endpoints { get; } = endpoints;
        public override IChangeToken GetChangeToken() => new CancellationChangeToken(CancellationToken.None);
    }

    private sealed class CapturingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, EventId Id)> Entries { get; } = [];

        public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Entries.Add((logLevel, eventId));

        private sealed class NullScope : IDisposable
        {
            public static readonly NullScope Instance = new();
            public void Dispose() { }
        }
    }

    private sealed class NoopHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory loggerFactory,
        UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, loggerFactory, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
            => Task.FromResult(AuthenticateResult.NoResult());
    }
}
