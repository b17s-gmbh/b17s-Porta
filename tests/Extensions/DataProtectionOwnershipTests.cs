using b17s.Porta.Extensions;

using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Extensions;

/// <summary>
/// Application name and key lifetime belong to the app's Data Protection setup, which the rest
/// of the app shares. Porta applies its own explicit settings and a default application name,
/// but must not overwrite what the app configured itself - regardless of registration order.
/// </summary>
public sealed class DataProtectionOwnershipTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AppSetApplicationName_IsKept_WhenPortaHasNone(bool appRegistersFirst)
    {
        using var sp = Build(
            portaSettings: [],
            app: dp => dp.SetApplicationName("the-app"),
            appRegistersFirst);

        Assert.Equal("the-app", sp.GetRequiredService<IOptions<DataProtectionOptions>>().Value.ApplicationDiscriminator);
    }

    [Fact]
    public void ExplicitPortaApplicationName_Wins_OverOneTheAppSetEarlier()
    {
        using var sp = Build(
            portaSettings: new() { ["SessionAuthentication:DataProtection:ApplicationName"] = "from-porta" },
            app: dp => dp.SetApplicationName("the-app"),
            appRegistersFirst: true);

        Assert.Equal("from-porta", sp.GetRequiredService<IOptions<DataProtectionOptions>>().Value.ApplicationDiscriminator);
    }

    [Fact]
    public void NoApplicationNameAnywhere_UsesPortasDerivedDefault_NotTheHostDefault()
    {
        using var sp = Build(portaSettings: [], app: null, appRegistersFirst: false);

        var discriminator = sp.GetRequiredService<IOptions<DataProtectionOptions>>().Value.ApplicationDiscriminator;

        Assert.Equal(AuthenticationServiceExtensions.ResolveDataProtectionApplicationName(string.Empty), discriminator);
    }

    [Theory]
    [InlineData("explicit", "anything", "host", "explicit")]
    [InlineData("", "set-by-app", "host", "set-by-app")]
    [InlineData("  ", "set-by-app", null, "set-by-app")]
    public void ResolveApplicationDiscriminator_PrefersExplicit_ThenTheAppsOwn(
        string configured, string? current, string? hostDefault, string expected)
    {
        Assert.Equal(
            expected,
            AuthenticationServiceExtensions.ResolveApplicationDiscriminator(configured, current, hostDefault));
    }

    [Theory]
    [InlineData("host", "host")]
    [InlineData(null, "host")]
    [InlineData("", null)]
    public void ResolveApplicationDiscriminator_ReplacesTheHostDefault_WithPortasDerivedName(string? current, string? hostDefault)
    {
        Assert.Equal(
            AuthenticationServiceExtensions.ResolveDataProtectionApplicationName(string.Empty),
            AuthenticationServiceExtensions.ResolveApplicationDiscriminator(string.Empty, current, hostDefault));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AppSetKeyLifetime_IsKept_WhenPortaHasNone(bool appRegistersFirst)
    {
        using var sp = Build(
            portaSettings: [],
            app: dp => dp.SetDefaultKeyLifetime(TimeSpan.FromDays(30)),
            appRegistersFirst);

        Assert.Equal(TimeSpan.FromDays(30), sp.GetRequiredService<IOptions<KeyManagementOptions>>().Value.NewKeyLifetime);
    }

    [Fact]
    public void NoKeyLifetimeAnywhere_LeavesTheDataProtectionDefault()
    {
        using var sp = Build(portaSettings: [], app: null, appRegistersFirst: false);

        Assert.Equal(
            new KeyManagementOptions().NewKeyLifetime,
            sp.GetRequiredService<IOptions<KeyManagementOptions>>().Value.NewKeyLifetime);
    }

    [Fact]
    public void ExplicitPortaKeyLifetime_IsApplied()
    {
        using var sp = Build(
            portaSettings: new() { ["SessionAuthentication:DataProtection:KeyLifetimeDays"] = "14" },
            app: dp => dp.SetDefaultKeyLifetime(TimeSpan.FromDays(30)),
            appRegistersFirst: true);

        Assert.Equal(TimeSpan.FromDays(14), sp.GetRequiredService<IOptions<KeyManagementOptions>>().Value.NewKeyLifetime);
    }

    private static ServiceProvider Build(
        Dictionary<string, string?> portaSettings,
        Action<IDataProtectionBuilder>? app,
        bool appRegistersFirst)
    {
        var dict = new Dictionary<string, string?>(portaSettings)
        {
            ["SessionAuthentication:Authority"] = "https://idp.example.com",
            ["SessionAuthentication:ClientId"] = "test-client",
            ["SessionAuthentication:ClientSecret"] = "test-secret",
            ["SessionAuthentication:CookieName"] = "TestCookie",
        };
        var config = new ConfigurationBuilder().AddInMemoryCollection(dict).Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddMetrics();

        if (appRegistersFirst)
        {
            app?.Invoke(services.AddDataProtection());
        }

        services.AddPortaAuthentication(config);

        if (!appRegistersFirst)
        {
            app?.Invoke(services.AddDataProtection());
        }

        return services.BuildServiceProvider();
    }
}
