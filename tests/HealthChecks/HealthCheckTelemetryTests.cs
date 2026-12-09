using System.Diagnostics;

using b17s.Porta.Configuration;
using b17s.Porta.HealthChecks;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.HealthChecks;

public sealed class HealthCheckTelemetryTests
{
    private const string Message = "No connection is available: redis-internal-01:6379";

    [Fact]
    public void FailedProbe_SpanCarriesTheExceptionTypeOnly()
    {
        // The message of a cache, database or socket failure names internal hosts.
        using var activity = new Activity("probe").Start();

        HealthCheckTelemetry.FailProbe(
            activity, new InvalidOperationException(Message), new ServiceCollection().BuildServiceProvider());

        Assert.Equal(ActivityStatusCode.Error, activity.Status);
        Assert.Equal(nameof(InvalidOperationException), activity.StatusDescription);
        Assert.DoesNotContain(activity.TagObjects, tag => tag.Value is string value && value.Contains("redis-internal"));
    }

    [Fact]
    public void FailedProbe_SpanCarriesTheMessage_WhenOptedIn()
    {
        using var activity = new Activity("probe").Start();
        var services = new ServiceCollection()
            .AddSingleton(Options.Create(new PortaCoreOptions { IncludeExceptionMessagesInTraces = true }))
            .BuildServiceProvider();

        HealthCheckTelemetry.FailProbe(activity, new InvalidOperationException(Message), services);

        Assert.Equal(Message, activity.StatusDescription);
    }
}
