using System.Diagnostics;

using b17s.Porta.Configuration;
using b17s.Porta.Telemetry;

using Microsoft.Extensions.DependencyInjection;

namespace b17s.Porta.Tests.Telemetry;

/// <summary>
/// Exception messages can quote request bodies or internal hosts, so a failed span carries only
/// the exception type unless <see cref="PortaCoreOptions.IncludeExceptionMessagesInTraces"/> is on.
/// </summary>
public class ActivityErrorExtensionsTests
{
    private static readonly Exception Failure =
        new InvalidOperationException("'s' is an invalid start of a value. Path: $.password");

    [Fact]
    public void ByDefault_OnlyTheExceptionTypeReachesTheSpan()
    {
        using var activity = new Activity("test").Start();
        using var services = new ServiceCollection().AddOptions().BuildServiceProvider();

        activity.RecordError(Failure, services);

        Assert.Equal(ActivityStatusCode.Error, activity.Status);
        Assert.Equal(nameof(InvalidOperationException), activity.StatusDescription);
        Assert.Equal(nameof(InvalidOperationException), activity.GetTagItem(PortaActivitySource.Tags.ErrorType));
        Assert.Null(activity.GetTagItem(PortaActivitySource.Tags.ErrorMessage));
    }

    [Fact]
    public void WhenOptedIn_TheMessageIsRecorded()
    {
        using var activity = new Activity("test").Start();
        using var services = new ServiceCollection()
            .Configure<PortaCoreOptions>(o => o.IncludeExceptionMessagesInTraces = true)
            .BuildServiceProvider();

        activity.RecordError(Failure, services, errorType: "JsonException");

        Assert.Equal(Failure.Message, activity.StatusDescription);
        Assert.Equal("JsonException", activity.GetTagItem(PortaActivitySource.Tags.ErrorType));
        Assert.Equal(Failure.Message, activity.GetTagItem(PortaActivitySource.Tags.ErrorMessage));
    }

    [Fact]
    public void NullActivity_IsANoOp()
        => ((Activity?)null).RecordError(Failure, services: null);
}
