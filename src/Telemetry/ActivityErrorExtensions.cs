using System.Diagnostics;

using b17s.Porta.Configuration;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Telemetry;

/// <summary>
/// Marks a span as failed. By default only the exception's type is recorded: its message can
/// carry request-body fragments (a JSON parse error quotes the offending input), internal host
/// names, or whatever a provider put into it, and traces usually leave the application for a
/// system with wider access and its own retention. The logs withhold these messages for the same
/// reason. <see cref="PortaCoreOptions.IncludeExceptionMessagesInTraces"/> opts in to the message.
/// </summary>
internal static class ActivityErrorExtensions
{
    public static bool IncludeExceptionMessages(IServiceProvider? services)
        => services?.GetService<IOptions<PortaCoreOptions>>()?.Value.IncludeExceptionMessagesInTraces == true;

    public static void RecordError(this Activity? activity, Exception exception, IServiceProvider? services, string? errorType = null)
        => activity.RecordError(exception, activity is not null && IncludeExceptionMessages(services), errorType);

    public static void RecordError(this Activity? activity, Exception exception, bool includeMessage, string? errorType = null)
    {
        if (activity is null)
        {
            return;
        }

        var type = errorType ?? exception.GetType().Name;
        activity.SetStatus(ActivityStatusCode.Error, includeMessage ? exception.Message : type);
        activity.SetTag(PortaActivitySource.Tags.ErrorType, type);
        if (includeMessage)
        {
            activity.SetTag(PortaActivitySource.Tags.ErrorMessage, exception.Message);
        }
    }
}
