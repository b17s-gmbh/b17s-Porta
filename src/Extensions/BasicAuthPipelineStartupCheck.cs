using b17s.Porta.Middleware;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace b17s.Porta.Extensions;

/// <summary>
/// Records that <c>UseBasicAuth()</c> was called. <see cref="RequireBasicAuthAttribute"/> is plain
/// endpoint metadata: nothing enforces it unless that middleware is in the pipeline.
/// </summary>
internal sealed class BasicAuthPipelineMarker
{
    public bool MiddlewareRegistered { get; set; }
}

/// <summary>
/// Refuses to start when an endpoint is marked <see cref="RequireBasicAuthAttribute"/> but
/// <c>UseBasicAuth()</c> was never called: the endpoint would be served to anyone.
/// </summary>
/// <remarks>
/// A startup filter, not a hosted service: hosted services start before the request pipeline
/// is built, and only building the pipeline hands the mapped endpoints to routing - a hosted
/// service sees none. The filter runs the check once the pipeline is configured and before the
/// server accepts a connection.
/// </remarks>
internal sealed class BasicAuthPipelineStartupCheck(
    ILogger<BasicAuthPipelineStartupCheck> logger,
    IServiceProvider services,
    BasicAuthPipelineMarker marker) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        next(app);
        Verify();
    };

    internal void Verify()
    {
        if (marker.MiddlewareRegistered)
        {
            return;
        }

        var unprotected = services.GetServices<EndpointDataSource>()
            .SelectMany(source => source.Endpoints)
            .FirstOrDefault(endpoint => endpoint.Metadata.GetMetadata<RequireBasicAuthAttribute>() is not null);

        if (unprotected is null)
        {
            return;
        }

        var name = unprotected.DisplayName ?? "(unnamed)";
        logger.BasicAuthMiddlewareMissing(name);
        throw new InvalidOperationException(
            $"Porta: endpoint '{name}' is marked [RequireBasicAuth], but UseBasicAuth() is not in the " +
            "request pipeline, so the endpoint would be served without authentication. " +
            "Call app.UseBasicAuth() after app.UseRouting().");
    }
}

internal static partial class BasicAuthPipelineStartupCheckLogging
{
    [LoggerMessage(EventId = 14708, Level = LogLevel.Critical,
        Message = "Porta: endpoint '{Endpoint}' is marked [RequireBasicAuth], but UseBasicAuth() was never " +
                  "called. Refusing to start - the endpoint would be served without authentication.")]
    public static partial void BasicAuthMiddlewareMissing(this ILogger logger, string endpoint);
}
