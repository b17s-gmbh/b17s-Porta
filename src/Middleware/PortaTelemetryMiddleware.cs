using System.Diagnostics;

using b17s.Porta.Configuration;
using b17s.Porta.Telemetry;

using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Middleware;

/// <summary>
/// Opt-in request-lifecycle instrumentation. When registered (via
/// <c>app.UsePortaTelemetry()</c>) this middleware emits, for every request that flows through it:
/// the <c>porta.request</c> span, the <c>porta.requests.active</c> in-flight gauge, and the
/// <c>porta.request.duration</c>, <c>porta.request.size</c>, and <c>porta.response.size</c> metrics.
/// <para>
/// It is a no-op pass-through when <see cref="PortaCoreOptions.EnableTelemetry"/> is <c>false</c>,
/// mirroring the per-endpoint instrumentation so a single switch disables all of Porta's own
/// telemetry. Porta has no other always-on middleware, so this is the only place a true
/// whole-pipeline request span/metric can be produced; register it as early as possible (before
/// <c>UseRouting</c>) so it brackets the entire request - the matched route template is read back
/// from the resolved endpoint after the pipeline runs.
/// </para>
/// </summary>
internal sealed class PortaTelemetryMiddleware(RequestDelegate next, IOptions<PortaCoreOptions> coreOptions, PortaMetrics metrics)
{
    private readonly bool _enabled = coreOptions.Value.EnableTelemetry;

    /// <summary>
    /// Brackets the rest of the pipeline with request-lifecycle telemetry. See the type summary.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    public async Task InvokeAsync(HttpContext context)
    {
        if (!_enabled)
        {
            await next(context);
            return;
        }

        var method = NormalizeMethod(context.Request.Method);
        var requestSize = context.Request.ContentLength;

        // Fixed category activity name; HTTP detail lives on tags so span cardinality stays bounded.
        using var activity = PortaActivitySource.Source.StartActivity(
            PortaActivitySource.Activities.PortaRequest, ActivityKind.Server);
        activity?.SetTag(PortaActivitySource.Tags.Component, "request");
        activity?.SetTag(PortaActivitySource.Tags.HttpMethod, method);

        // Count bytes written to the response body. Setting HttpResponse.Body swaps in a response-body
        // feature wrapping this stream, so writes via either Body or BodyWriter are measured.
        var originalBody = context.Response.Body;
        var countingBody = new CountingStream(originalBody);
        context.Response.Body = countingBody;
        // The feature the assignment above put in front of the original one. Its pipe writer
        // buffers; see FlushPendingAsync.
        var countingFeature = context.Features.Get<IHttpResponseBodyFeature>();

        metrics.IncrementActiveRequests();
        var stopwatch = Stopwatch.StartNew();
        var failed = false;
        try
        {
            await next(context);
            await FlushPendingAsync(countingFeature, context.RequestAborted);
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && context.RequestAborted.IsCancellationRequested))
        {
            // The exception is still on its way to whatever turns it into a 500; at this point
            // the response status still reads 200 unless something already set it.
            failed = true;
            activity?.SetTag(PortaActivitySource.Tags.ErrorType, ex.GetType().Name);
            throw;
        }
        finally
        {
            stopwatch.Stop();
            context.Response.Body = originalBody;
            metrics.DecrementActiveRequests();

            var status = failed && context.Response.StatusCode < 400
                ? StatusCodes.Status500InternalServerError
                : context.Response.StatusCode;
            // Low-cardinality route TEMPLATE (e.g. /api/users/{id}), resolved after routing ran in
            // next(). Requests that matched no route collapse to a single "unmatched" series rather
            // than emitting one time-series per concrete path.
            var route = ResolveRouteTemplate(context);

            activity?.SetTag(PortaActivitySource.Tags.HttpRoute, route);
            activity?.SetTag(PortaActivitySource.Tags.HttpStatusCode, status);
            if (status >= 500)
            {
                activity?.SetStatus(ActivityStatusCode.Error);
            }

            metrics.RecordRequestDuration(stopwatch.Elapsed.TotalMilliseconds, method, route, status);
            if (requestSize.HasValue)
            {
                metrics.RecordRequestSize(requestSize.Value, method);
            }
            metrics.RecordResponseSize(countingBody.BytesWritten, status);
        }
    }

    /// <summary>
    /// Writes out what the endpoint left in the counting feature's pipe writer. Restoring
    /// <c>Response.Body</c> discards that feature without flushing it, so bytes written with
    /// <c>BodyWriter.GetSpan</c>/<c>Advance</c> and never flushed would be lost. Nothing is
    /// flushed when nothing is pending: a flush starts the response, and middleware further out
    /// (status-code pages, error handlers) may still want to write an untouched one.
    /// </summary>
    private static async ValueTask FlushPendingAsync(IHttpResponseBodyFeature? feature, CancellationToken cancellationToken)
    {
        if (feature is null || cancellationToken.IsCancellationRequested)
        {
            return;
        }

        var writer = feature.Writer;
        if (writer.CanGetUnflushedBytes && writer.UnflushedBytes > 0)
        {
            await writer.FlushAsync(cancellationToken);
        }
    }

    // Kestrel accepts any RFC 9110 token as a method, so tagging it verbatim would let a client
    // mint one time-series per invented method. Collapse everything outside the nine standard
    // verbs to "_OTHER", matching the OTel http.request.method convention (known methods are
    // matched case-sensitively, as the RFC defines them).
    private static string NormalizeMethod(string method) => method switch
    {
        "GET" or "HEAD" or "POST" or "PUT" or "DELETE" or "CONNECT" or "OPTIONS" or "TRACE" or "PATCH" => method,
        _ => "_OTHER",
    };

    private static string ResolveRouteTemplate(HttpContext context)
    {
        if (context.GetEndpoint() is RouteEndpoint routeEndpoint
            && routeEndpoint.RoutePattern.RawText is { Length: > 0 } template)
        {
            return template;
        }

        return "unmatched";
    }

    /// <summary>
    /// Pass-through stream that tallies the number of bytes written to the wrapped response body,
    /// without buffering. Read/seek are unsupported - a response body is write-only here.
    /// </summary>
    private sealed class CountingStream(Stream inner) : Stream
    {
        public long BytesWritten { get; private set; }

        public override bool CanWrite => inner.CanWrite;
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => inner.Position;
            set => throw new NotSupportedException();
        }

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override void Write(byte[] buffer, int offset, int count)
        {
            BytesWritten += count;
            inner.Write(buffer, offset, count);
        }

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            BytesWritten += buffer.Length;
            inner.Write(buffer);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            BytesWritten += count;
            return inner.WriteAsync(buffer, offset, count, cancellationToken);
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            BytesWritten += buffer.Length;
            return inner.WriteAsync(buffer, cancellationToken);
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
