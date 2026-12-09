using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;

namespace b17s.Porta.Extensions;

/// <summary>
/// Remembers the body stream a request arrived with, before any middleware of the application
/// has run.
/// </summary>
/// <remarks>
/// <see cref="Microsoft.AspNetCore.Http.HttpRequest.ContentLength"/> describes that stream. A
/// middleware that swaps the body for another one - request decompression does - leaves the
/// length untouched, so by the time an endpoint runs the two may no longer belong together.
/// Raw forward only declares the inbound length to the backend while the body is still this
/// stream; see <see cref="OriginalRequestBodyFeature"/>.
/// </remarks>
internal sealed class OriginalRequestBodyStartupFilter : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use((context, nextMiddleware) =>
        {
            // Only where there is a declared length to vouch for.
            if (context.Request.ContentLength > 0)
            {
                context.Features.Set(new OriginalRequestBodyFeature(context.Request.Body));
            }

            return nextMiddleware(context);
        });

        next(app);
    };
}

/// <summary>The body stream the server handed over for a request with a declared length.</summary>
internal sealed class OriginalRequestBodyFeature(Stream body)
{
    public Stream Body { get; } = body;

    /// <summary>
    /// Whether the request's declared length still describes its body: the body is the stream
    /// the request arrived with. <see langword="false"/> also when that was never recorded
    /// (the filter is registered by <c>AddPortaCore</c>).
    /// </summary>
    public static bool DeclaredLengthDescribesBody(Microsoft.AspNetCore.Http.HttpContext context) =>
        context.Features.Get<OriginalRequestBodyFeature>() is { } original
        && ReferenceEquals(original.Body, context.Request.Body);
}
