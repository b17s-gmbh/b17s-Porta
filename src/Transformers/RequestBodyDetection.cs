using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace b17s.Porta.Transformers;

/// <summary>
/// Whether an incoming request carries a body, independent of its HTTP method. Shared by raw
/// forwarding (which relays a body when there is one) and typed endpoints.
/// </summary>
internal static class RequestBodyDetection
{
    public static bool HasBody(HttpRequest request)
    {
        if (request.ContentLength is > 0)
        {
            return true;
        }

        // Chunked uploads omit Content-Length; detect them via Transfer-Encoding: chunked.
        var transferEncoding = request.Headers.TransferEncoding;
        if (transferEncoding.Count > 0
            && transferEncoding.Any(v => v != null && v.Contains("chunked", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        // A client that explicitly declared Content-Length: 0 promised no body - honour that rather
        // than falling through to the HTTP/2/3 framing probe, which would otherwise allow one.
        if (request.ContentLength is 0)
        {
            return false;
        }

        // HTTP/2 / HTTP/3 DATA-frame bodies carry neither Content-Length nor Transfer-Encoding.
        // CanHaveBody reflects the transport END_STREAM flag - the only reliable framed-body signal.
        return request.HttpContext.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody ?? false;
    }
}
