using System.Net.Http.Headers;

namespace b17s.Porta.Transformers;

/// <summary>
/// Marker interface for raw forwarding transformers that bypass JSON parsing.
/// Implement this interface for zero-transformation proxying of binary content,
/// file uploads/downloads, or when you need maximum performance without serialization overhead.
/// </summary>
/// <remarks>
/// Raw transformers stream the response body directly without parsing, supporting:
/// <list type="bullet">
///   <item><description>Binary content (images, files, PDFs)</description></item>
///   <item><description>Non-JSON APIs (XML, text, custom formats)</description></item>
///   <item><description>Large payloads where buffering would be expensive</description></item>
///   <item><description>Performance-critical endpoints where transformation isn't needed</description></item>
/// </list>
/// <para/>
/// Use <see cref="RawForwardTransformer"/> as a base class for implementing raw transformers
/// with optional request/response header manipulation.
/// <para/>
/// Example usage:
/// <code>
/// // Zero-code proxy (no transformer class needed)
/// app.MapRawForward()
///     .FromRoute("GET", "/api/files/{id}")
///     .ToBackend("GET", "https://files.internal/files/{id}")
///     .Build();
///
/// // With hooks for header manipulation
/// public class SecureFileTransformer : RawForwardTransformer
/// {
///     protected override void ModifyRequest(HttpRequestMessage request, TransformerContext context)
///     {
///         var tenantId = context.GetClaim("tenant_id");
///         if (!string.IsNullOrEmpty(tenantId))
///             request.Headers.Add("X-Tenant-Id", tenantId);
///     }
/// }
///
/// // X-Tenant-Id is the BFF's to set: never accept it from the client
/// app.MapRawForward&lt;SecureFileTransformer&gt;()
///     .FromRoute("GET", "/api/secure-files/{id}")
///     .ToBackend("GET", "https://files.internal/files/{id}")
///     .StripClientHeaders(["X-Tenant-Id"])
///     .Build();
/// </code>
/// </remarks>
public interface IRawTransformer
{
    /// <summary>
    /// Called before the request is sent to the backend.
    /// Override to add custom headers, modify the URL, or perform validation.
    /// </summary>
    /// <param name="request">The HTTP request message to be sent to the backend</param>
    /// <param name="context">The transformer context with auth info, route values, etc.</param>
    /// <remarks>
    /// <paramref name="request"/> already carries the client headers that will be forwarded. A
    /// value added here to a header the client also sent replaces the client's values instead of
    /// joining them; to combine on purpose, read the client value from
    /// <see cref="TransformerContext.RequestHeaders"/> and set one combined value. A header this
    /// hook only sets conditionally still arrives from the client when the condition is false -
    /// name it in <c>StripClientHeaders(...)</c> on the endpoint if the backend trusts it.
    /// </remarks>
    void ModifyRequest(HttpRequestMessage request, TransformerContext context) { }

    /// <summary>
    /// Called after receiving the response from the backend, before returning to the client.
    /// Override to strip internal headers or add custom response headers.
    /// Note: The response body is streamed and cannot be modified.
    /// </summary>
    /// <param name="headers">The response headers that will be returned to the client</param>
    /// <param name="context">The transformer context with auth info, route values, etc.</param>
    void ModifyResponseHeaders(HttpResponseHeaders headers, TransformerContext context) { }
}

/// <summary>
/// Non-generic marker implemented by every transformer interface
/// (<see cref="ITransformer{TRequest, TResponse}"/> and <see cref="ITransformer{TResponse}"/>).
/// Exists so registration helpers like
/// <c>AddPortaTransformer&lt;T&gt;()</c> / <c>AddPortaTransformerTypes(params Type[])</c> can verify at
/// compile time / registration time that a type is actually a transformer.
/// </summary>
public interface ITransformer;

/// <summary>
/// Base interface for all request/response transformers.
/// Transformers act as middleware between incoming requests and backend API calls,
/// with built-in authentication, validation, and transformation capabilities.
/// </summary>
/// <typeparam name="TRequest">The request body type (or empty for no body)</typeparam>
/// <typeparam name="TResponse">The response body type</typeparam>
public interface ITransformer<TRequest, TResponse> : ITransformer
{
    /// <summary>
    /// Transforms an incoming request and forwards it to the backend service.
    /// </summary>
    /// <param name="request">The deserialized request body, or <see langword="null"/> when the incoming request carried no JSON body</param>
    /// <param name="context">Context containing auth info, HTTP context, and backend caller</param>
    /// <returns>The transformed response from the backend</returns>
    Task<TResponse> TransformAsync(TRequest? request, TransformerContext context);
}

/// <summary>
/// Base interface for all request/response transformers.
/// Transformers act as middleware between incoming requests and backend API calls,
/// with built-in authentication, validation, and transformation capabilities.
/// </summary>
/// <typeparam name="TResponse">The response body type</typeparam>
public interface ITransformer<TResponse> : ITransformer
{
    /// <summary>
    /// Transforms an incoming request and forwards it to the backend service.
    /// </summary>
    /// <param name="context">Context containing auth info, HTTP context, and backend caller</param>
    /// <returns>The transformed response from the backend</returns>
    Task<TResponse> TransformAsync(TransformerContext context);
}
