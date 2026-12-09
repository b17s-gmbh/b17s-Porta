using Microsoft.AspNetCore.Http;

namespace b17s.Porta.Transformers;

/// <summary>
/// Synthetic transformer used by <see cref="b17s.Porta.Extensions.PassThroughEndpointBuilder{TResponse}"/>.
/// Forwards the request to the backend via <see cref="IBackendCaller"/> and returns the deserialized
/// response, so pass-through endpoints share the full transformer pipeline (telemetry, auth folding,
/// When-predicates, anonymous-smuggling defense) instead of re-implementing it.
/// </summary>
internal sealed class BackendForwardingTransformer<TResponse> : ITransformer<TResponse>
{
    public async Task<TResponse> TransformAsync(TransformerContext context)
    {
        var backendRequest = (BackendRequest)context.Properties["BackendRequest"];

        // ToGraphQL(url, query, dataPath, ...): the endpoint declared the operation, so the call
        // goes through CallGraphQLAsync - the query is posted in the GraphQL envelope, the value
        // at dataPath is returned and a response carrying errors counts as a failure.
        if (context.Properties.TryGetValue(PassThroughGraphQLOperation.PropertyKey, out var declared)
            && declared is PassThroughGraphQLOperation operation)
        {
            var graphQLResult = await context.BackendCaller.CallGraphQLAsync<TResponse>(
                backendRequest,
                operation.Query,
                operation.Variables?.Invoke(context),
                operation.DataPath,
                operation.OperationName,
                context.CancellationToken);

            if (graphQLResult.IsSuccess)
            {
                return graphQLResult.Data!;
            }

            // Same relay as TransformerBase.WriteGraphQLErrorResponseAsync: the result already
            // carries the mapped status and a client-safe message.
            context.HttpContext.Response.StatusCode = graphQLResult.MappedStatusCode;
            await context.HttpContext.Response.WriteAsJsonAsync(
                new { error = graphQLResult.Error ?? "GraphQL operation failed" },
                context.CancellationToken);
            return default!;
        }

        var result = await context.BackendCaller.CallAsync<TResponse>(backendRequest, context.CancellationToken);

        if (result.IsSuccess)
        {
            return result.Value!;
        }

        // BackendResult.StatusCode is already mapped by IBackendErrorMapper inside
        // BackendCaller (default: 401/403 -> 502) - both for backend HTTP errors and for
        // transport/auth-stage failures such as an auth-handler exception (MapSendFailure),
        // so no re-mapping here.
        // Writing the response here sets HasStarted; the outer handler then skips
        // its own WriteAsJsonAsync.
        context.HttpContext.Response.StatusCode = result.StatusCode;
        await context.HttpContext.Response.WriteAsJsonAsync(
            new { error = result.Error ?? "Backend request failed" },
            context.CancellationToken);
        return default!;
    }
}

/// <summary>
/// The GraphQL operation a pass-through endpoint declared with
/// <c>ToGraphQL(url, query, dataPath, ...)</c>. Travels to
/// <see cref="BackendForwardingTransformer{TResponse}"/> on the transformer context, next to the
/// <c>BackendRequest</c> the endpoint handler builds.
/// </summary>
internal sealed record PassThroughGraphQLOperation(
    string Query,
    string DataPath,
    Func<TransformerContext, object?>? Variables,
    string? OperationName)
{
    public const string PropertyKey = "Porta.PassThroughGraphQLOperation";
}
