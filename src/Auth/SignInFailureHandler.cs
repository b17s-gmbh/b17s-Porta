using System.Text.Json;

using b17s.Porta.Configuration;
using b17s.Porta.Extensions;
using b17s.Porta.Middleware;
using b17s.Porta.Telemetry;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Auth;

/// <summary>
/// Answers sign-in callbacks the OIDC handler rejected (<c>OnRemoteFailure</c>). Without it
/// every rejected callback surfaces as an unhandled exception, i.e. a 500 for conditions the
/// browser caused: an expired or already-consumed correlation cookie, a replayed or
/// bookmarked callback URL, a crawler requesting the callback path.
/// </summary>
internal static class SignInFailureHandler
{
    /// <summary>
    /// Marks a challenge issued by <see cref="HandleAsync"/> as the one allowed restart. It
    /// travels in the OIDC state rather than a cookie: a browser that drops our cookies - the
    /// very condition being recovered from - would never present a cookie-based guard and
    /// would loop between the BFF and an IdP that still holds its SSO session.
    /// </summary>
    internal const string RestartedKey = ".porta.signin_restarted";

    internal const string LogCategory = "b17s.Porta.Auth.SignInFailure";

    // The handler reports a correlation failure only through this message; there is no
    // dedicated exception type or result flag. The integration tests pin it.
    private const string CorrelationFailedMessage = "Correlation failed.";

    private static class Reason
    {
        public const string CorrelationFailed = "correlation_failed";
        public const string InvalidCallback = "invalid_callback";
        public const string AccessDenied = "access_denied";
        public const string IdpError = "idp_error";
        public const string SignInFailed = "sign_in_failed";
    }

    private static class Outcome
    {
        public const string AlreadySignedIn = "already_signed_in";
        public const string Restarted = "restarted";
        public const string ErrorPage = "error_page";
        public const string Rejected = "rejected";
        public const string Unhandled = "unhandled";
    }

    public static async Task HandleAsync(RemoteFailureContext context)
    {
        var http = context.HttpContext;
        var services = http.RequestServices;
        var configuration = services.GetRequiredService<IOptions<SessionAuthenticationConfiguration>>().Value;

        var (reason, restartAllowed) = await ClassifyAsync(context);
        var restarted = context.Properties?.Items.ContainsKey(RestartedKey) == true;
        var outcome = await RespondAsync(context, configuration, reason, restarted || !restartAllowed);

        // Only an exchange/validation failure is a fault on this side. Everything else arrives
        // through the browser - including an `error` parameter, which any caller can attach to its
        // own sign-in - so it is a warning, with the counter as the signal for a real IdP problem.
        var level = outcome is Outcome.AlreadySignedIn or Outcome.Restarted
            ? LogLevel.Information
            : reason is Reason.SignInFailed ? LogLevel.Error : LogLevel.Warning;

        services.GetRequiredService<ILoggerFactory>().CreateLogger(LogCategory).SignInCallbackRejected(
            level,
            level == LogLevel.Error ? context.Failure : null,
            reason,
            outcome,
            restarted,
            http.Request.Method);

        if (services.GetRequiredService<IOptions<PortaCoreOptions>>().Value.EnableTelemetry)
        {
            services.GetService<PortaMetrics>()?.RecordSignInFailure(reason, outcome);
        }
    }

    private static async Task<string> RespondAsync(
        RemoteFailureContext context,
        SessionAuthenticationConfiguration configuration,
        string reason,
        bool restarted)
    {
        var http = context.HttpContext;
        var settings = configuration.SignInFailure;
        var home = http.Request.PathBase.Add("/").Value!;

        if (reason == Reason.CorrelationFailed)
        {
            // Correlation is what binds a state to the browser that started the sign-in. Without
            // it the state may have been issued to someone else, so its destination is only
            // honored when it cannot leave this application.
            var destination = context.Properties?.RedirectUri is { Length: > 0 } uri
                && RedirectUriValidation.IsSafeRelativeUri(uri)
                    ? uri
                    : home;

            // Back button, reload or double submit after a completed sign-in: the session
            // already exists, so there is nothing to repeat.
            if ((await http.AuthenticateAsync(context.Options.SignInScheme)).Succeeded)
            {
                http.Response.Headers.CacheControl = "no-store";
                http.Response.Redirect(destination);
                context.HandleResponse();
                return Outcome.AlreadySignedIn;
            }

            if (settings.RestartOnCorrelationFailure && !restarted)
            {
                // A fresh challenge with new state/nonce/PKCE. Nothing of the rejected
                // callback is reused apart from the destination, so the login-CSRF
                // protection that correlation provides stays intact.
                var properties = new AuthenticationProperties { RedirectUri = destination };
                properties.Items[RestartedKey] = "1";
                await http.ChallengeAsync(context.Scheme.Name, properties);
                context.HandleResponse();
                return Outcome.Restarted;
            }
        }

        if (settings.ErrorPath is { } errorPath)
        {
            http.Response.Headers.CacheControl = "no-store";
            http.Response.Redirect(QueryHelpers.AddQueryString(
                http.Request.PathBase.Add(errorPath).Value!, "error", reason));
            context.HandleResponse();
            return Outcome.ErrorPage;
        }

        if (reason is Reason.SignInFailed)
        {
            // A fault on this side and no error page to show: leave the failure unhandled so
            // it stays visible as a server error.
            return Outcome.Unhandled;
        }

        http.Response.StatusCode = StatusCodes.Status400BadRequest;
        http.Response.ContentType = "application/problem+json";
        http.Response.Headers.CacheControl = "no-store";
        if (!HttpMethods.IsHead(http.Request.Method))
        {
            var loginPath = ResolveLoginPath(http, configuration);
            await JsonSerializer.SerializeAsync(http.Response.Body, new
            {
                type = "urn:porta:sign-in-failed",
                title = "Sign-in failed",
                status = StatusCodes.Status400BadRequest,
                error = reason,
                login = loginPath is null ? null : http.Request.PathBase.Add(new PathString(loginPath)).Value,
            }, cancellationToken: http.RequestAborted);
        }

        context.HandleResponse();
        return Outcome.Rejected;
    }

    private static async Task<(string Reason, bool RestartAllowed)> ClassifyAsync(RemoteFailureContext context)
    {
        var request = context.HttpContext.Request;
        var parameters = HttpMethods.IsPost(request.Method) && request.HasFormContentType
            ? (IEnumerable<KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues>>)
                await request.ReadFormAsync(context.HttpContext.RequestAborted)
            : request.Query;
        string? state = null, error = null;
        foreach (var (key, value) in parameters)
        {
            if (key == "state") state = value;
            else if (key == "error") error = value;
        }

        // The handler checks correlation before it looks at an IdP error, so a cancelled or
        // failed login whose cookie is gone arrives as a correlation failure. Restarting it
        // would send the user straight back to the IdP, so a callback carrying an error is
        // terminal. The error value is not bound to anything here - anyone holding a state can
        // append one - so only a cancellation is reported under its own name; any other value
        // stays a caller-caused correlation failure rather than being logged as an IdP fault.
        if (string.Equals(context.Failure?.Message, CorrelationFailedMessage, StringComparison.Ordinal))
        {
            return string.IsNullOrEmpty(error)
                ? (Reason.CorrelationFailed, true)
                : (error == "access_denied" ? Reason.AccessDenied : Reason.CorrelationFailed, false);
        }

        // No state, or a state this application did not issue: the request is not the return
        // leg of a sign-in we started (crawler, scanner, truncated or hand-edited URL).
        if (string.IsNullOrEmpty(state)
            || (context.Properties is null
                && context.Options is OpenIdConnectOptions oidc
                && oidc.StateDataFormat.Unprotect(state) is null))
        {
            return (Reason.InvalidCallback, false);
        }

        return (error switch
        {
            null or "" => Reason.SignInFailed,
            "access_denied" => Reason.AccessDenied,
            _ => Reason.IdpError,
        }, false);
    }

    // The link is only offered when it is known to exist: the configured path, or the single
    // login endpoint registered through UseOidcLogin. None or several registered endpoints leave
    // it out rather than point somewhere that may answer 404.
    private static string? ResolveLoginPath(HttpContext http, SessionAuthenticationConfiguration configuration)
        => configuration.Challenge.LoginPath
            ?? (http.RequestServices.GetService<OidcEndpointPipelineRegistry>() is { } registry
                && registry.TryGetLoginPath(out var registered)
                    ? registered
                    : null);
}

internal static partial class SignInFailureLog
{
    [LoggerMessage(EventId = 12000,
        Message = "Sign-in callback rejected: reason={Reason}, outcome={Outcome}, restarted={Restarted}, method={Method}")]
    public static partial void SignInCallbackRejected(
        this ILogger logger,
        LogLevel level,
        Exception? exception,
        string reason,
        string outcome,
        bool restarted,
        string method);
}
