using System.Security.Claims;

using b17s.Porta.Auth.Sessions;
using b17s.Porta.Telemetry;

using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Middleware;

/// <summary>
/// Evaluates the session admin policy the way the authorization middleware evaluates an
/// endpoint's policy: the policy's own authentication schemes are authenticated first.
/// </summary>
/// <remarks>
/// <c>IAuthorizationService.AuthorizeAsync(user, policyName)</c> only checks the requirements
/// against the user it is handed - the default scheme's. A policy written for another scheme
/// (<c>AddAuthenticationSchemes("Bearer")</c>, for admin tooling that sends a token) then never
/// matches such a caller, and one meant to admit that scheme only is satisfied by any session
/// cookie that meets the claim requirements.
/// </remarks>
internal static class SessionAdminAuthorization
{
    internal enum Outcome
    {
        Allowed,
        Unauthenticated,
        Forbidden,
    }

    /// <summary>
    /// Evaluates the policy once per request. The pipeline branch and the middleware both ask -
    /// the middleware must not rely on the branch being there - and the second answer is the
    /// first one: authenticating the policy's schemes a second time would only repeat the work.
    /// </summary>
    internal static async Task<Outcome> EvaluateAsync(HttpContext context, string policyName)
    {
        var memoKey = new MemoKey(policyName);
        if (context.Items.TryGetValue(memoKey, out var memo) && memo is Outcome known)
        {
            return known;
        }

        var outcome = await EvaluateCoreAsync(context, policyName);
        context.Items[memoKey] = outcome;
        return outcome;
    }

    // A private type as the key: nothing outside this class can read or plant an outcome.
    private sealed record MemoKey(string PolicyName);

    private static async Task<Outcome> EvaluateCoreAsync(HttpContext context, string policyName)
    {
        var services = context.RequestServices;
        var policy = await services.GetRequiredService<IAuthorizationPolicyProvider>().GetPolicyAsync(policyName);
        if (policy is null)
        {
            // Startup verifies the policy exists; a provider that stops returning it fails closed.
            return context.User?.Identity?.IsAuthenticated == true ? Outcome.Forbidden : Outcome.Unauthenticated;
        }

        var evaluator = services.GetRequiredService<Microsoft.AspNetCore.Authorization.Policy.IPolicyEvaluator>();

        // Authenticates the policy's schemes and makes the result the request's user; without
        // schemes on the policy this is the user the authentication middleware already set.
        var authentication = await evaluator.AuthenticateAsync(policy, context);
        var authorization = await evaluator.AuthorizeAsync(policy, authentication, context, resource: context);

        if (!authorization.Succeeded)
        {
            return authorization.Challenged ? Outcome.Unauthenticated : Outcome.Forbidden;
        }

        // A policy answers only for the requirements it lists. One without
        // RequireAuthenticatedUser - built from RequireAssertion alone, say, on a network or
        // header check - succeeds for a caller nobody authenticated. Session administration is
        // never anonymous, whatever the policy leaves out: every action is audit-logged with the
        // caller's identity, and the antiforgery check keys on how the caller authenticated.
        return context.User?.Identity?.IsAuthenticated == true ? Outcome.Allowed : Outcome.Unauthenticated;
    }
}

/// <summary>
/// Middleware that provides session administration endpoints.
/// Admin-only: requires an authenticated caller satisfying the configured admin policy.
/// </summary>
/// <remarks>
/// Endpoints:
/// - GET {basePath}?email={email} - List sessions for a user
/// - DELETE {basePath}/{sessionId} - Terminate a specific session
/// - DELETE {basePath}?email={email} - Terminate all sessions for a user
///
/// Security: This middleware re-enforces the admin authorization policy in addition to
/// any outer pipeline check. There is no per-user "self" mode - every endpoint is
/// strictly admin-only, and every successful action is audit-logged with the admin's
/// identity and the target subject.
/// </remarks>
internal sealed class SessionAdminMiddleware(
    RequestDelegate next,
    IOptions<SessionAdminOptions> options,
    ILogger<SessionAdminMiddleware> logger,
    string basePath = "/bff/admin/sessions")
{
    private readonly SessionAdminOptions _options = options.Value;
    private readonly string _basePath = basePath.TrimEnd('/');

    /// <summary>
    /// Handles session-administration requests under the configured base path; other requests pass
    /// through. Re-enforces the admin authorization policy, then dispatches: <c>GET</c> lists a
    /// user's sessions by email, <c>DELETE</c> (with antiforgery) terminates a specific session by id
    /// or all of a user's sessions by email. Unsupported methods return <c>405</c>.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    /// <param name="sessionManagement">Service used to query and terminate sessions.</param>
    /// <returns>A task that completes when the request has been handled or passed to the next middleware.</returns>
    public async Task InvokeAsync(
        HttpContext context,
        ISessionManagementService sessionManagement)
    {
        var requestPath = context.Request.Path;

        if (!requestPath.StartsWithSegments(_basePath, StringComparison.OrdinalIgnoreCase, out var remaining))
        {
            await next(context);
            return;
        }

        using var activity = PortaActivitySource.Source.StartActivity("porta.session_admin");

        // Session lists carry user ids, IP addresses and user agents.
        context.Response.Headers.CacheControl = "no-store";

        if (!await EnforceAdminAsync(context))
        {
            return;
        }

        var remainingPath = (remaining.Value ?? string.Empty).TrimStart('/');

        var method = context.Request.Method;

        if (method == "GET")
        {
            // GET /sessions?email={email} - List sessions for a user
            await HandleGetSessionsAsync(context, sessionManagement);
        }
        else if (method == "DELETE")
        {
            if (!await EnforceAntiforgeryAsync(context))
            {
                return;
            }

            if (string.IsNullOrEmpty(remainingPath))
            {
                // DELETE /sessions?email={email} - Terminate all sessions for a user
                await HandleTerminateByEmailAsync(context, sessionManagement);
            }
            else
            {
                // DELETE /sessions/{sessionId} - Terminate a specific session
                await HandleTerminateSessionAsync(context, sessionManagement, remainingPath);
            }
        }
        else
        {
            context.Response.StatusCode = 405;
            await context.Response.WriteAsJsonAsync(new { error = "Method not allowed" }, context.RequestAborted);
        }
    }

    private async Task<bool> EnforceAdminAsync(HttpContext context)
    {
        // Defense in depth: even if the outer pipeline branch was misconfigured,
        // this middleware refuses to act for unauthenticated or non-admin callers.
        var policyName = _options.RequirePolicy;
        if (string.IsNullOrEmpty(policyName))
        {
            // UseSessionAdmin enforces this at startup, but if the middleware is wired
            // up directly without a policy we fail closed rather than open.
            logger.AdminPolicyNotConfigured();
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new { error = "Access denied" }, context.RequestAborted);
            return false;
        }

        switch (await SessionAdminAuthorization.EvaluateAsync(context, policyName))
        {
            case SessionAdminAuthorization.Outcome.Allowed:
                return true;

            case SessionAdminAuthorization.Outcome.Unauthenticated:
                logger.AdminUnauthenticated(context.Request.Path.Value ?? string.Empty);
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                await context.Response.WriteAsJsonAsync(new { error = "Authentication required" }, context.RequestAborted);
                return false;

            default:
                logger.AdminAuthorizationFailed(GetCallerSubject(context.User), policyName);
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                await context.Response.WriteAsJsonAsync(new { error = "Access denied" }, context.RequestAborted);
                return false;
        }
    }

    /// <summary>
    /// Validates an antiforgery token on state-changing requests when the caller
    /// is authenticated via a cookie scheme. Token-auth callers (bearer /
    /// reference / API key) are exempt because their credentials are not
    /// auto-attached on cross-origin requests and so are not CSRF-vulnerable.
    /// Configured via <see cref="SessionAdminOptions.RequireAntiforgery"/>.
    /// </summary>
    private async Task<bool> EnforceAntiforgeryAsync(HttpContext context)
    {
        if (!_options.RequireAntiforgery)
        {
            return true;
        }

        if (!await IsCookieAuthenticatedAsync(context))
        {
            return true;
        }

        var antiforgery = context.RequestServices.GetService<IAntiforgery>();
        if (antiforgery is null)
        {
            // Antiforgery wasn't registered (consumer didn't call AddAntiforgery).
            // Fail closed: a cookie-authenticated caller without an antiforgery
            // validator IS the CSRF vector this guard exists to close. Operators
            // who deliberately want no token (non-browser admin clients) opt
            // out via RequireAntiforgery = false.
            logger.AntiforgeryServiceMissing();
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new
            {
                error = "CSRF protection requires IAntiforgery to be registered. " +
                        "Call services.AddAntiforgery(), or set " +
                        "SessionAdminOptions.RequireAntiforgery = false for non-browser admin clients."
            }, context.RequestAborted);
            return false;
        }

        try
        {
            await antiforgery.ValidateRequestAsync(context);
            return true;
        }
        catch (AntiforgeryValidationException ex)
        {
            logger.AntiforgeryValidationFailed(ex.Message);
            context.RequestServices.GetService<PortaMetrics>()?.RecordCsrfValidationFailure("session_admin");
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsJsonAsync(new { error = "Antiforgery validation failed" }, context.RequestAborted);
            return false;
        }
    }

    private static async Task<bool> IsCookieAuthenticatedAsync(HttpContext context)
    {
        var user = context.User;
        if (user.Identity is null || !user.Identity.IsAuthenticated)
        {
            return false;
        }

        // A user may hold multiple identities (cookie + bearer transformed
        // identity, for example). Treat the caller as cookie-authenticated if
        // ANY identity was minted by a cookie scheme - that identity alone is
        // sufficient to make the request CSRF-attackable.
        foreach (var identity in user.Identities)
        {
            if (string.Equals(identity.AuthenticationType, CookieAuthenticationDefaults.AuthenticationScheme, StringComparison.Ordinal))
            {
                return true;
            }
        }

        // The identity's AuthenticationType is not enough: the cookie handler hands back the
        // principal exactly as the sign-in scheme stored it, and for an OIDC login that identity
        // carries the IdP handler's type, not "Cookies". Ask the cookie scheme itself whether
        // this request authenticates through the session cookie.
        var schemes = context.RequestServices.GetService<IAuthenticationSchemeProvider>();
        if (schemes is null || await schemes.GetSchemeAsync(CookieAuthenticationDefaults.AuthenticationScheme) is null)
        {
            return false;
        }

        return (await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme)).Succeeded;
    }

    private static string GetCallerSubject(ClaimsPrincipal user)
    {
        return user.FindFirstValue(ClaimTypes.NameIdentifier)
            ?? user.FindFirstValue("sub")
            ?? user.FindFirstValue(ClaimTypes.Email)
            ?? user.FindFirstValue("email")
            ?? "unknown";
    }

    private async Task HandleGetSessionsAsync(HttpContext context, ISessionManagementService sessionManagement)
    {
        var email = context.Request.Query["email"].FirstOrDefault();

        if (string.IsNullOrEmpty(email))
        {
            logger.EmailParameterMissing();
            context.Response.StatusCode = 400;
            await context.Response.WriteAsJsonAsync(new { error = "email parameter is required" }, context.RequestAborted);
            return;
        }

        var admin = GetCallerSubject(context.User);
        logger.AdminListingSessionsForEmail(admin, email);
        IReadOnlyList<SessionInfo> sessions;
        try
        {
            // The public listing answers a cache failure with an empty list. Passed on as
            // "sessionCount: 0" that tells an admin who is looking at a compromised account that
            // there is nothing to terminate. Porta's own service can tell the two apart; a
            // replacement that cannot is listed as before.
            sessions = sessionManagement is ISessionLookup lookup
                ? await lookup.FindSessionsByEmailAsync(email, context.RequestAborted)
                : await sessionManagement.GetSessionsByEmailAsync(email, context.RequestAborted);
        }
        catch (SessionLookupFailedException)
        {
            // The cause is logged by the session service.
            logger.AdminSessionListingFailed(admin, email);
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await context.Response.WriteAsJsonAsync(
                new { email, error = "The sessions could not be looked up. Try again." },
                context.RequestAborted);
            return;
        }

        await context.Response.WriteAsJsonAsync(new
        {
            email,
            sessionCount = sessions.Count,
            sessions = sessions.Select(s => new
            {
                sessionId = s.SessionId,
                userId = s.UserId,
                createdAt = s.CreatedAt,
                lastActivity = s.LastActivity,
                expiresAt = s.ExpiresAt,
                ipAddress = s.IpAddress,
                userAgent = s.UserAgent
            })
        }, context.RequestAborted);
    }

    private async Task HandleTerminateByEmailAsync(HttpContext context, ISessionManagementService sessionManagement)
    {
        var email = context.Request.Query["email"].FirstOrDefault();
        var revokeTokens = ParseRevokeTokens(context.Request.Query["revokeTokens"].FirstOrDefault());

        if (string.IsNullOrEmpty(email))
        {
            logger.EmailParameterMissing();
            context.Response.StatusCode = 400;
            await context.Response.WriteAsJsonAsync(new { error = "email parameter is required" }, context.RequestAborted);
            return;
        }

        var admin = GetCallerSubject(context.User);
        logger.AdminTerminatingSessionsByEmail(admin, email, revokeTokens);
        SessionsTerminationResult result;
        try
        {
            result = await sessionManagement.TerminateSessionsByEmailAsync(email, revokeTokens, context.RequestAborted, reason: "admin");
        }
        catch (SessionTerminationFailedException ex)
        {
            // "0 terminated" would read as "this user had no sessions"; say that it did not work.
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await context.Response.WriteAsJsonAsync(new { success = false, email, error = ex.Message }, context.RequestAborted);
            return;
        }

        logger.AdminSessionsTerminated(admin, result.TerminatedCount, email);
        await context.Response.WriteAsJsonAsync(new
        {
            success = true,
            email,
            terminatedCount = result.TerminatedCount,
            // What happened, not what was asked for: the sessions are gone either way, but a
            // refresh token the IdP did not revoke is still good there. True only when a token
            // was revoked and none was left behind - as for a single session, where "nothing to
            // revoke" is not "revoked" either.
            tokensRevoked = result.TokensRevoked > 0 && result.TokenRevocationFailures == 0,
            tokenRevocationFailures = result.TokenRevocationFailures
        }, context.RequestAborted);
    }

    private static string TokenRevocationName(SessionTokenRevocation outcome) => outcome switch
    {
        SessionTokenRevocation.Revoked => "revoked",
        SessionTokenRevocation.Failed => "failed",
        SessionTokenRevocation.NothingToRevoke => "nothing_to_revoke",
        _ => "not_requested",
    };

    private async Task HandleTerminateSessionAsync(HttpContext context, ISessionManagementService sessionManagement, string sessionId)
    {
        var revokeTokens = ParseRevokeTokens(context.Request.Query["revokeTokens"].FirstOrDefault());

        var admin = GetCallerSubject(context.User);
        var redactedSessionId = LogRedaction.RedactSessionId(sessionId);
        logger.AdminTerminatingSession(admin, redactedSessionId, revokeTokens);
        var result = await sessionManagement.TerminateSessionAsync(sessionId, revokeTokens, context.RequestAborted, reason: "admin");

        if (result.Terminated)
        {
            logger.AdminSessionTerminated(admin, redactedSessionId);
            await context.Response.WriteAsJsonAsync(new
            {
                success = true,
                sessionId,
                // What happened, not what was asked for.
                tokensRevoked = result.TokenRevocation == SessionTokenRevocation.Revoked,
                tokenRevocation = TokenRevocationName(result.TokenRevocation)
            }, context.RequestAborted);
        }
        else
        {
            // false means the teardown failed (an unknown id is a success: there is nothing left
            // to terminate). "Not found" would tell the admin the session is gone while it may
            // still be alive; the failure itself is logged by the session service.
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await context.Response.WriteAsJsonAsync(
                new { success = false, sessionId, error = "The session could not be terminated. Try again." },
                context.RequestAborted);
        }
    }

    /// <summary>
    /// Parses the <c>revokeTokens</c> query parameter. Default is <c>false</c> - an
    /// admin must explicitly pass <c>?revokeTokens=true</c> to trigger IdP-side
    /// revocation. The previous default-true semantics with a "anything other than
    /// the literal string 'false' enables revocation" parser was a surprising
    /// footgun on a destructive admin action.
    /// </summary>
    private static bool ParseRevokeTokens(string? value)
    {
        if (string.IsNullOrEmpty(value))
            return false;

        return value.Equals("true", StringComparison.OrdinalIgnoreCase)
            || value.Equals("1", StringComparison.Ordinal)
            || value.Equals("yes", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>
/// High-performance logging for SessionAdminMiddleware using compile-time source generators.
/// </summary>
internal static partial class SessionAdminMiddlewareLogging
{
    [LoggerMessage(
        EventId = 9800,
        Level = LogLevel.Warning,
        Message = "email parameter is missing from session admin request")]
    public static partial void EmailParameterMissing(
        this ILogger logger);

    [LoggerMessage(
        EventId = 9801,
        Level = LogLevel.Information,
        Message = "Session admin audit: {Admin} listed sessions for {Email}")]
    public static partial void AdminListingSessionsForEmail(
        this ILogger logger,
        string admin,
        string email);

    [LoggerMessage(
        EventId = 9802,
        Level = LogLevel.Information,
        Message = "Session admin audit: {Admin} terminating all sessions for {Email}, revokeTokens: {RevokeTokens}")]
    public static partial void AdminTerminatingSessionsByEmail(
        this ILogger logger,
        string admin,
        string email,
        bool revokeTokens);

    [LoggerMessage(
        EventId = 9803,
        Level = LogLevel.Information,
        Message = "Session admin audit: {Admin} terminated {Count} sessions for {Email}")]
    public static partial void AdminSessionsTerminated(
        this ILogger logger,
        string admin,
        int count,
        string email);

    [LoggerMessage(
        EventId = 9804,
        Level = LogLevel.Information,
        Message = "Session admin audit: {Admin} terminating session {SessionId}, revokeTokens: {RevokeTokens}")]
    public static partial void AdminTerminatingSession(
        this ILogger logger,
        string admin,
        string sessionId,
        bool revokeTokens);

    [LoggerMessage(
        EventId = 9805,
        Level = LogLevel.Information,
        Message = "Session admin audit: {Admin} terminated session {SessionId}")]
    public static partial void AdminSessionTerminated(
        this ILogger logger,
        string admin,
        string sessionId);

    [LoggerMessage(
        EventId = 9806,
        Level = LogLevel.Warning,
        Message = "Session not found: {SessionId}")]
    public static partial void SessionNotFound(
        this ILogger logger,
        string sessionId);

    [LoggerMessage(
        EventId = 9807,
        Level = LogLevel.Warning,
        Message = "Session admin request rejected: unauthenticated caller for {Path}")]
    public static partial void AdminUnauthenticated(
        this ILogger logger,
        string path);

    [LoggerMessage(
        EventId = 9808,
        Level = LogLevel.Error,
        Message = "Session admin request rejected: no admin policy configured")]
    public static partial void AdminPolicyNotConfigured(
        this ILogger logger);

    [LoggerMessage(
        EventId = 9809,
        Level = LogLevel.Warning,
        Message = "Session admin request rejected: caller {Admin} failed policy {Policy}")]
    public static partial void AdminAuthorizationFailed(
        this ILogger logger,
        string admin,
        string policy);

    [LoggerMessage(
        EventId = 9810,
        Level = LogLevel.Error,
        Message = "Session admin DELETE rejected: IAntiforgery is not registered and RequireAntiforgery=true")]
    public static partial void AntiforgeryServiceMissing(
        this ILogger logger);

    [LoggerMessage(
        EventId = 9811,
        Level = LogLevel.Warning,
        Message = "Session admin DELETE rejected: antiforgery validation failed: {Reason}")]
    public static partial void AntiforgeryValidationFailed(
        this ILogger logger,
        string reason);

    [LoggerMessage(
        EventId = 9812,
        Level = LogLevel.Warning,
        Message = "Session admin: the sessions of {Email} could not be looked up for {Admin}; answered 503")]
    public static partial void AdminSessionListingFailed(
        this ILogger logger,
        string admin,
        string email);
}
