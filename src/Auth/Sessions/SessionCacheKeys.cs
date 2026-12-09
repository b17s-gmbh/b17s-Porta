using b17s.Porta.Configuration;

namespace b17s.Porta.Auth.Sessions;

/// <summary>
/// Cache-key construction for the auth ticket, the session metadata record and the
/// subject/email revocation indexes maintained by <see cref="SessionManagementService"/>.
///
/// Shared with <see cref="DistributedCacheTicketStore"/>: the cookie handler's
/// sliding renewal only rewrites the auth ticket, so the ticket store slides
/// these entries' TTLs on every ticket write. Without that, the revocation
/// bookkeeping expires while the session is still alive and back-channel
/// logout by <c>sub</c> / admin terminate-by-email silently terminate nothing.
///
/// Every key starts with a namespace taken from
/// <see cref="SessionKeyConfiguration.Prefix"/> (default <c>porta</c>). The ids behind it are
/// not unique to one application - the session id is usually the IdP's <c>sid</c>, which is
/// shared by every client of one SSO session - so two BFFs on one cache need different
/// namespaces, or each overwrites and deletes the other's tickets and session records.
/// </summary>
internal static class SessionCacheKeys
{
    internal const string DefaultNamespace = "porta";

    internal static string Namespace(SessionAuthenticationConfiguration? configuration) =>
        string.IsNullOrWhiteSpace(configuration?.SessionKeys?.Prefix)
            ? DefaultNamespace
            : configuration.SessionKeys.Prefix;

    /// <summary>The auth ticket itself, keyed by a random id that only this sign-in's cookie carries.</summary>
    internal static string TicketPrefix(string ns) => ns + ":auth_ticket:";

    /// <summary>
    /// Session id → key of the ticket of its latest sign-in.
    /// </summary>
    internal static string SessionTicketPrefix(string ns) => ns + ":session_ticket:";

    /// <summary>
    /// Serializes the token refreshes of one user; see <see cref="Tokens.AccessTokenRefreshService"/>.
    /// The user is identified by <c>sub</c>, which is the same for every client of one IdP.
    /// </summary>
    internal static string TokenRefreshLockPrefix(string ns) => ns + ":token_refresh_lock:";

    /// <summary>Marker left behind when a ticket is removed; see <see cref="DistributedCacheTicketStore"/>.</summary>
    internal static string RevokedTicketPrefix(string ns) => ns + ":auth_ticket_revoked:";

    /// <summary>Per-session metadata record, keyed by the per-login session id.</summary>
    internal static string SessionMetadataPrefix(string ns) => ns + ":session_meta:";

    /// <summary>Subject (OIDC <c>sub</c> claim) → sessionIds index.</summary>
    internal static string SubjectIndexPrefix(string ns) => ns + ":sub_sessions:";

    /// <summary>Normalized (lowercase) email → sessionIds index.</summary>
    internal static string EmailIndexPrefix(string ns) => ns + ":email_sessions:";

    internal static string SubjectIndexLockPrefix(string ns) => ns + ":sub_sessions_lock:";

    internal static string EmailIndexLockPrefix(string ns) => ns + ":email_sessions_lock:";

    internal static string SessionMetadata(string ns, string sessionId) => SessionMetadataPrefix(ns) + sessionId;

    internal static string SubjectIndex(string ns, string subject) => SubjectIndexPrefix(ns) + subject;

    internal static string EmailIndex(string ns, string normalizedEmail) => EmailIndexPrefix(ns) + normalizedEmail;
}
