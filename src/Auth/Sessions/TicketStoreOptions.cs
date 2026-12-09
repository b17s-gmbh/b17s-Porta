namespace b17s.Porta.Auth.Sessions;

/// <summary>
/// Configuration for <see cref="DistributedCacheTicketStore"/>.
/// </summary>
public sealed class TicketStoreOptions
{
    internal const string DefaultCacheKeyPrefix = SessionCacheKeys.DefaultNamespace + ":auth_ticket:";

    /// <summary>
    /// Prefix for ticket entries in the distributed cache.
    /// Default: "porta:auth_ticket:". <c>AddPortaAuthentication</c> derives it from
    /// <c>SessionAuthentication.SessionKeys.Prefix</c> unless a different value is set here.
    /// </summary>
    public string CacheKeyPrefix { get; set; } = DefaultCacheKeyPrefix;

    /// <summary>
    /// Namespace of the other session entries this store touches: the session record and the
    /// subject/email indexes whose lifetime it extends on every ticket write, and the marker it
    /// leaves when a ticket is removed. <c>AddPortaAuthentication</c> sets it from
    /// <c>SessionAuthentication.SessionKeys.Prefix</c>; it must match what
    /// <see cref="ISessionManagementService"/> uses. Default: "porta".
    /// </summary>
    public string KeyNamespace { get; set; } = SessionCacheKeys.DefaultNamespace;

    /// <summary>
    /// IDataProtector purpose used to protect serialized tickets at rest.
    /// Default: "Porta.AuthTickets.v1".
    /// </summary>
    public string DataProtectorPurpose { get; set; } = "Porta.AuthTickets.v1";

    /// <summary>
    /// Sliding expiration applied to ticket entries when no explicit lifetime
    /// is set on the ticket itself. Default: 60 minutes.
    /// </summary>
    public TimeSpan DefaultSlidingExpiration { get; set; } = TimeSpan.FromMinutes(60);
}
