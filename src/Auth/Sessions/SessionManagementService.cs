using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;

using b17s.Porta.Auth.Tokens;
using b17s.Porta.Configuration;
using b17s.Porta.Telemetry;

using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Auth.Sessions;

/// <summary>
/// Implements session management by working with ASP.NET Core's distributed session store.
/// Maintains an email-to-sessionIds index for admin lookups.
///
/// Architecture:
/// - Tokens are stored on the cookie auth ticket (via the OIDC handler's SaveTokens),
///   persisted server-side by <see cref="DistributedCacheTicketStore"/>.
/// - This service maintains a lightweight email→sessionIds index for admin queries
///   plus an optional encrypted refresh token used for IdP-side revocation.
/// </summary>
internal sealed class SessionManagementService(
    IDistributedCache cache,
    IOptions<SessionAuthenticationConfiguration> configOptions,
    ILogger<SessionManagementService> logger,
    ITicketStore? ticketStore = null,
    ITokenRevocationService? tokenRevocationService = null,
    IDataProtectionProvider? dataProtectionProvider = null,
    Tokens.IRefreshLock? indexLock = null,
    TimeProvider? timeProvider = null,
    PortaMetrics? metrics = null) : ISessionManagementService, ISessionLookup
{
    internal const string RevocationProtectorPurpose = "Porta.SessionTokenRevocation.v1";

    private readonly SessionAuthenticationConfiguration config = configOptions.Value;
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;

    private readonly IDataProtector? _revocationProtector =
        dataProtectionProvider?.CreateProtector(RevocationProtectorPurpose);

    // Our custom index for email lookups
    private readonly string EmailIndexPrefix =
        SessionCacheKeys.EmailIndexPrefix(SessionCacheKeys.Namespace(configOptions.Value));

    // Subject (OIDC `sub` claim) index. Used by back-channel logout, which receives
    // the IdP-scoped subject identifier (typically a UUID) rather than an email.
    private readonly string SubjectIndexPrefix =
        SessionCacheKeys.SubjectIndexPrefix(SessionCacheKeys.Namespace(configOptions.Value));

    // Session metadata prefix (we store minimal info alongside ASP.NET Core session)
    private readonly string SessionMetadataPrefix =
        SessionCacheKeys.SessionMetadataPrefix(SessionCacheKeys.Namespace(configOptions.Value));

    // Lock-key prefixes used to serialize read-modify-write of the email/subject indexes.
    // Without this, two concurrent logins for the same subject can both read [], both
    // write [their own sessionId], and admin "logout all sessions for X" silently misses
    // the loser's session - breaking the documented revocation guarantee.
    private readonly string EmailIndexLockPrefix =
        SessionCacheKeys.EmailIndexLockPrefix(SessionCacheKeys.Namespace(configOptions.Value));
    private readonly string SubjectIndexLockPrefix =
        SessionCacheKeys.SubjectIndexLockPrefix(SessionCacheKeys.Namespace(configOptions.Value));
    private static readonly TimeSpan IndexLockTimeout = TimeSpan.FromSeconds(5);

    private DistributedCacheEntryOptions SessionEntryOptions => new()
    {
        SlidingExpiration = GetSessionEntryTtl(config)
    };

    /// <summary>
    /// Sliding TTL for the session metadata record and the subject/email revocation
    /// indexes. Must be at least the cookie ticket lifetime: the entries' sliding
    /// clocks are reset by <see cref="DistributedCacheTicketStore.RenewAsync(string, Microsoft.AspNetCore.Authentication.AuthenticationTicket)"/> on
    /// every ticket write, and the longest a live ticket can go without a write is
    /// one full <c>Cookie.ExpireTimeSpanMinutes</c> window (sliding renewal fires at
    /// half-window at the earliest; with SlidingExpiration=false it never fires).
    /// A shorter window would let the indexes expire mid-session, silently breaking
    /// back-channel logout by <c>sub</c> and admin terminate-by-email (H1).
    /// <c>SessionTimeoutInMin</c> acts as a floor for operators who want the admin
    /// bookkeeping to outlive the ticket.
    /// </summary>
    internal static TimeSpan GetSessionEntryTtl(SessionAuthenticationConfiguration config) =>
        TimeSpan.FromMinutes(Math.Max(config.SessionTimeoutInMin, config.Cookie.ExpireTimeSpanMinutes));

    /// <summary>
    /// The configured cookie ticket lifetime - the basis for <see cref="SessionInfo.ExpiresAt"/>.
    /// The ticket's own ExpiresUtc is authoritative; this mirror exists so the admin API can
    /// report an expiry without loading every ticket.
    /// </summary>
    private TimeSpan TicketLifetime => TimeSpan.FromMinutes(config.Cookie.ExpireTimeSpanMinutes);

    /// <summary>
    /// Registers a session keyed by the OIDC <c>sub</c> claim. Email is an optional
    /// secondary index - we only add it when the caller passes a value, which by
    /// convention means the IdP asserted <c>email_verified=true</c>.
    /// </summary>
    public async Task RegisterSessionAsync(string sessionId, string userId, string? email = null, string? ipAddress = null, string? userAgent = null, string? encryptedRefreshToken = null)
    {
        if (string.IsNullOrEmpty(sessionId) || string.IsNullOrEmpty(userId))
            return;

        var normalizedEmail = string.IsNullOrEmpty(email) ? null : email.ToLowerInvariant();

        var now = _timeProvider.GetUtcNow();
        var metadata = new SessionInfo
        {
            SessionId = sessionId,
            Email = normalizedEmail,
            UserId = userId,
            IpAddress = ipAddress,
            UserAgent = userAgent,
            CreatedAt = now,
            LastActivity = now,
            // Mirrors the cookie ticket's ExpiresUtc (issued at sign-in, moments after this
            // event, from the same configured lifetime). Slid forward on activity when
            // sliding expiration is enabled - see Touch.
            ExpiresAt = now + TicketLifetime,
            EncryptedRefreshToken = encryptedRefreshToken,
        };

        // An IdP hands out the same sid for every sign-in within one of its sessions, so the id
        // may have a record already: that of the sign-in this one replaces. Nothing terminates
        // that one, so its end is counted here to keep created and invalidated comparable.
        var (replaced, _) = await GetSessionMetadataAsync(sessionId);

        var metadataKey = SessionRecordKey(sessionId);
        await cache.SetStringAsync(metadataKey, JsonSerializer.Serialize(metadata), SessionEntryOptions);

        // Subject index is the load-bearing path for back-channel logout and admin
        // revocation; surfacing a failure here is preferable to leaving a session
        // logged-in-but-unrevocable (a security regression vs. reference-token mode).
        try
        {
            await AddToSubjectIndexAsync(userId, sessionId);
        }
        catch (Exception ex)
        {
            logger.RegisterSessionError(LogRedaction.RedactSessionId(sessionId), ex);

            // Best-effort cleanup so the session is not partially registered.
            try
            {
                await cache.RemoveAsync(metadataKey);
            }
            catch (Exception cleanupEx)
            {
                // Type only - the cache key embeds the (Secret-classified) session id.
                logger.SessionMetadataRollbackCleanupFailed(cleanupEx.GetType().Name);
            }

            throw;
        }

        if (normalizedEmail is not null)
        {
            try
            {
                await AddToEmailIndexAsync(normalizedEmail, sessionId);
            }
            catch (Exception ex)
            {
                // Email index is a secondary lookup convenience; failing here should not
                // tear down a valid, fully-revocable session. Log loudly and continue.
                logger.RegisterSessionEmailIndexFailed(LogRedaction.RedactSessionId(sessionId), ex);
            }
        }

        if (replaced is not null)
        {
            metrics?.RecordSessionInvalidated("superseded");
        }

        metrics?.RecordSessionCreated();
        logger.SessionRegistered(LogRedaction.RedactSessionId(sessionId), userId, LogRedaction.FingerprintSubject(userId));
    }

    /// <inheritdoc/>
    public async Task UpdateRefreshTokenAsync(string sessionId, string? encryptedRefreshToken)
    {
        if (string.IsNullOrEmpty(sessionId))
            return;

        try
        {
            await UpdateRecordAsync(sessionId, metadata =>
            {
                metadata.EncryptedRefreshToken = encryptedRefreshToken;
                Touch(metadata);
            });
        }
        catch (Exception ex)
        {
            logger.UpdateRefreshTokenError(LogRedaction.RedactSessionId(sessionId), ex);
        }
    }

    /// <summary>Reads, changes and writes back the session record. A record that is gone stays gone.</summary>
    private async Task UpdateRecordAsync(string sessionId, Action<SessionInfo> update)
    {
        var metadataKey = SessionRecordKey(sessionId);
        var json = await cache.GetStringAsync(metadataKey);
        if (string.IsNullOrEmpty(json))
        {
            return;
        }

        var metadata = JsonSerializer.Deserialize<SessionInfo>(json);
        if (metadata is null)
        {
            return;
        }

        update(metadata);

        await cache.SetStringAsync(metadataKey, JsonSerializer.Serialize(metadata), SessionEntryOptions);
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<SessionInfo>> GetSessionsByEmailAsync(string email, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(email))
        {
            logger.EmailInputInvalid();
            return [];
        }

        try
        {
            return (await ListSessionsByEmailAsync(email, cancellationToken)).Sessions;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.GetSessionsByEmailError(email, LogRedaction.FingerprintEmail(email), ex);
            return [];
        }
    }

    /// <inheritdoc/>
    public async Task<IReadOnlyList<SessionInfo>> FindSessionsByEmailAsync(string email, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(email))
        {
            logger.EmailInputInvalid();
            return [];
        }

        IReadOnlyList<SessionInfo> sessions;
        int unreadable;
        try
        {
            (sessions, unreadable) = await ListSessionsByEmailAsync(email, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.GetSessionsByEmailError(email, LogRedaction.FingerprintEmail(email), ex);
            throw new SessionLookupFailedException("The sessions could not be looked up.", ex);
        }

        if (unreadable > 0)
        {
            // The index names sessions whose record could not be read. Leaving them out would
            // present a list as complete that is not.
            logger.SessionListingIncomplete(unreadable, email, LogRedaction.FingerprintEmail(email));
            throw new SessionLookupFailedException(
                $"{unreadable} of the user's sessions could not be read.");
        }

        return sessions;
    }

    // Throws when the index cannot be read, and counts the sessions in it whose record cannot be
    // read. The public listing deliberately reports neither; FindSessionsByEmailAsync does.
    private async Task<(IReadOnlyList<SessionInfo> Sessions, int Unreadable)> ListSessionsByEmailAsync(string email, CancellationToken cancellationToken)
    {
        var normalizedEmail = email.ToLowerInvariant();
        var sessionIds = await GetEmailIndexAsync(normalizedEmail, cancellationToken);

        if (sessionIds.Count == 0)
            return ([], 0);

        var sessions = new List<SessionInfo>();
        var expiredSessionIds = new List<string>();
        var unreadable = 0;

        foreach (var sessionId in sessionIds)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (metadata, lookupFailed) = await GetSessionMetadataAsync(sessionId, cancellationToken);
            if (metadata != null)
            {
                // Listed only while its ticket exists (a failed check is "unknown" and lists it).
                // Never pruned while the record exists: a sign-in registers its record and index
                // entry before it stores its ticket, and a sign-in of the same session id removes
                // the earlier ticket first - pruning in that window would take a live session out
                // of the index for good, out of reach of a termination by email. The record
                // expires on its own, and the id is pruned then.
                if (await SessionExistsAsync(sessionId) is not false)
                {
                    sessions.Add(metadata);
                }
            }
            else if (!lookupFailed)
            {
                expiredSessionIds.Add(sessionId);
            }
            else
            {
                unreadable++;
            }
        }

        if (expiredSessionIds.Count > 0)
        {
            // A sign-in of one of these ids may have registered since its lookup.
            await RemoveFromEmailIndexAsync(normalizedEmail, expiredSessionIds, cancellationToken);
        }

        return (sessions, unreadable);
    }

    /// <inheritdoc/>
    public async Task<SessionTerminationResult> TerminateSessionAsync(string sessionId, bool revokeTokens = true, CancellationToken cancellationToken = default, string reason = "unspecified")
    {
        if (string.IsNullOrEmpty(sessionId))
        {
            logger.SessionIdInputInvalid();
            return new SessionTerminationResult(false, SessionTokenRevocation.NotRequested);
        }

        try
        {
            var (metadata, lookupFailed) = await GetSessionMetadataAsync(sessionId, cancellationToken);

            // Local teardown first, and not cancellable once it starts: the ticket is what keeps
            // the session usable, so it must be gone before the IdP revocation - an aborted admin
            // request or a dropped back-channel connection would otherwise leave the session
            // alive. The refresh token to revoke is taken from the metadata read above, since the
            // record is deleted here.
            await RemoveAuthTicketAsync(sessionId);

            if (lookupFailed)
            {
                // The ticket is gone, so the session is unusable. Without its record, though, the
                // index entries cannot be removed and the refresh token cannot be revoked. The
                // record is left in place and the call reports failure, so that a retry - the IdP
                // repeats a back-channel logout answered with 503 - can finish the job.
                logger.SessionTerminationIncomplete(LogRedaction.RedactSessionId(sessionId));
                return new SessionTerminationResult(false, revokeTokens ? SessionTokenRevocation.Failed : SessionTokenRevocation.NotRequested);
            }

            await cache.RemoveAsync(SessionRecordKey(sessionId), CancellationToken.None);
            await RemoveFromIndexesAsync(sessionId, metadata, CancellationToken.None);

            // The session is gone locally either way. Whether its refresh token is still good at
            // the IdP is a separate fact the caller needs: an admin who terminates a session
            // because its tokens leaked must be told when they were not revoked.
            var tokenRevocation = SessionTokenRevocation.NotRequested;
            if (revokeTokens)
            {
                // Not cancellable either: the record that held the refresh token was deleted
                // above, so a revocation abandoned here cannot be made up for by a retry. The
                // token client bounds the call with its own timeouts.
                tokenRevocation = metadata is null
                    ? SessionTokenRevocation.NothingToRevoke
                    : await RevokeSessionTokensAsync(sessionId, metadata, CancellationToken.None);
            }

            // Count an invalidation only when this call actually tore down a live session - i.e.
            // a record was still present - so a terminate against an already-expired or
            // already-terminated id is not counted a second time.
            if (metadata is not null)
            {
                metrics?.RecordSessionInvalidated(reason);
            }

            logger.SessionTerminated(LogRedaction.FingerprintSubject(metadata?.UserId), LogRedaction.FingerprintEmail(metadata?.Email), LogRedaction.RedactSessionId(sessionId), tokenRevocation);
            return new SessionTerminationResult(true, tokenRevocation);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.TerminateSessionError(LogRedaction.RedactSessionId(sessionId), ex);
            return new SessionTerminationResult(false, revokeTokens ? SessionTokenRevocation.Failed : SessionTokenRevocation.NotRequested);
        }
    }

    /// <inheritdoc/>
    public async Task<SessionsTerminationResult> TerminateSessionsByEmailAsync(string email, bool revokeTokens = true, CancellationToken cancellationToken = default, string reason = "unspecified")
    {
        if (string.IsNullOrEmpty(email))
        {
            logger.EmailInputInvalid();
            return default;
        }

        try
        {
            // Every id in the index, not the listing: the listing leaves out sessions whose ticket
            // is gone and sessions whose record could not be read. The first kind still has a
            // record and a refresh token to revoke; the second may be fully alive, and skipping
            // it would report success for a session that was never touched.
            var normalizedEmail = email.ToLowerInvariant();
            var sessionIds = await GetEmailIndexAsync(normalizedEmail, cancellationToken);
            if (sessionIds.Count == 0)
            {
                return default;
            }

            var terminatedCount = 0;
            var failedCount = 0;
            var revocationFailures = 0;
            var revoked = 0;
            var deadSessionIds = new List<string>();
            foreach (var sessionId in sessionIds.ToArray())
            {
                // Same accounting as TerminateSessionsBySubjectAsync: count a termination only
                // when the session still had a record, and prune ids whose record is definitely
                // gone. A failed lookup is "unknown" - TerminateSessionAsync reports it as a
                // failure - and neither counts nor prunes.
                var (metadata, lookupFailed) = await GetSessionMetadataAsync(sessionId, CancellationToken.None);
                var result = await TerminateSessionAsync(sessionId, revokeTokens, CancellationToken.None, reason);
                if (!result.Terminated)
                {
                    failedCount++;
                }

                if (metadata is not null)
                {
                    if (result.Terminated)
                    {
                        terminatedCount++;
                        if (result.TokenRevocationFailed)
                        {
                            revocationFailures++;
                        }
                        else if (result.TokenRevocation == SessionTokenRevocation.Revoked)
                        {
                            revoked++;
                        }
                    }
                }
                else if (!lookupFailed)
                {
                    deadSessionIds.Add(sessionId);
                }
            }

            if (deadSessionIds.Count > 0)
            {
                await RemoveFromEmailIndexAsync(normalizedEmail, deadSessionIds, CancellationToken.None);
            }

            logger.SessionsTerminatedForEmail(terminatedCount, email, LogRedaction.FingerprintEmail(email));
            if (failedCount > 0)
            {
                throw new SessionTerminationFailedException(failedCount);
            }

            return new SessionsTerminationResult(terminatedCount, revocationFailures, revoked);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not SessionTerminationFailedException)
        {
            logger.TerminateSessionsByEmailError(email, LogRedaction.FingerprintEmail(email), ex);
            throw new SessionTerminationFailedException(0, ex);
        }
    }

    /// <inheritdoc/>
    public async Task<SessionsTerminationResult> TerminateSessionsBySubjectAsync(string subject, bool revokeTokens = true, CancellationToken cancellationToken = default, string reason = "unspecified")
    {
        if (string.IsNullOrEmpty(subject))
        {
            logger.SubjectInputInvalid();
            return default;
        }

        try
        {
            var sessionIds = await GetSubjectIndexAsync(subject, cancellationToken);
            if (sessionIds.Count == 0)
            {
                return default;
            }

            var terminatedCount = 0;
            var failedCount = 0;
            var revocationFailures = 0;
            var revoked = 0;
            var deadSessionIds = new List<string>();
            foreach (var sessionId in sessionIds.ToArray())
            {
                // TerminateSessionAsync returns true even for already-dead ids (best-effort
                // semantics), and only prunes the indexes when metadata is still present. So:
                // count a termination only when the session was live, and collect ids whose
                // metadata is definitively gone for pruning - otherwise the subject index
                // accumulates dead ids forever and this count inflates on every call. A failed
                // metadata lookup is "unknown" and must neither count nor prune.
                var (metadata, lookupFailed) = await GetSessionMetadataAsync(sessionId, CancellationToken.None);
                var result = await TerminateSessionAsync(sessionId, revokeTokens, CancellationToken.None, reason);
                if (!result.Terminated)
                {
                    failedCount++;
                }

                if (metadata is not null)
                {
                    if (result.Terminated)
                    {
                        terminatedCount++;
                        if (result.TokenRevocationFailed)
                        {
                            revocationFailures++;
                        }
                        else if (result.TokenRevocation == SessionTokenRevocation.Revoked)
                        {
                            revoked++;
                        }
                    }
                }
                else if (!lookupFailed)
                {
                    deadSessionIds.Add(sessionId);
                }
            }

            if (deadSessionIds.Count > 0)
            {
                await RemoveFromSubjectIndexAsync(subject, deadSessionIds, CancellationToken.None);
            }

            logger.SessionsTerminatedForSubject(terminatedCount, subject, LogRedaction.FingerprintSubject(subject));
            if (failedCount > 0)
            {
                throw new SessionTerminationFailedException(failedCount);
            }

            return new SessionsTerminationResult(terminatedCount, revocationFailures, revoked);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not SessionTerminationFailedException)
        {
            logger.TerminateSessionsBySubjectError(subject, LogRedaction.FingerprintSubject(subject), ex);
            throw new SessionTerminationFailedException(0, ex);
        }
    }

    /// <summary>
    /// Updates the last activity time for a session.
    /// Call this periodically or on significant user activity.
    /// </summary>
    public async Task TouchSessionAsync(string sessionId)
    {
        if (string.IsNullOrEmpty(sessionId))
            return;

        try
        {
            await UpdateRecordAsync(sessionId, Touch);
        }
        catch (Exception ex)
        {
            logger.TouchSessionFailed(LogRedaction.RedactSessionId(sessionId), ex);
        }
    }

    /// <summary>
    /// Stamps activity on the metadata record. With sliding cookie expiration the auth
    /// ticket's lifetime extends on activity, so the reported expiry slides with it.
    /// </summary>
    private void Touch(SessionInfo metadata)
    {
        var now = _timeProvider.GetUtcNow();
        metadata.LastActivity = now;
        if (config.Cookie.SlidingExpiration)
        {
            metadata.ExpiresAt = now + TicketLifetime;
        }
    }

    /// <summary>The cache key of the session record for <paramref name="sessionId"/>.</summary>
    private string SessionRecordKey(string sessionId) => $"{SessionMetadataPrefix}{sessionId}";

    private async Task RemoveAuthTicketAsync(string sessionId)
    {
        // Porta's store keys tickets by a per-sign-in id and resolves the session id itself; a
        // replacement store is addressed by the session id, as before.
        if (ticketStore is DistributedCacheTicketStore portaStore)
        {
            await portaStore.RemoveBySessionIdAsync(sessionId);
        }
        else if (ticketStore is not null)
        {
            await ticketStore.RemoveAsync(sessionId);
        }
    }

    private async Task RemoveFromIndexesAsync(string sessionId, SessionInfo? metadata, CancellationToken cancellationToken = default)
    {
        if (metadata?.Email is not null)
        {
            await RemoveFromEmailIndexAsync(metadata.Email, [sessionId], cancellationToken);
        }

        if (!string.IsNullOrEmpty(metadata?.UserId))
        {
            await RemoveFromSubjectIndexAsync(metadata.UserId, [sessionId], cancellationToken);
        }
    }

    /// <summary>
    /// Reads the session metadata record. <c>LookupFailed</c> distinguishes a transient
    /// read error from a genuine cache miss so that pruning decisions treat the former
    /// as "unknown" rather than "session gone".
    /// </summary>
    private async Task<(SessionInfo? Metadata, bool LookupFailed)> GetSessionMetadataAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        try
        {
            var metadataKey = $"{SessionMetadataPrefix}{sessionId}";
            var metadataJson = await cache.GetStringAsync(metadataKey, cancellationToken);

            if (string.IsNullOrEmpty(metadataJson))
                return (null, false);

            return (JsonSerializer.Deserialize<SessionInfo>(metadataJson), false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.GetSessionMetadataFailed(LogRedaction.RedactSessionId(sessionId), ex);
            return (null, true);
        }
    }

    /// <summary>
    /// Checks whether the server-side auth ticket for the session still exists.
    /// Returns <see langword="null"/> when the check itself failed (transient cache
    /// error): callers must treat that as "unknown", not "gone" - pruning an index
    /// entry on a transient error would permanently de-list a live session.
    /// </summary>
    private async Task<bool?> SessionExistsAsync(string sessionId)
    {
        // No ticket store → treat metadata existence as proof of liveness.
        // Returning false here would make GetSessionsByEmailAsync purge live sessions
        // in deployments without server-side ticket storage.
        if (ticketStore is null)
        {
            return true;
        }

        try
        {
            var ticket = ticketStore is DistributedCacheTicketStore portaStore
                ? await portaStore.RetrieveBySessionIdAsync(sessionId)
                : await ticketStore.RetrieveAsync(sessionId);
            return ticket is not null;
        }
        catch (Exception ex)
        {
            logger.SessionExistsCheckFailed(LogRedaction.RedactSessionId(sessionId), ex);
            return null;
        }
    }

    /// <summary>
    /// Reads the email index. Throws when it cannot be read, or holds something other than a
    /// list of session ids.
    /// </summary>
    private async Task<List<string>> GetEmailIndexAsync(string normalizedEmail, CancellationToken cancellationToken = default)
    {
        try
        {
            return await ReadSessionIndexAsync($"{EmailIndexPrefix}{normalizedEmail}", cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.GetEmailIndexFailed(normalizedEmail, LogRedaction.FingerprintEmail(normalizedEmail), ex);
            // Not "empty": a caller that writes the index back would erase every other session
            // of this user from it, and a terminate would report success having done nothing.
            throw;
        }
    }

    /// <summary>
    /// Reads a session index and slides its lifetime. An entry that is not a list of session ids
    /// throws <see cref="JsonException"/> and is not slid: nothing should keep it alive.
    /// </summary>
    private async Task<List<string>> ReadSessionIndexAsync(string indexKey, CancellationToken cancellationToken)
    {
        var indexJson = await cache.GetStringAsync(indexKey, cancellationToken);
        if (string.IsNullOrEmpty(indexJson))
        {
            return [];
        }

        var sessionIds = JsonSerializer.Deserialize<List<string>>(indexJson) ?? [];

        // Touch to refresh the sliding TTL so an actively-queried index doesn't expire.
        await cache.RefreshAsync(indexKey, cancellationToken);
        return sessionIds;
    }

    /// <summary>
    /// Drops ids whose session record is gone. Nothing else removes the id of a session that
    /// simply expired, and every new sign-in extends the index's lifetime - so for a user who
    /// keeps signing in the list would only ever grow, and each later sign-out would have to look
    /// up every dead entry. Called under the index lock, on the write that happens anyway. A
    /// lookup that fails is "unknown", not "gone", and keeps its id.
    /// </summary>
    private async Task<bool> PruneDeadSessionIdsAsync(List<string> sessionIds, string keep)
    {
        var removed = false;
        foreach (var id in sessionIds.ToArray())
        {
            if (string.Equals(id, keep, StringComparison.Ordinal))
            {
                continue;
            }

            var (metadata, lookupFailed) = await GetSessionMetadataAsync(id);
            if (metadata is null && !lookupFailed)
            {
                sessionIds.Remove(id);
                removed = true;
            }
        }

        return removed;
    }

    private async Task AddToEmailIndexAsync(string normalizedEmail, string sessionId)
    {
        try
        {
            var indexKey = $"{EmailIndexPrefix}{normalizedEmail}";
            await using var handle = await AcquireIndexLockAsync(EmailIndexLockPrefix + normalizedEmail);
            if (!handle.Acquired)
            {
                // Best-effort fallback: skip the atomic update rather than risk a lost-update
                // race. The session itself stays valid - it just won't be discoverable via the
                // email index - and this log line is the only record of that gap.
                logger.IndexLockTimedOut(indexKey);
                return;
            }

            var sessionIds = await GetEmailIndexAsync(normalizedEmail);
            var pruned = await PruneDeadSessionIdsAsync(sessionIds, sessionId);

            if (!sessionIds.Contains(sessionId))
            {
                sessionIds.Add(sessionId);
                pruned = true;
            }

            if (pruned)
            {
                await cache.SetStringAsync(indexKey, JsonSerializer.Serialize(sessionIds), SessionEntryOptions);
            }
        }
        catch (Exception ex)
        {
            logger.AddToEmailIndexError(normalizedEmail, LogRedaction.FingerprintEmail(normalizedEmail), ex);
            throw;
        }
    }

    /// <summary>Removes ids from the email index.</summary>
    /// <param name="normalizedEmail">The index.</param>
    /// <param name="sessionIdsToRemove">The ids to remove.</param>
    /// <param name="cancellationToken">The cancellation token.</param>
    private async Task RemoveFromEmailIndexAsync(string normalizedEmail, List<string> sessionIdsToRemove, CancellationToken cancellationToken = default)
    {
        try
        {
            var indexKey = $"{EmailIndexPrefix}{normalizedEmail}";
            await using var handle = await AcquireIndexLockAsync(EmailIndexLockPrefix + normalizedEmail);
            if (!handle.Acquired)
            {
                logger.IndexLockTimedOut(indexKey);
                return;
            }

            var sessionIds = await GetEmailIndexAsync(normalizedEmail, cancellationToken);

            foreach (var sessionId in sessionIdsToRemove)
            {
                sessionIds.Remove(sessionId);
            }

            if (sessionIds.Count > 0)
            {
                await cache.SetStringAsync(indexKey, JsonSerializer.Serialize(sessionIds), SessionEntryOptions, cancellationToken);
            }
            else
            {
                await cache.RemoveAsync(indexKey, cancellationToken);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.RemoveFromEmailIndexError(normalizedEmail, LogRedaction.FingerprintEmail(normalizedEmail), ex);
        }
    }

    /// <summary>Reads the subject index; see <see cref="GetEmailIndexAsync"/>.</summary>
    private async Task<List<string>> GetSubjectIndexAsync(string subject, CancellationToken cancellationToken = default)
    {
        try
        {
            return await ReadSessionIndexAsync($"{SubjectIndexPrefix}{subject}", cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.GetSubjectIndexFailed(subject, LogRedaction.FingerprintSubject(subject), ex);
            // Not "empty": see GetEmailIndexAsync.
            throw;
        }
    }

    private async Task AddToSubjectIndexAsync(string subject, string sessionId)
    {
        try
        {
            var indexKey = $"{SubjectIndexPrefix}{subject}";
            await using var handle = await AcquireIndexLockAsync(SubjectIndexLockPrefix + subject);
            if (!handle.Acquired)
            {
                logger.IndexLockTimedOut(indexKey);
                throw new InvalidOperationException(
                    $"Failed to acquire subject index lock for {subject} - session would be unrevokable.");
            }

            var sessionIds = await GetSubjectIndexAsync(subject);
            var pruned = await PruneDeadSessionIdsAsync(sessionIds, sessionId);

            if (!sessionIds.Contains(sessionId))
            {
                sessionIds.Add(sessionId);
                pruned = true;
            }

            if (pruned)
            {
                await cache.SetStringAsync(indexKey, JsonSerializer.Serialize(sessionIds), SessionEntryOptions);
            }
        }
        catch (Exception ex)
        {
            logger.AddToSubjectIndexError(subject, LogRedaction.FingerprintSubject(subject), ex);
            throw;
        }
    }

    /// <summary>Removes ids from the subject index; see <see cref="RemoveFromEmailIndexAsync"/>.</summary>
    private async Task RemoveFromSubjectIndexAsync(string subject, List<string> sessionIdsToRemove, CancellationToken cancellationToken = default)
    {
        try
        {
            var indexKey = $"{SubjectIndexPrefix}{subject}";
            await using var handle = await AcquireIndexLockAsync(SubjectIndexLockPrefix + subject);
            if (!handle.Acquired)
            {
                logger.IndexLockTimedOut(indexKey);
                return;
            }

            var sessionIds = await GetSubjectIndexAsync(subject, cancellationToken);

            foreach (var sessionId in sessionIdsToRemove)
            {
                sessionIds.Remove(sessionId);
            }

            if (sessionIds.Count > 0)
            {
                await cache.SetStringAsync(indexKey, JsonSerializer.Serialize(sessionIds), SessionEntryOptions, cancellationToken);
            }
            else
            {
                await cache.RemoveAsync(indexKey, cancellationToken);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.RemoveFromSubjectIndexError(subject, LogRedaction.FingerprintSubject(subject), ex);
        }
    }

    /// <summary>
    /// Acquires a serializing lock for index read-modify-write. When no
    /// <see cref="Tokens.IRefreshLock"/> is registered the lock is a no-op handle -
    /// callers tolerate that for single-replica deployments where there is no
    /// cross-replica race. Multi-replica deployments register the distributed
    /// implementation via <c>AddPortaAuthentication</c>.
    /// </summary>
    private Task<Tokens.RefreshLockHandle> AcquireIndexLockAsync(string lockKey)
    {
        if (indexLock is null)
        {
            // No distributed lock available - degrade to "always acquired" so single-replica
            // dev/test still works. Multi-replica HA setups must register IRefreshLock.
            return Task.FromResult(new Tokens.RefreshLockHandle(true));
        }
        return indexLock.AcquireAsync(lockKey, IndexLockTimeout);
    }

    /// <inheritdoc/>
    public string? ProtectRefreshToken(string? refreshToken)
    {
        if (string.IsNullOrEmpty(refreshToken) || _revocationProtector is null)
        {
            return null;
        }
        return _revocationProtector.Protect(refreshToken);
    }

    /// <summary>
    /// Revokes the session's refresh token at the IdP. Never throws for a failed revocation -
    /// the session is already gone locally - but says what happened, so the caller is not told
    /// "tokens revoked" for a token that is still valid.
    /// </summary>
    private async Task<SessionTokenRevocation> RevokeSessionTokensAsync(string sessionId, SessionInfo metadata, CancellationToken cancellationToken = default)
    {
        if (metadata.EncryptedRefreshToken is null)
        {
            logger.NoRefreshTokenStored(LogRedaction.RedactSessionId(sessionId));
            return SessionTokenRevocation.NothingToRevoke;
        }

        if (tokenRevocationService is null)
        {
            logger.TokenRevocationServiceNotConfigured(LogRedaction.RedactSessionId(sessionId));
            return SessionTokenRevocation.Failed;
        }

        if (_revocationProtector is null)
        {
            logger.RevocationProtectorNotConfigured(LogRedaction.RedactSessionId(sessionId));
            return SessionTokenRevocation.Failed;
        }

        try
        {
            string refreshToken;
            try
            {
                refreshToken = _revocationProtector.Unprotect(metadata.EncryptedRefreshToken);
            }
            catch (CryptographicException ex)
            {
                logger.RefreshTokenDecryptFailed(LogRedaction.RedactSessionId(sessionId), ex);
                return SessionTokenRevocation.Failed;
            }

            var revoked = await tokenRevocationService.RevokeTokenAsync(refreshToken, "refresh_token", cancellationToken);
            if (!revoked)
            {
                logger.RefreshTokenRevocationReturnedFalse(LogRedaction.RedactSessionId(sessionId));
                return SessionTokenRevocation.Failed;
            }

            return SessionTokenRevocation.Revoked;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.TokenRevocationFailed(LogRedaction.RedactSessionId(sessionId), ex);
            return SessionTokenRevocation.Failed;
        }
    }
}

/// <summary>
/// High-performance logging for SessionManagementService.
/// </summary>
internal static partial class SessionManagementServiceLogging
{
    [LoggerMessage(EventId = 13800, Level = LogLevel.Warning,
        Message = "Email input is null or empty")]
    public static partial void EmailInputInvalid(this ILogger logger);

    [LoggerMessage(EventId = 13801, Level = LogLevel.Warning,
        Message = "SessionId input is null or empty")]
    public static partial void SessionIdInputInvalid(this ILogger logger);

    [LoggerMessage(EventId = 13802, Level = LogLevel.Information,
        Message = "Session terminated for {SubjectHash} ({EmailHash}), sessionId: {SessionIdHash}, tokenRevocation: {TokenRevocation}")]
    public static partial void SessionTerminated(this ILogger logger, string subjectHash, string emailHash, string sessionIdHash, SessionTokenRevocation tokenRevocation);

    [LoggerMessage(EventId = 13803, Level = LogLevel.Information,
        Message = "Terminated {Count} sessions for email: {Email} ({EmailHash})")]
    public static partial void SessionsTerminatedForEmail(this ILogger logger, int count, string email, string emailHash);

    [LoggerMessage(EventId = 13804, Level = LogLevel.Error,
        Message = "Failed to register session {SessionIdHash}")]
    public static partial void RegisterSessionError(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 13805, Level = LogLevel.Warning,
        Message = "Token revocation failed for session: {SessionIdHash}")]
    public static partial void TokenRevocationFailed(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 13806, Level = LogLevel.Debug,
        Message = "Session registered: {SessionIdHash} for subject: {UserId} ({SubjectHash})")]
    public static partial void SessionRegistered(this ILogger logger, string sessionIdHash, string userId, string subjectHash);

    [LoggerMessage(EventId = 13807, Level = LogLevel.Error,
        Message = "Failed to retrieve sessions for email {Email} ({EmailHash})")]
    public static partial void GetSessionsByEmailError(this ILogger logger, string email, string emailHash, Exception ex);

    [LoggerMessage(EventId = 13831, Level = LogLevel.Warning,
        Message = "Session {SessionIdHash}: ticket removed, but the session record could not be read. " +
                  "Index entries and the refresh token at the IdP are left for a retry")]
    public static partial void SessionTerminationIncomplete(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 13832, Level = LogLevel.Error,
        Message = "The records of {Count} sessions of {Email} ({EmailHash}) could not be read; not listing the rest as if it were complete")]
    public static partial void SessionListingIncomplete(this ILogger logger, int count, string email, string emailHash);

    [LoggerMessage(EventId = 13808, Level = LogLevel.Error,
        Message = "Failed to terminate session {SessionIdHash}")]
    public static partial void TerminateSessionError(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 13809, Level = LogLevel.Error,
        Message = "Failed to terminate sessions for email {Email} ({EmailHash})")]
    public static partial void TerminateSessionsByEmailError(this ILogger logger, string email, string emailHash, Exception ex);

    [LoggerMessage(EventId = 13810, Level = LogLevel.Error,
        Message = "Failed to add to email index for {NormalizedEmail} ({EmailHash})")]
    public static partial void AddToEmailIndexError(this ILogger logger, string normalizedEmail, string emailHash, Exception ex);

    [LoggerMessage(EventId = 13811, Level = LogLevel.Error,
        Message = "Failed to remove from email index for {NormalizedEmail} ({EmailHash})")]
    public static partial void RemoveFromEmailIndexError(this ILogger logger, string normalizedEmail, string emailHash, Exception ex);

    [LoggerMessage(EventId = 13812, Level = LogLevel.Warning,
        Message = "Failed to update refresh token on session metadata for {SessionIdHash}")]
    public static partial void UpdateRefreshTokenError(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 13813, Level = LogLevel.Warning,
        Message = "Skipping IdP-side revocation for {SessionIdHash}: ITokenRevocationService is not registered")]
    public static partial void TokenRevocationServiceNotConfigured(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 13814, Level = LogLevel.Warning,
        Message = "Skipping IdP-side revocation for {SessionIdHash}: IDataProtectionProvider is not registered")]
    public static partial void RevocationProtectorNotConfigured(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 13815, Level = LogLevel.Debug,
        Message = "Skipping IdP-side revocation for {SessionIdHash}: no encrypted refresh token on metadata")]
    public static partial void NoRefreshTokenStored(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 13816, Level = LogLevel.Warning,
        Message = "Failed to decrypt refresh token for session {SessionIdHash} (data protection key rotation?)")]
    public static partial void RefreshTokenDecryptFailed(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 13817, Level = LogLevel.Warning,
        Message = "IdP returned non-success for refresh token revocation; session {SessionIdHash}")]
    public static partial void RefreshTokenRevocationReturnedFalse(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 13818, Level = LogLevel.Debug,
        Message = "Failed to stamp activity for session {SessionIdHash}")]
    public static partial void TouchSessionFailed(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 13819, Level = LogLevel.Debug,
        Message = "Failed to read session metadata for {SessionIdHash} (cache miss or deserialization error)")]
    public static partial void GetSessionMetadataFailed(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 13820, Level = LogLevel.Debug,
        Message = "SessionExists check failed for {SessionIdHash}")]
    public static partial void SessionExistsCheckFailed(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 13821, Level = LogLevel.Debug,
        Message = "Failed to read email index for {NormalizedEmail} ({EmailHash})")]
    public static partial void GetEmailIndexFailed(this ILogger logger, string normalizedEmail, string emailHash, Exception ex);

    [LoggerMessage(EventId = 13822, Level = LogLevel.Warning,
        Message = "Subject input is null or empty")]
    public static partial void SubjectInputInvalid(this ILogger logger);

    [LoggerMessage(EventId = 13823, Level = LogLevel.Information,
        Message = "Terminated {Count} sessions for subject: {Subject} ({SubjectHash})")]
    public static partial void SessionsTerminatedForSubject(this ILogger logger, int count, string subject, string subjectHash);

    [LoggerMessage(EventId = 13824, Level = LogLevel.Error,
        Message = "Failed to terminate sessions for subject {Subject} ({SubjectHash})")]
    public static partial void TerminateSessionsBySubjectError(this ILogger logger, string subject, string subjectHash, Exception ex);

    [LoggerMessage(EventId = 13825, Level = LogLevel.Debug,
        Message = "Failed to read subject index for {Subject} ({SubjectHash})")]
    public static partial void GetSubjectIndexFailed(this ILogger logger, string subject, string subjectHash, Exception ex);

    [LoggerMessage(EventId = 13826, Level = LogLevel.Error,
        Message = "Failed to add to subject index for {Subject} ({SubjectHash})")]
    public static partial void AddToSubjectIndexError(this ILogger logger, string subject, string subjectHash, Exception ex);

    [LoggerMessage(EventId = 13827, Level = LogLevel.Error,
        Message = "Failed to remove from subject index for {Subject} ({SubjectHash})")]
    public static partial void RemoveFromSubjectIndexError(this ILogger logger, string subject, string subjectHash, Exception ex);

    [LoggerMessage(EventId = 13828, Level = LogLevel.Warning,
        Message = "Distributed index lock timed out for {IndexKey}; skipping atomic update - under heavy contention an admin revocation may miss this session")]
    public static partial void IndexLockTimedOut(this ILogger logger, string indexKey);

    [LoggerMessage(EventId = 13829, Level = LogLevel.Warning,
        Message = "Email index update failed for session {SessionIdHash}; session remains revocable via subject (sub) index")]
    public static partial void RegisterSessionEmailIndexFailed(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 13830, Level = LogLevel.Debug,
        Message = "Best-effort session metadata rollback cleanup failed ({ExceptionType}); original registration error is rethrown")]
    public static partial void SessionMetadataRollbackCleanupFailed(this ILogger logger, string exceptionType);




}
