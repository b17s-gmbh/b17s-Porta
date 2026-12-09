using System.Security.Cryptography;
using System.Text.Json;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Auth.Sessions;

/// <summary>
/// Server-side <see cref="ITicketStore"/> backed by <see cref="IDistributedCache"/>.
///
/// Used as the SessionStore for the cookie auth handler so that the auth cookie
/// only carries an opaque ticket id, not the access/refresh/id tokens themselves.
/// Tickets are protected at rest via <see cref="IDataProtector"/>.
/// </summary>
/// <remarks>
/// <para>
/// Two ids are involved. The <b>ticket key</b> is what the cookie carries: random, created by
/// <see cref="StoreAsync"/> for every sign-in and never reused. The <b>session id</b> is what
/// <see cref="ISessionManagementService"/> and back-channel logout address a session by -
/// usually the IdP's <c>sid</c>, which the IdP hands out again for every sign-in within one
/// SSO session. A pointer entry maps the session id to the ticket key of its latest sign-in.
/// </para>
/// <para>
/// The two must not be the same value: a cookie that named the session id would name every
/// later sign-in of that SSO session too, so a cookie copied before a logout would be valid
/// again as soon as the user signed back in.
/// </para>
/// <para>
/// Every ticket is encrypted for the key it is stored under, so a blob copied to another key
/// does not decrypt there.
/// </para>
/// </remarks>
public sealed class DistributedCacheTicketStore(
    IDistributedCache cache,
    IDataProtectionProvider dataProtectionProvider,
    IOptions<TicketStoreOptions> options,
    ILogger<DistributedCacheTicketStore> logger) : ITicketStore
{
    /// <summary>
    /// AuthenticationProperties.Items key under which the BFF-assigned sessionId is
    /// stashed by <c>OnTokenValidated</c>. It addresses the
    /// <see cref="ISessionManagementService"/> metadata, and - through the pointer this store
    /// keeps - the ticket, so admin and back-channel logout can remove both with the same id.
    /// </summary>
    internal const string SessionIdPropertyKey = ".porta.session_id";

    /// <summary>
    /// AuthenticationProperties.Items key holding the key the ticket is stored under, written on
    /// every ticket write. Lets code that holds a ticket read its current version back.
    /// </summary>
    internal const string TicketKeyPropertyKey = ".porta.ticket_key";

    /// <summary>
    /// The key a ticket is stored under, or <see langword="null"/>. A ticket that does not name
    /// one was not written by this store; a replacement store is addressed by the session id.
    /// </summary>
    internal static string? GetTicketKey(AuthenticationProperties? properties)
    {
        if (properties is null)
        {
            return null;
        }

        return properties.Items.TryGetValue(TicketKeyPropertyKey, out var key) && !string.IsNullOrEmpty(key)
            ? key
            : GetSessionId(properties);
    }

    /// <summary>Reads the session id from a ticket's properties, or <see langword="null"/>.</summary>
    internal static string? GetSessionId(AuthenticationProperties? properties)
    {
        if (properties is null)
        {
            return null;
        }

        return properties.Items.TryGetValue(SessionIdPropertyKey, out var id) && !string.IsNullOrEmpty(id)
            ? id
            : null;
    }

    /// <summary>
    /// Identifies one sign-in. Stamped by <c>OnTokenValidated</c> and carried unchanged through
    /// every renewal and token refresh of that sign-in's ticket; a new sign-in gets a new value
    /// even when the IdP hands out the same <c>sid</c> again.
    /// </summary>
    internal const string LoginIdPropertyKey = ".porta.login_id";

    /// <summary>
    /// AuthenticationProperties.Items key counting the token refreshes of one sign-in. Advanced
    /// (<see cref="AdvanceTokenGeneration"/>) by every token refresh before it writes the ticket;
    /// a write that carries a lower count than the stored ticket is a copy taken before a refresh.
    /// </summary>
    internal const string TokenGenerationPropertyKey = ".porta.token_generation";

    /// <summary>Marks the tokens on <paramref name="properties"/> as newer than every copy taken before.</summary>
    internal static void AdvanceTokenGeneration(AuthenticationProperties properties) =>
        properties.Items[TokenGenerationPropertyKey] =
            (TokenGeneration(properties) + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static long TokenGeneration(AuthenticationProperties properties) =>
        properties.Items.TryGetValue(TokenGenerationPropertyKey, out var value)
        && long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var generation)
            ? generation
            : 0;

    private readonly TicketStoreOptions _options = options.Value;
    private readonly IDataProtector _protector = dataProtectionProvider.CreateProtector(options.Value.DataProtectorPurpose);

    // The ticket key is part of the purpose, which makes it part of what the ciphertext is
    // authenticated against: a blob only decrypts under the key it was written for.
    private IDataProtector ProtectorFor(string key) => _protector.CreateProtector(key);

    /// <summary>The ticket's login id (<see cref="LoginIdPropertyKey"/>); empty when it names no sign-in.</summary>
    internal static string LoginId(AuthenticationProperties properties) =>
        properties.Items.TryGetValue(LoginIdPropertyKey, out var id) ? id ?? string.Empty : string.Empty;

    // Never empty, so a stored marker is distinguishable from "no entry" on every cache backend.
    private static string RevocationMarker(AuthenticationProperties properties) => "login:" + LoginId(properties);

    private string RevokedKey(string id) => SessionCacheKeys.RevokedTicketPrefix(_options.KeyNamespace) + id;

    private string SessionTicketKey(string sessionId) =>
        SessionCacheKeys.SessionTicketPrefix(_options.KeyNamespace) + sessionId;

    private string BuildKey(string id) => _options.CacheKeyPrefix + id;

    /// <inheritdoc/>
    public async Task<string> StoreAsync(AuthenticationTicket ticket)
    {
        ArgumentNullException.ThrowIfNull(ticket);

        // A fresh key for every sign-in; see the remarks on this class.
        var key = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));

        // An earlier sign-in of the same session (same IdP sid) is replaced: its ticket would
        // otherwise stay valid for whoever still holds its cookie.
        if (GetSessionId(ticket.Properties) is { } sessionId
            && await cache.GetStringAsync(SessionTicketKey(sessionId)) is { Length: > 0 } previous)
        {
            await RemoveCoreAsync(previous);
        }

        await WriteAsync(key, ticket, newSignIn: true);
        return key;
    }

    /// <inheritdoc/>
    public Task RenewAsync(string key, AuthenticationTicket ticket) => WriteAsync(key, ticket, newSignIn: false);

    private async Task WriteAsync(string key, AuthenticationTicket ticket, bool newSignIn)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        ArgumentNullException.ThrowIfNull(ticket);

        // A ticket that was removed (logout, admin or back-channel termination) must not come
        // back through a request that authenticated before the removal and writes it again
        // afterwards - the cookie handler's sliding renewal does exactly that. RemoveAsync leaves
        // a marker naming the sign-in it removed; a write for that same sign-in is dropped.
        var removedLogin = await ReadRevocationMarkerAsync(key);
        if (removedLogin is not null && string.Equals(removedLogin, RevocationMarker(ticket.Properties), StringComparison.Ordinal))
        {
            logger.TicketWriteSkippedRevoked(LogRedaction.RedactSessionId(key));
            return;
        }

        var stored = await RetrieveAsync(key);

        // A key belongs to one sign-in. The cookie handler writes a sign-in under the key of the
        // cookie the request arrived with whenever it authenticated that cookie, and that cookie
        // may have been planted: whoever holds a copy of it would hold the new session. The
        // sign-in callback removes that cookie's ticket first, so the handler normally comes
        // through StoreAsync; this is what stands when it does not. Tickets that name no sign-in
        // did not come from the OIDC handler and are left to the application.
        var login = LoginId(ticket.Properties);
        if (login.Length > 0
            && ((stored is not null && !string.Equals(LoginId(stored.Properties), login, StringComparison.Ordinal))
                || (stored is null && removedLogin is not null)))
        {
            logger.TicketWriteRefusedOtherSignIn(LogRedaction.RedactSessionId(key));
            throw new InvalidOperationException(
                "Porta: refusing to store a sign-in under the ticket key of another sign-in. " +
                "The request authenticated its existing auth cookie before the sign-in completed, " +
                "so the cookie handler reused that cookie's key; a new sign-in must get a key of its own.");
        }

        if (removedLogin is not null)
        {
            // Left by a ticket this write replaces: one of them names no sign-in.
            await cache.RemoveAsync(RevokedKey(key));
        }

        // The cookie handler's sliding renewal writes back the ticket as the request read it
        // when it arrived. If the tokens were refreshed in the meantime that copy carries the
        // tokens from before the refresh, and writing it would put a refresh token back that the
        // IdP has already replaced. The stored tokens and principal are kept.
        if (stored is not null
            && string.Equals(LoginId(stored.Properties), login, StringComparison.Ordinal)
            && TokenGeneration(ticket.Properties) < TokenGeneration(stored.Properties))
        {
            ticket.Properties.StoreTokens(stored.Properties.GetTokens());
            ticket.Properties.Items[TokenGenerationPropertyKey] =
                TokenGeneration(stored.Properties).ToString(System.Globalization.CultureInfo.InvariantCulture);
            ticket = new AuthenticationTicket(stored.Principal, ticket.Properties, ticket.AuthenticationScheme);
            logger.TicketRenewalKeptStoredTokens(LogRedaction.RedactSessionId(key));
        }

        ticket.Properties.Items[TicketKeyPropertyKey] = key;

        var cacheOptions = new DistributedCacheEntryOptions();
        if (ticket.Properties.ExpiresUtc is { } expiresUtc)
        {
            cacheOptions.AbsoluteExpiration = expiresUtc;
        }
        else
        {
            cacheOptions.SlidingExpiration = _options.DefaultSlidingExpiration;
        }

        var protectedBytes = ProtectorFor(key).Protect(TicketSerializer.Default.Serialize(ticket));
        await cache.SetAsync(BuildKey(key), protectedBytes, cacheOptions);

        var sessionId = GetSessionId(ticket.Properties);

        // A ticket that names no sign-in may be replaced by one of another session.
        if (stored is not null
            && GetSessionId(stored.Properties) is { } previousSessionId
            && !string.Equals(previousSessionId, sessionId, StringComparison.Ordinal))
        {
            await RemoveSessionPointerAsync(previousSessionId, key);
        }

        if (sessionId is not null)
        {
            await KeepSessionPointerAsync(sessionId, key, ticket, newSignIn);
            await RefreshRevocationEntriesAsync(sessionId);
        }

        logger.TicketRenewed(LogRedaction.RedactSessionId(key));
    }

    // Covers the difference between this replica's clock, which sets the ticket's expiry, and the
    // cache's, which ages the pointer.
    private static readonly TimeSpan SessionPointerLifetimeMargin = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Lifetime of the session pointer. It slides, and its window is the ticket's full lifetime,
    /// so it never expires before the ticket it names.
    /// </summary>
    private DistributedCacheEntryOptions SessionPointerEntryOptions(AuthenticationTicket ticket)
    {
        var window = _options.DefaultSlidingExpiration;
        if (ticket.Properties.ExpiresUtc is { } expiresUtc)
        {
            var remaining = expiresUtc - DateTimeOffset.UtcNow;
            var full = ticket.Properties.IssuedUtc is { } issuedUtc ? expiresUtc - issuedUtc : remaining;
            window = full > remaining ? full : remaining;
        }

        return new DistributedCacheEntryOptions
        {
            SlidingExpiration = (window > TimeSpan.Zero ? window : TimeSpan.Zero) + SessionPointerLifetimeMargin,
        };
    }

    /// <summary>
    /// Points the session at the ticket just written. A new sign-in takes the pointer; any other
    /// write slides it where it names this ticket, and takes it over only where it names nothing
    /// that is still stored - never from the ticket of a newer sign-in.
    /// </summary>
    private async Task KeepSessionPointerAsync(string sessionId, string key, AuthenticationTicket ticket, bool newSignIn)
    {
        var pointerKey = SessionTicketKey(sessionId);
        if (!newSignIn)
        {
            var current = await cache.GetStringAsync(pointerKey);
            if (string.Equals(current, key, StringComparison.Ordinal))
            {
                await cache.RefreshAsync(pointerKey);
                return;
            }

            if (!string.IsNullOrEmpty(current) && await RetrieveAsync(current) is not null)
            {
                return;
            }
        }

        await cache.SetStringAsync(pointerKey, key, SessionPointerEntryOptions(ticket));
    }

    /// <summary>Removes the session's pointer, unless it no longer names <paramref name="ticketKey"/>.</summary>
    private async Task RemoveSessionPointerAsync(string sessionId, string ticketKey)
    {
        var pointerKey = SessionTicketKey(sessionId);
        if (string.Equals(await cache.GetStringAsync(pointerKey), ticketKey, StringComparison.Ordinal))
        {
            await cache.RemoveAsync(pointerKey);
        }
    }

    /// <summary>The ticket of the session's latest sign-in, or <see langword="null"/>.</summary>
    internal async Task<AuthenticationTicket?> RetrieveBySessionIdAsync(string sessionId)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);

        var key = await cache.GetStringAsync(SessionTicketKey(sessionId));
        return string.IsNullOrEmpty(key) ? null : await RetrieveAsync(key);
    }

    /// <summary>
    /// Removes the ticket that belongs to the session. Throws when the pointer cannot be read:
    /// the caller must not report a session as terminated whose ticket could not be found.
    /// </summary>
    internal async Task RemoveBySessionIdAsync(string sessionId)
    {
        ArgumentException.ThrowIfNullOrEmpty(sessionId);

        var pointerKey = SessionTicketKey(sessionId);
        var key = await cache.GetStringAsync(pointerKey);
        if (string.IsNullOrEmpty(key))
        {
            return;
        }

        await RemoveCoreAsync(key);
        await cache.RemoveAsync(pointerKey);
    }

    /// <summary>
    /// Slides the TTLs of the session metadata record and the subject/email
    /// revocation indexes alongside every ticket write. The cookie handler's
    /// sliding renewal only calls <see cref="RenewAsync"/>; nothing else touches
    /// those entries during normal request activity, so without this an active
    /// session outlives its revocation bookkeeping - and a back-channel logout
    /// carrying only <c>sub</c>, or an admin terminate-by-email, silently
    /// terminates nothing, and IdP-side refresh-token revocation is skipped.
    /// Their sliding window is at least the ticket lifetime
    /// (<see cref="SessionManagementService.GetSessionEntryTtl"/>), so refreshing
    /// here keeps them alive for as long as the ticket itself can live.
    /// Failures are swallowed: a cache hiccup must not fail sign-in or renewal,
    /// and the next renewal retries.
    /// </summary>
    private async Task RefreshRevocationEntriesAsync(string sessionId)
    {
        try
        {
            var ns = _options.KeyNamespace;
            var metadataKey = SessionCacheKeys.SessionMetadata(ns, sessionId);
            var json = await cache.GetStringAsync(metadataKey);
            if (string.IsNullOrEmpty(json))
            {
                // No metadata registered for this ticket (e.g. session management not in use).
                return;
            }

            var metadata = JsonSerializer.Deserialize<SessionInfo>(json);
            if (metadata is null)
            {
                return;
            }

            await cache.RefreshAsync(metadataKey);

            if (!string.IsNullOrEmpty(metadata.UserId))
            {
                await cache.RefreshAsync(SessionCacheKeys.SubjectIndex(ns, metadata.UserId));
            }

            // Email is stored normalized (lowercase) on the metadata, matching the index key.
            if (!string.IsNullOrEmpty(metadata.Email))
            {
                await cache.RefreshAsync(SessionCacheKeys.EmailIndex(ns, metadata.Email));
            }
        }
        catch (Exception ex)
        {
            logger.RevocationEntryRefreshFailed(LogRedaction.RedactSessionId(sessionId), ex);
        }
    }

    /// <inheritdoc/>
    public async Task<AuthenticationTicket?> RetrieveAsync(string key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return null;
        }

        var protectedBytes = await cache.GetAsync(BuildKey(key));
        if (protectedBytes is null || protectedBytes.Length == 0)
        {
            return null;
        }

        byte[] serialized;
        try
        {
            serialized = ProtectorFor(key).Unprotect(protectedBytes);
        }
        catch (CryptographicException ex)
        {
            logger.TicketDecryptFailed(LogRedaction.RedactSessionId(key), ex);
            return null;
        }

        try
        {
            return TicketSerializer.Default.Deserialize(serialized);
        }
        catch (Exception ex)
        {
            logger.TicketDeserializeFailed(LogRedaction.RedactSessionId(key), ex);
            return null;
        }
    }

    /// <inheritdoc/>
    public Task RemoveAsync(string key) => RemoveCoreAsync(key);

    private async Task RemoveCoreAsync(string key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return;
        }

        var removed = await MarkRevokedAsync(key);
        await cache.RemoveAsync(BuildKey(key));

        if (removed is not null && GetSessionId(removed.Properties) is { } sessionId)
        {
            await RemoveSessionPointerAsync(sessionId, key);
        }

        logger.TicketRemoved(LogRedaction.RedactSessionId(key));
    }

    /// <summary>
    /// Leaves the marker that <see cref="RenewAsync"/> checks, for as long as the removed ticket
    /// could still have been written back. Best effort: failing to write it must not keep the
    /// ticket from being removed. Returns the ticket that is about to be removed, if it could
    /// be read.
    /// </summary>
    private async Task<AuthenticationTicket?> MarkRevokedAsync(string key)
    {
        AuthenticationTicket? existing = null;
        try
        {
            existing = await RetrieveAsync(key);

            // Nothing stored: no request can be holding a ticket to write back. A ticket that
            // names no sign-in gets no marker either: it would match every other ticket of that
            // kind written under this key later.
            if (existing is null || LoginId(existing.Properties).Length == 0)
            {
                return existing;
            }

            var lifetime = existing.Properties.ExpiresUtc is { } expiresUtc
                ? expiresUtc - DateTimeOffset.UtcNow
                : _options.DefaultSlidingExpiration;
            if (lifetime <= TimeSpan.Zero)
            {
                return existing;
            }

            await cache.SetStringAsync(
                RevokedKey(key),
                RevocationMarker(existing.Properties),
                new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = lifetime });
        }
        catch (Exception ex)
        {
            logger.RevocationMarkerFailed(LogRedaction.RedactSessionId(key), ex);
        }

        return existing;
    }

    /// <summary>The sign-in a removal recorded under the key, or <see langword="null"/>.</summary>
    private async Task<string?> ReadRevocationMarkerAsync(string key)
    {
        try
        {
            var marker = await cache.GetStringAsync(RevokedKey(key));
            return string.IsNullOrEmpty(marker) ? null : marker;
        }
        catch (Exception ex)
        {
            // Without the marker the write proceeds, as it did before the marker existed.
            logger.RevocationMarkerFailed(LogRedaction.RedactSessionId(key), ex);
            return null;
        }
    }
}

internal static partial class DistributedCacheTicketStoreLogging
{
    [LoggerMessage(EventId = 14300, Level = LogLevel.Debug,
        Message = "Auth ticket renewed: {SessionIdHash}")]
    public static partial void TicketRenewed(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 14301, Level = LogLevel.Debug,
        Message = "Auth ticket removed: {SessionIdHash}")]
    public static partial void TicketRemoved(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 14305, Level = LogLevel.Information,
        Message = "Auth ticket {SessionIdHash} was removed while a request was still using it; not writing it back")]
    public static partial void TicketWriteSkippedRevoked(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 14308, Level = LogLevel.Error,
        Message = "Refused to store a sign-in under auth ticket key {SessionIdHash}, which belongs to another sign-in")]
    public static partial void TicketWriteRefusedOtherSignIn(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 14307, Level = LogLevel.Debug,
        Message = "Auth ticket {SessionIdHash} was renewed from a copy older than the stored tokens; kept the stored tokens")]
    public static partial void TicketRenewalKeptStoredTokens(this ILogger logger, string sessionIdHash);

    [LoggerMessage(EventId = 14306, Level = LogLevel.Warning,
        Message = "Could not read or write the removal marker for auth ticket {SessionIdHash}; " +
                  "a request already in flight may write the ticket back")]
    public static partial void RevocationMarkerFailed(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 14302, Level = LogLevel.Warning,
        Message = "Failed to decrypt auth ticket {SessionIdHash} (data protection key rotation?)")]
    public static partial void TicketDecryptFailed(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 14303, Level = LogLevel.Error,
        Message = "Failed to deserialize auth ticket {SessionIdHash} after successful decryption")]
    public static partial void TicketDeserializeFailed(this ILogger logger, string sessionIdHash, Exception ex);

    [LoggerMessage(EventId = 14304, Level = LogLevel.Warning,
        Message = "Failed to refresh revocation index TTLs for session {SessionIdHash}; if the entries " +
                  "expire before the next ticket renewal, sub/email-based revocation will miss this session")]
    public static partial void RevocationEntryRefreshFailed(this ILogger logger, string sessionIdHash, Exception ex);
}
