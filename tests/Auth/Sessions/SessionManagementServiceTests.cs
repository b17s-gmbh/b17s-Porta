using System.Security.Claims;
using System.Text.Json;

using b17s.Porta.Auth.Sessions;
using b17s.Porta.Auth.Tokens;
using b17s.Porta.Configuration;
using b17s.Porta.Telemetry;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Auth.Sessions;

public class SessionManagementServiceTests
{
    private const string MetadataPrefix = "porta:session_meta:";

    [Fact]
    public async Task RegisterSessionAsync_WithEncryptedRefreshToken_PersistsItOnMetadata()
    {
        var (svc, cache) = CreateService();

        await svc.RegisterSessionAsync(
            sessionId: "sid-1",
            userId: "user-1",
            email: "user@example.com",
            ipAddress: "1.2.3.4",
            userAgent: "test",
            encryptedRefreshToken: "ENCRYPTED-RT");

        var stored = await cache.GetStringAsync(MetadataPrefix + "sid-1", TestContext.Current.CancellationToken);
        Assert.NotNull(stored);
        var roundTripped = JsonSerializer.Deserialize<SessionInfo>(stored!);
        Assert.NotNull(roundTripped);
        Assert.Equal("ENCRYPTED-RT", roundTripped!.EncryptedRefreshToken);
        Assert.Equal("user-1", roundTripped.UserId);
        Assert.Equal("user@example.com", roundTripped.Email);
    }

    [Fact]
    public async Task RegisterSessionAsync_WithoutToken_LeavesEncryptedRefreshTokenNull()
    {
        var (svc, cache) = CreateService();

        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        var stored = await cache.GetStringAsync(MetadataPrefix + "sid-1", TestContext.Current.CancellationToken);
        var roundTripped = JsonSerializer.Deserialize<SessionInfo>(stored!);
        Assert.Null(roundTripped!.EncryptedRefreshToken);
    }

    [Fact]
    public async Task UpdateRefreshTokenAsync_PatchesExistingMetadata()
    {
        var (svc, cache) = CreateService();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com", encryptedRefreshToken: "OLD-RT");

        await svc.UpdateRefreshTokenAsync("sid-1", "NEW-RT");

        var stored = await cache.GetStringAsync(MetadataPrefix + "sid-1", TestContext.Current.CancellationToken);
        var roundTripped = JsonSerializer.Deserialize<SessionInfo>(stored!);
        Assert.Equal("NEW-RT", roundTripped!.EncryptedRefreshToken);
    }

    [Fact]
    public async Task UpdateRefreshTokenAsync_ClearsToken_WhenPassedNull()
    {
        var (svc, cache) = CreateService();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com", encryptedRefreshToken: "OLD-RT");

        await svc.UpdateRefreshTokenAsync("sid-1", null);

        var stored = await cache.GetStringAsync(MetadataPrefix + "sid-1", TestContext.Current.CancellationToken);
        var roundTripped = JsonSerializer.Deserialize<SessionInfo>(stored!);
        Assert.Null(roundTripped!.EncryptedRefreshToken);
    }

    [Fact]
    public async Task UpdateRefreshTokenAsync_NoExistingMetadata_NoOps()
    {
        var (svc, cache) = CreateService();

        await svc.UpdateRefreshTokenAsync("missing-sid", "RT");

        // No write should have happened.
        var stored = await cache.GetStringAsync(MetadataPrefix + "missing-sid", TestContext.Current.CancellationToken);
        Assert.Null(stored);
    }

    [Fact]
    public async Task UpdateRefreshTokenAsync_EmptySessionId_NoOps()
    {
        var (svc, _) = CreateService();
        // Should not throw.
        await svc.UpdateRefreshTokenAsync(string.Empty, "RT");
    }

    [Fact]
    public async Task TerminateSessionAsync_RevokeTokensTrue_DecryptsAndCallsRevocation()
    {
        var (svc, cache, revocation) = CreateServiceWithRevocation();
        var encrypted = svc.ProtectRefreshToken("real-refresh-token");
        Assert.NotNull(encrypted);
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com", encryptedRefreshToken: encrypted);

        var result = await svc.TerminateSessionAsync("sid-1", revokeTokens: true, TestContext.Current.CancellationToken);

        Assert.True(result.Terminated);
        Assert.Equal(SessionTokenRevocation.Revoked, result.TokenRevocation);
        Assert.Equal(1, revocation.Calls);
        Assert.Equal("real-refresh-token", revocation.LastToken);
        Assert.Equal("refresh_token", revocation.LastHint);
    }

    // -- What became of the refresh token -------------------------------------------------------

    [Fact]
    public async Task TerminateSessionAsync_IdpRefusesTheRevocation_SessionIsGone_AndTheResultSaysTheTokenIsNot()
    {
        // The reason to terminate with revokeTokens is often that the tokens leaked. "Success"
        // for a token that is still valid at the IdP is the one answer the caller must not get.
        var (svc, _, revocation) = CreateServiceWithRevocation();
        revocation.ReturnValue = false;
        await svc.RegisterSessionAsync(
            "sid-1", userId: "user-1", email: "user@example.com", encryptedRefreshToken: svc.ProtectRefreshToken("rt"));

        var result = await svc.TerminateSessionAsync("sid-1", revokeTokens: true, TestContext.Current.CancellationToken);

        Assert.True(result.Terminated);
        Assert.Equal(SessionTokenRevocation.Failed, result.TokenRevocation);
        Assert.True(result.TokenRevocationFailed);
    }

    [Fact]
    public async Task TerminateSessionAsync_NoRevocationServiceRegistered_ReportsTheRevocationAsFailed()
    {
        var (svc, _) = CreateService();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com", encryptedRefreshToken: "opaque");

        var result = await svc.TerminateSessionAsync("sid-1", revokeTokens: true, TestContext.Current.CancellationToken);

        Assert.True(result.Terminated);
        Assert.Equal(SessionTokenRevocation.Failed, result.TokenRevocation);
    }

    [Fact]
    public async Task TerminateSessionAsync_NothingToRevoke_IsNotAFailure()
    {
        var (svc, _, revocation) = CreateServiceWithRevocation();
        await svc.RegisterSessionAsync("sid-without-token", userId: "user-1", email: "user@example.com");

        var noToken = await svc.TerminateSessionAsync("sid-without-token", revokeTokens: true, TestContext.Current.CancellationToken);
        var unknown = await svc.TerminateSessionAsync("sid-unknown", revokeTokens: true, TestContext.Current.CancellationToken);

        Assert.Equal(new SessionTerminationResult(true, SessionTokenRevocation.NothingToRevoke), noToken);
        Assert.Equal(new SessionTerminationResult(true, SessionTokenRevocation.NothingToRevoke), unknown);
        Assert.Equal(0, revocation.Calls);
    }

    [Fact]
    public async Task TerminateSessionsByEmailAsync_CountsTheSessionsWhoseTokenWasNotRevoked()
    {
        var (svc, _, revocation) = CreateServiceWithRevocation();
        revocation.ReturnValue = false;
        await svc.RegisterSessionAsync("sid-1", "user-1", "user@example.com", encryptedRefreshToken: svc.ProtectRefreshToken("rt-1"));
        await svc.RegisterSessionAsync("sid-2", "user-1", "user@example.com", encryptedRefreshToken: svc.ProtectRefreshToken("rt-2"));

        var result = await svc.TerminateSessionsByEmailAsync("user@example.com", revokeTokens: true, TestContext.Current.CancellationToken);

        Assert.Equal(new SessionsTerminationResult(TerminatedCount: 2, TokenRevocationFailures: 2, TokensRevoked: 0), result);
    }

    [Fact]
    public async Task TerminateSessionsByEmailAsync_CountsRevokedTokens_NotSessionsWithoutOne()
    {
        var (svc, _, _) = CreateServiceWithRevocation();
        await svc.RegisterSessionAsync("sid-1", "user-1", "user@example.com", encryptedRefreshToken: svc.ProtectRefreshToken("rt-1"));
        await svc.RegisterSessionAsync("sid-2", "user-1", "user@example.com");

        var result = await svc.TerminateSessionsByEmailAsync("user@example.com", revokeTokens: true, TestContext.Current.CancellationToken);

        Assert.Equal(new SessionsTerminationResult(TerminatedCount: 2, TokenRevocationFailures: 0, TokensRevoked: 1), result);
    }

    [Fact]
    public async Task TerminateSessionAsync_RevokeTokensFalse_DoesNotCallRevocation()
    {
        var (svc, _, revocation) = CreateServiceWithRevocation();
        var encrypted = svc.ProtectRefreshToken("real-refresh-token");
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com", encryptedRefreshToken: encrypted);

        var result = await svc.TerminateSessionAsync("sid-1", revokeTokens: false, TestContext.Current.CancellationToken);

        Assert.True(result.Terminated);
        Assert.Equal(SessionTokenRevocation.NotRequested, result.TokenRevocation);
        Assert.Equal(0, revocation.Calls);
    }

    [Fact]
    public async Task TerminateSessionAsync_RemovesAuthTicket_FromTicketStore()
    {
        // Wire a real ticket store into the session service and verify that
        // termination wipes the ticket - not just the metadata. Regression for
        // the cache-key mismatch where TerminateSessionAsync called
        // cache.RemoveAsync(sessionId) instead of going through ITicketStore,
        // leaving the ticket (and therefore the cookie) live.
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var protector = new EphemeralDataProtectionProvider();
        var ticketStore = new DistributedCacheTicketStore(
            cache,
            protector,
            Options.Create(new TicketStoreOptions()),
            NullLogger<DistributedCacheTicketStore>.Instance);
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var svc = new SessionManagementService(
            cache,
            Options.Create(config),
            NullLogger<SessionManagementService>.Instance,
            ticketStore: ticketStore);

        // Store a ticket for the session id used at session registration. The ticket's own key
        // is a different value; the service only knows the session id.
        var identity = new ClaimsIdentity(authenticationType: CookieAuthenticationDefaults.AuthenticationScheme);
        identity.AddClaim(new Claim("sub", "user-1"));
        var ticket = new AuthenticationTicket(
            new ClaimsPrincipal(identity),
            new AuthenticationProperties { ExpiresUtc = DateTimeOffset.UtcNow.AddHours(1) },
            CookieAuthenticationDefaults.AuthenticationScheme);
        ticket.Properties.Items[".porta.session_id"] = "sid-1";
        var key = await ticketStore.StoreAsync(ticket);
        Assert.NotEqual("sid-1", key);

        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");
        Assert.NotNull(await ticketStore.RetrieveAsync(key));

        var success = (await svc.TerminateSessionAsync("sid-1", revokeTokens: false, TestContext.Current.CancellationToken)).Terminated;

        Assert.True(success);
        Assert.Null(await ticketStore.RetrieveAsync(key));
    }

    [Fact]
    public async Task TerminateSessionAsync_NoEncryptedToken_StillSucceeds()
    {
        var (svc, _, revocation) = CreateServiceWithRevocation();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com", encryptedRefreshToken: null);

        var success = (await svc.TerminateSessionAsync("sid-1", revokeTokens: true, TestContext.Current.CancellationToken)).Terminated;

        // Local termination still completes; revocation just no-ops.
        Assert.True(success);
        Assert.Equal(0, revocation.Calls);
    }

    [Fact]
    public async Task TerminateSessionAsync_DecryptFailureWithDifferentKeys_StillSucceeds()
    {
        // Register with one protector...
        var protectorA = new EphemeralDataProtectionProvider();
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var revocation = new RecordingRevocationService();
        var svcA = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, tokenRevocationService: revocation, dataProtectionProvider: protectorA);
        var encrypted = svcA.ProtectRefreshToken("real-refresh-token");
        await svcA.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com", encryptedRefreshToken: encrypted);

        // ...then attempt revocation with a different protector (key rotation simulation).
        var protectorB = new EphemeralDataProtectionProvider();
        var svcB = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, tokenRevocationService: revocation, dataProtectionProvider: protectorB);

        var result = await svcB.TerminateSessionAsync("sid-1", revokeTokens: true, TestContext.Current.CancellationToken);

        // Local termination still completes - and the caller is told the token was not revoked.
        Assert.True(result.Terminated);
        Assert.Equal(SessionTokenRevocation.Failed, result.TokenRevocation);
        // Revocation never fires because decryption failed.
        Assert.Equal(0, revocation.Calls);
    }

    [Fact]
    public async Task TerminateSessionAsync_NoRevocationService_LocalTerminationStillSucceeds()
    {
        // Service constructed without ITokenRevocationService.
        var (svc, _) = CreateService();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        var success = (await svc.TerminateSessionAsync("sid-1", revokeTokens: true, TestContext.Current.CancellationToken)).Terminated;

        Assert.True(success); // local cleanup still happens
    }

    [Fact]
    public void ProtectRefreshToken_NoDataProtector_ReturnsNull()
    {
        var (svc, _) = CreateService();
        Assert.Null(svc.ProtectRefreshToken("rt"));
    }

    [Fact]
    public void ProtectRefreshToken_NullOrEmptyInput_ReturnsNull()
    {
        var (svc, _, _) = CreateServiceWithRevocation();
        Assert.Null(svc.ProtectRefreshToken(null));
        Assert.Null(svc.ProtectRefreshToken(string.Empty));
    }

    [Fact]
    public void ProtectRefreshToken_RoundTripsThroughOwnProtector()
    {
        var (svc, _, _) = CreateServiceWithRevocation();
        var encrypted = svc.ProtectRefreshToken("plain-rt");
        Assert.NotNull(encrypted);
        Assert.NotEqual("plain-rt", encrypted);
    }

    [Fact]
    public async Task RegisterSessionAsync_RecordsCreated()
    {
        using var harness = b17s.Porta.Tests.Telemetry.RecordingMetricsHarness.Create();
        var (svc, _) = CreateService(harness.Metrics);

        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        Assert.Single(harness.Drain("porta.session.created"));
    }

    [Fact]
    public async Task RegisterSessionAsync_SameSessionIdAgain_RecordsTheReplacedSignInAsSuperseded()
    {
        // A re-login within one IdP session registers under the same sid. Nothing terminates the
        // sign-in it replaces, so created would run ahead of invalidated by one per re-login.
        using var harness = b17s.Porta.Tests.Telemetry.RecordingMetricsHarness.Create();
        var (svc, _) = CreateService(harness.Metrics);

        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");
        Assert.Empty(harness.Drain("porta.session.invalidated"));

        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");
        await svc.TerminateSessionAsync("sid-1", revokeTokens: false, TestContext.Current.CancellationToken, reason: "logout");

        Assert.Equal(2, harness.Drain("porta.session.created").Count);
        var invalidated = harness.Drain("porta.session.invalidated");
        Assert.Equal(["superseded", "logout"], invalidated.Select(m => (string?)m.Tags["reason"]));
    }

    [Fact]
    public async Task TerminateSessionAsync_RecordsInvalidatedWithReason()
    {
        using var harness = b17s.Porta.Tests.Telemetry.RecordingMetricsHarness.Create();
        var (svc, _) = CreateService(harness.Metrics);
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        var terminated = (await svc.TerminateSessionAsync("sid-1", revokeTokens: false, TestContext.Current.CancellationToken, reason: "logout")).Terminated;

        Assert.True(terminated);
        var invalidated = harness.Drain("porta.session.invalidated");
        Assert.Single(invalidated);
        Assert.Equal("logout", invalidated[0].Tags["reason"]);
    }

    [Fact]
    public async Task TerminateSessionAsync_AbsentSession_DoesNotRecordInvalidated()
    {
        // A terminate against an already-gone session id must not count an invalidation: created
        // and invalidated would stop being comparable.
        using var harness = b17s.Porta.Tests.Telemetry.RecordingMetricsHarness.Create();
        var (svc, _) = CreateService(harness.Metrics);

        var terminated = (await svc.TerminateSessionAsync("never-registered", revokeTokens: false, TestContext.Current.CancellationToken, reason: "logout")).Terminated;

        Assert.True(terminated); // best-effort cleanup still reports success
        Assert.Empty(harness.Drain("porta.session.invalidated"));
    }

    [Fact]
    public async Task GetSessionsByEmailAsync_TicketCheckThrows_TreatsAsUnknown_DoesNotPrune()
    {
        // A transient cache error while verifying the ticket must not be read as "session
        // gone" - that would permanently remove a live session from the email index, making
        // admin terminate-by-email silently miss it forever (report L2).
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var store = new FlakyTicketStore();
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, ticketStore: store);
        store.Seed("sid-1");
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        store.ThrowOnRetrieve = true;
        var duringOutage = await svc.GetSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken);

        store.ThrowOnRetrieve = false;
        var afterRecovery = await svc.GetSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken);

        Assert.Single(duringOutage); // unknown is still reported, not hidden
        Assert.Single(afterRecovery); // and crucially, never pruned from the index
    }

    [Fact]
    public async Task GetSessionsByEmailAsync_RecordWithoutTicket_NotListed_ButKeptInTheIndex()
    {
        // A sign-in registers its record and index entry before it stores its ticket. A listing
        // in between must not prune it: the sign-in completes, and a termination by email would
        // then miss a live session.
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var store = new FlakyTicketStore(); // not seeded yet -> RetrieveAsync returns null
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, ticketStore: store);
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        var duringSignIn = await svc.GetSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken);
        store.Seed("sid-1");

        Assert.Empty(duringSignIn);
        Assert.Single(await svc.GetSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken));
        var terminated = await svc.TerminateSessionsByEmailAsync("user@example.com", revokeTokens: false, TestContext.Current.CancellationToken);
        Assert.Equal(1, terminated.TerminatedCount);
        Assert.Null(await store.RetrieveAsync("sid-1"));
    }

    [Fact]
    public async Task GetSessionsByEmailAsync_RecordGone_PrunesFromIndex()
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var store = new FlakyTicketStore();
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, ticketStore: store);
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");
        await cache.RemoveAsync("porta:session_meta:sid-1", TestContext.Current.CancellationToken);

        var sessions = await svc.GetSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken);

        Assert.Empty(sessions);
        Assert.Null(await cache.GetStringAsync("porta:email_sessions:user@example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task TerminateSessionsBySubject_DeadIndexEntry_NotCounted_AndPruned()
    {
        // Ids whose metadata already expired must not inflate "Terminated N sessions", and
        // must be pruned so the subject index doesn't accumulate dead ids forever (report L4).
        var (svc, cache) = CreateService();
        await svc.RegisterSessionAsync("sid-live", userId: "user-1");
        await svc.RegisterSessionAsync("sid-dead", userId: "user-1");
        // Simulate sid-dead's metadata expiring while its subject index entry lingers.
        await cache.RemoveAsync(MetadataPrefix + "sid-dead", TestContext.Current.CancellationToken);

        var count = (await svc.TerminateSessionsBySubjectAsync("user-1", revokeTokens: false, TestContext.Current.CancellationToken)).TerminatedCount;

        Assert.Equal(1, count);
        // Live id removed by its termination, dead id by the prune: index empty and deleted.
        Assert.Null(await cache.GetStringAsync("porta:sub_sessions:user-1", TestContext.Current.CancellationToken));
        // Second sweep finds nothing left to count.
        Assert.Equal(0, (await svc.TerminateSessionsBySubjectAsync("user-1", revokeTokens: false, TestContext.Current.CancellationToken)).TerminatedCount);
    }

    [Fact]
    public async Task RegisterSessionAsync_PopulatesExpiresAt_FromCookieTicketLifetime()
    {
        // ExpiresAt mirrors the cookie ticket lifetime so the admin API reports a real
        // expiry instead of the perpetual null it shipped with (report L3).
        var now = new DateTimeOffset(2026, 6, 10, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(now);
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration
        {
            SessionTimeoutInMin = 60,
            Cookie = new CookieSecurityConfiguration { ExpireTimeSpanMinutes = 90 },
        };
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, timeProvider: clock);

        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        var stored = JsonSerializer.Deserialize<SessionInfo>(
            (await cache.GetStringAsync(MetadataPrefix + "sid-1", TestContext.Current.CancellationToken))!);
        Assert.Equal(now.AddMinutes(90), stored!.ExpiresAt);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TouchSessionAsync_SlidesExpiresAt_OnlyWithSlidingExpiration(bool sliding)
    {
        var start = new DateTimeOffset(2026, 6, 10, 12, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(start);
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration
        {
            SessionTimeoutInMin = 60,
            Cookie = new CookieSecurityConfiguration { ExpireTimeSpanMinutes = 60, SlidingExpiration = sliding },
        };
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, timeProvider: clock);
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        clock.Now = start.AddMinutes(30);
        await svc.TouchSessionAsync("sid-1");

        var listed = Assert.Single(await svc.GetSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken));
        Assert.Equal(start.AddMinutes(30), listed.LastActivity);
        Assert.Equal(sliding ? start.AddMinutes(90) : start.AddMinutes(60), listed.ExpiresAt);
    }

    [Fact]
    public async Task TouchSessionAsync_SessionWithoutARecord_LeavesNothingBehind()
    {
        var (svc, cache) = CreateService();

        await svc.TouchSessionAsync("sid-1");

        Assert.Null(await cache.GetStringAsync("porta:session_activity:sid-1", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task TerminateSessionAsync_RemovesTheActivityStamp()
    {
        var (svc, cache) = CreateService();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1");
        await svc.TouchSessionAsync("sid-1");

        await svc.TerminateSessionAsync("sid-1", revokeTokens: false, TestContext.Current.CancellationToken);

        Assert.Null(await cache.GetStringAsync("porta:session_activity:sid-1", TestContext.Current.CancellationToken));
    }

    // Pins the H1 invariant: metadata and the sub/email revocation indexes must not be
    // able to expire while the cookie ticket is still alive. Their sliding window is
    // max(SessionTimeoutInMin, Cookie.ExpireTimeSpanMinutes) - at least one full cookie
    // lifetime, which is the longest a live ticket can go between renewals (the renewal
    // slides these entries via DistributedCacheTicketStore.RenewAsync).
    [Theory]
    [InlineData(30, 480, 480)] // cookie lifetime longer than session timeout -> cookie lifetime wins
    [InlineData(600, 60, 600)] // session timeout acts as a floor when longer
    public async Task RegisterSessionAsync_IndexAndMetadataTtl_CoversCookieTicketLifetime(
        int sessionTimeoutMin, int cookieExpireMin, int expectedTtlMin)
    {
        var cache = new SetOptionsRecordingCache(new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        var config = new SessionAuthenticationConfiguration
        {
            SessionTimeoutInMin = sessionTimeoutMin,
            Cookie = new CookieSecurityConfiguration { ExpireTimeSpanMinutes = cookieExpireMin },
        };
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance);

        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        var expected = TimeSpan.FromMinutes(expectedTtlMin);
        Assert.Equal(expected, cache.LastSetOptions["porta:session_meta:sid-1"].SlidingExpiration);
        Assert.Equal(expected, cache.LastSetOptions["porta:sub_sessions:user-1"].SlidingExpiration);
        Assert.Equal(expected, cache.LastSetOptions["porta:email_sessions:user@example.com"].SlidingExpiration);
    }

    [Fact]
    public async Task GetSessionsByEmailAsync_ReturnsAllLiveSessionsForEmail_AndOnlyThose()
    {
        var (svc, _) = CreateService();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "alice@example.com");
        await svc.RegisterSessionAsync("sid-2", userId: "user-2", email: "alice@example.com");
        await svc.RegisterSessionAsync("sid-3", userId: "user-3", email: "bob@example.com");

        var sessions = await svc.GetSessionsByEmailAsync("alice@example.com", TestContext.Current.CancellationToken);

        Assert.Equal(["sid-1", "sid-2"], sessions.Select(s => s.SessionId).Order().ToArray());
        Assert.All(sessions, s => Assert.Equal("alice@example.com", s.Email));
    }

    [Fact]
    public async Task GetSessionsByEmailAsync_NormalizesCasing_OnRegistrationAndLookup()
    {
        var (svc, _) = CreateService();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "Alice@Example.COM");

        var sessions = await svc.GetSessionsByEmailAsync("ALICE@example.com", TestContext.Current.CancellationToken);

        var session = Assert.Single(sessions);
        Assert.Equal("alice@example.com", session.Email);
    }

    [Fact]
    public async Task GetSessionsByEmailAsync_EmptyOrUnknownEmail_ReturnsEmpty()
    {
        var (svc, _) = CreateService();

        Assert.Empty(await svc.GetSessionsByEmailAsync(string.Empty, TestContext.Current.CancellationToken));
        Assert.Empty(await svc.GetSessionsByEmailAsync("nobody@example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task TerminateSessionsByEmailAsync_TerminatesEverySession_AndCleansAllIndexes()
    {
        var (svc, cache) = CreateService();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "alice@example.com");
        await svc.RegisterSessionAsync("sid-2", userId: "user-2", email: "alice@example.com");
        await svc.RegisterSessionAsync("sid-3", userId: "user-3", email: "bob@example.com");

        var count = (await svc.TerminateSessionsByEmailAsync("alice@example.com", revokeTokens: false, TestContext.Current.CancellationToken)).TerminatedCount;

        Assert.Equal(2, count);
        // Metadata, the email index, and both subject indexes are gone...
        Assert.Null(await cache.GetStringAsync(MetadataPrefix + "sid-1", TestContext.Current.CancellationToken));
        Assert.Null(await cache.GetStringAsync(MetadataPrefix + "sid-2", TestContext.Current.CancellationToken));
        Assert.Null(await cache.GetStringAsync("porta:email_sessions:alice@example.com", TestContext.Current.CancellationToken));
        Assert.Null(await cache.GetStringAsync("porta:sub_sessions:user-1", TestContext.Current.CancellationToken));
        Assert.Null(await cache.GetStringAsync("porta:sub_sessions:user-2", TestContext.Current.CancellationToken));
        // ...while the other user's session is untouched.
        Assert.Single(await svc.GetSessionsByEmailAsync("bob@example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task TerminateSessionsByEmailAsync_AcceptsAnyCasing()
    {
        var (svc, _) = CreateService();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "alice@example.com");

        var count = (await svc.TerminateSessionsByEmailAsync("ALICE@Example.com", revokeTokens: false, TestContext.Current.CancellationToken)).TerminatedCount;

        Assert.Equal(1, count);
        Assert.Empty(await svc.GetSessionsByEmailAsync("alice@example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task TerminateSessionsByEmailAsync_RevokesEachSessionsRefreshToken()
    {
        var (svc, _, revocation) = CreateServiceWithRevocation();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "alice@example.com", encryptedRefreshToken: svc.ProtectRefreshToken("rt-1"));
        await svc.RegisterSessionAsync("sid-2", userId: "user-1", email: "alice@example.com", encryptedRefreshToken: svc.ProtectRefreshToken("rt-2"));

        var count = (await svc.TerminateSessionsByEmailAsync("alice@example.com", revokeTokens: true, TestContext.Current.CancellationToken)).TerminatedCount;

        Assert.Equal(2, count);
        Assert.Equal(2, revocation.Calls);
    }

    [Fact]
    public async Task TerminateSessionsByEmailAsync_ASessionWhoseRecordCannotBeRead_IsAFailure_NotSkipped()
    {
        // The listing leaves such a session out. Terminating only what is listed would answer
        // "2 terminated" while the third session stays fully usable.
        var inner = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var cache = new FailingReadCache(inner);
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance);
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");
        await svc.RegisterSessionAsync("sid-2", userId: "user-1", email: "user@example.com");

        cache.FailReadsOf = "porta:session_meta:sid-2";
        var failure = await Assert.ThrowsAsync<SessionTerminationFailedException>(
            () => svc.TerminateSessionsByEmailAsync("user@example.com", revokeTokens: false, TestContext.Current.CancellationToken));

        Assert.Equal(1, failure.FailedCount);
        Assert.Null(await inner.GetAsync("porta:session_meta:sid-1", TestContext.Current.CancellationToken));

        // Still indexed, so the retry reaches it.
        cache.FailReadsOf = null;
        var retry = await svc.TerminateSessionsByEmailAsync("user@example.com", revokeTokens: false, TestContext.Current.CancellationToken);
        Assert.Equal(1, retry.TerminatedCount);
    }

    [Fact]
    public async Task TerminateSessionsByEmailAsync_ASessionWhoseTicketIsGone_StillHasItsTokenRevoked()
    {
        // The ticket expired or was evicted; the record with the refresh token is still there.
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var revocation = new RecordingRevocationService();
        var svc = new SessionManagementService(
            cache, Options.Create(config), NullLogger<SessionManagementService>.Instance,
            tokenRevocationService: revocation, dataProtectionProvider: new EphemeralDataProtectionProvider(),
            ticketStore: new FlakyTicketStore());
        await svc.RegisterSessionAsync("sid-1", "user-1", "user@example.com", encryptedRefreshToken: svc.ProtectRefreshToken("rt-1"));

        var result = await svc.TerminateSessionsByEmailAsync("user@example.com", revokeTokens: true, TestContext.Current.CancellationToken);

        Assert.Equal(new SessionsTerminationResult(TerminatedCount: 1, TokenRevocationFailures: 0, TokensRevoked: 1), result);
        Assert.Equal("rt-1", revocation.LastToken);
        Assert.Null(await cache.GetStringAsync("porta:session_meta:sid-1", TestContext.Current.CancellationToken));
        Assert.Null(await cache.GetStringAsync("porta:email_sessions:user@example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task TerminateSessionAsync_RevokesTheToken_EvenIfTheCallerGoesAway()
    {
        // The record holding the refresh token is deleted before the IdP is called. A revocation
        // that could be cancelled at that point could not be repeated: the retry finds nothing
        // to revoke.
        var (svc, _, revocation) = CreateServiceWithRevocation();
        await svc.RegisterSessionAsync("sid-1", "user-1", "user@example.com", encryptedRefreshToken: svc.ProtectRefreshToken("rt-1"));
        using var callerGoesAway = new CancellationTokenSource();

        var result = await svc.TerminateSessionAsync("sid-1", revokeTokens: true, callerGoesAway.Token);

        Assert.Equal(SessionTokenRevocation.Revoked, result.TokenRevocation);
        Assert.False(revocation.LastCancellationToken.CanBeCanceled);
    }

    [Fact]
    public async Task TerminateSessionsByEmailAsync_EmptyOrUnknownEmail_ReturnsZero()
    {
        var (svc, _) = CreateService();

        Assert.Equal(0, (await svc.TerminateSessionsByEmailAsync(string.Empty, revokeTokens: false, TestContext.Current.CancellationToken)).TerminatedCount);
        Assert.Equal(0, (await svc.TerminateSessionsByEmailAsync("nobody@example.com", revokeTokens: false, TestContext.Current.CancellationToken)).TerminatedCount);
    }

    [Fact]
    public async Task TerminateSessionsBySubjectAsync_TerminatesEverySessionForSubject_AndRevokesTokens()
    {
        var (svc, cache, revocation) = CreateServiceWithRevocation();
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "alice@example.com", encryptedRefreshToken: svc.ProtectRefreshToken("rt-1"));
        await svc.RegisterSessionAsync("sid-2", userId: "user-1", encryptedRefreshToken: svc.ProtectRefreshToken("rt-2"));
        await svc.RegisterSessionAsync("sid-3", userId: "user-2", email: "alice@example.com");

        var count = (await svc.TerminateSessionsBySubjectAsync("user-1", revokeTokens: true, TestContext.Current.CancellationToken)).TerminatedCount;

        Assert.Equal(2, count);
        Assert.Equal(2, revocation.Calls);
        Assert.Null(await cache.GetStringAsync("porta:sub_sessions:user-1", TestContext.Current.CancellationToken));
        // The terminations also pruned the shared email index, leaving only user-2's session.
        var remaining = await svc.GetSessionsByEmailAsync("alice@example.com", TestContext.Current.CancellationToken);
        Assert.Equal("sid-3", Assert.Single(remaining).SessionId);
    }

    [Fact]
    public async Task TerminateSessionsBySubjectAsync_EmptyOrUnknownSubject_ReturnsZero()
    {
        var (svc, _) = CreateService();

        Assert.Equal(0, (await svc.TerminateSessionsBySubjectAsync(string.Empty, revokeTokens: false, TestContext.Current.CancellationToken)).TerminatedCount);
        Assert.Equal(0, (await svc.TerminateSessionsBySubjectAsync("ghost", revokeTokens: false, TestContext.Current.CancellationToken)).TerminatedCount);
    }

    [Fact]
    public async Task TerminateSessionAsync_SessionRecordUnreadable_ReportsFailure_AndKeepsTheRecordForARetry()
    {
        // Without the record the index entries cannot be removed and the refresh token cannot
        // be revoked. Reporting success would end the IdP's back-channel retries with that undone.
        var inner = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var cache = new FailingReadCache(inner);
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance);
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        cache.FailReadsOf = "porta:session_meta:sid-1";
        Assert.False((await svc.TerminateSessionAsync("sid-1", revokeTokens: false, TestContext.Current.CancellationToken)).Terminated);

        cache.FailReadsOf = null;
        Assert.NotNull(await inner.GetAsync("porta:session_meta:sid-1", TestContext.Current.CancellationToken));
        Assert.True((await svc.TerminateSessionAsync("sid-1", revokeTokens: false, TestContext.Current.CancellationToken)).Terminated);
        Assert.Null(await inner.GetAsync("porta:session_meta:sid-1", TestContext.Current.CancellationToken));
    }

    // -- An index entry that is not a list of session ids ----------------------------------------

    [Fact]
    public async Task TerminateSessionsBySubjectAsync_OverACorruptIndex_IsAFailure_AndDoesNotExtendIt()
    {
        // The sessions it recorded cannot be found: "nothing terminated" would be a false success.
        var inner = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var cache = new RefreshCountingCache(inner);
        var svc = new SessionManagementService(
            cache, Options.Create(new SessionAuthenticationConfiguration()), NullLogger<SessionManagementService>.Instance);
        await cache.SetStringAsync("porta:sub_sessions:user-1", "{}", TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<SessionTerminationFailedException>(
            () => svc.TerminateSessionsBySubjectAsync("user-1", revokeTokens: false, TestContext.Current.CancellationToken));

        Assert.DoesNotContain("porta:sub_sessions:user-1", cache.Refreshed);
    }

    private sealed class RefreshCountingCache(IDistributedCache inner) : IDistributedCache
    {
        public List<string> Refreshed { get; } = [];

        public byte[]? Get(string key) => inner.Get(key);
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => inner.GetAsync(key, token);
        public void Refresh(string key) => Refreshed.Add(key);
        public Task RefreshAsync(string key, CancellationToken token = default)
        {
            Refreshed.Add(key);
            return inner.RefreshAsync(key, token);
        }
        public void Remove(string key) => inner.Remove(key);
        public Task RemoveAsync(string key, CancellationToken token = default) => inner.RemoveAsync(key, token);
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => inner.Set(key, value, options);
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) =>
            inner.SetAsync(key, value, options, token);
    }

    // -- Listing for callers that must not mistake a failure for "no sessions" ------------------

    [Fact]
    public async Task FindSessionsByEmailAsync_IndexUnreadable_Throws_WhileThePublicListingStaysEmpty()
    {
        var inner = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var cache = new FailingReadCache(inner);
        var svc = new SessionManagementService(
            cache, Options.Create(new SessionAuthenticationConfiguration()), NullLogger<SessionManagementService>.Instance);
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");

        cache.FailReadsOf = "porta:email_sessions:user@example.com";

        await Assert.ThrowsAsync<SessionLookupFailedException>(
            () => svc.FindSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken));

        // Public API: unchanged, an empty list.
        Assert.Empty(await svc.GetSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task FindSessionsByEmailAsync_ASessionRecordUnreadable_Throws_InsteadOfListingTheRest()
    {
        var inner = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var cache = new FailingReadCache(inner);
        var svc = new SessionManagementService(
            cache, Options.Create(new SessionAuthenticationConfiguration()), NullLogger<SessionManagementService>.Instance);
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", email: "user@example.com");
        await svc.RegisterSessionAsync("sid-2", userId: "user-1", email: "user@example.com");

        cache.FailReadsOf = "porta:session_meta:sid-2";

        await Assert.ThrowsAsync<SessionLookupFailedException>(
            () => svc.FindSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken));

        // Public API: unchanged, the sessions that could be read.
        var listed = await svc.GetSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken);
        Assert.Equal("sid-1", Assert.Single(listed).SessionId);

        // Nothing was pruned on the way: both are listed again once the cache answers.
        cache.FailReadsOf = null;
        Assert.Equal(2, (await svc.FindSessionsByEmailAsync("user@example.com", TestContext.Current.CancellationToken)).Count);
    }

    [Fact]
    public async Task FindSessionsByEmailAsync_NoSessions_ReturnsEmpty()
    {
        var (svc, _) = CreateService();

        Assert.Empty(await svc.FindSessionsByEmailAsync("nobody@example.com", TestContext.Current.CancellationToken));
        Assert.Empty(await svc.FindSessionsByEmailAsync(string.Empty, TestContext.Current.CancellationToken));
    }

    private sealed class FailingReadCache(IDistributedCache inner) : IDistributedCache
    {
        public string? FailReadsOf { get; set; }

        public byte[]? Get(string key) => inner.Get(key);
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) =>
            key == FailReadsOf ? throw new InvalidOperationException("Simulated cache outage") : inner.GetAsync(key, token);
        public void Refresh(string key) => inner.Refresh(key);
        public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);
        public void Remove(string key) => inner.Remove(key);
        public Task RemoveAsync(string key, CancellationToken token = default) => inner.RemoveAsync(key, token);
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => inner.Set(key, value, options);
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) =>
            inner.SetAsync(key, value, options, token);
    }

    private sealed class SetOptionsRecordingCache(IDistributedCache inner) : IDistributedCache
    {
        public Dictionary<string, DistributedCacheEntryOptions> LastSetOptions { get; } = [];

        public byte[]? Get(string key) => inner.Get(key);
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => inner.GetAsync(key, token);
        public void Refresh(string key) => inner.Refresh(key);
        public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);
        public void Remove(string key) => inner.Remove(key);
        public Task RemoveAsync(string key, CancellationToken token = default) => inner.RemoveAsync(key, token);

        public void Set(string key, byte[] value, DistributedCacheEntryOptions options)
        {
            LastSetOptions[key] = options;
            inner.Set(key, value, options);
        }

        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default)
        {
            LastSetOptions[key] = options;
            return inner.SetAsync(key, value, options, token);
        }
    }

    [Fact]
    public async Task RegisterSessionAsync_FirstSignInFailsOnTheSubjectIndex_RemovesItsRecord()
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var svc = new SessionManagementService(
            cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, indexLock: new NonReentrantLock { RefuseAll = true });

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => svc.RegisterSessionAsync("sid-1", userId: "user-1", encryptedRefreshToken: "RT-1"));

        Assert.Null(await cache.GetStringAsync(MetadataPrefix + "sid-1", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task UpdateRefreshTokenAsync_AfterTermination_DoesNotBringTheRecordBack()
    {
        var (svc, store, cache, _) = CreateServiceWithTicketStore();
        await store.StoreAsync(SignInTicket("sid-1", "login-1"));
        await svc.RegisterSessionAsync("sid-1", userId: "user-1", encryptedRefreshToken: "OLD-RT");

        await svc.TerminateSessionAsync("sid-1", revokeTokens: false, TestContext.Current.CancellationToken);
        await svc.UpdateRefreshTokenAsync("sid-1", "NEW-RT");

        Assert.Null(await cache.GetStringAsync(MetadataPrefix + "sid-1", TestContext.Current.CancellationToken));
    }

    private static AuthenticationTicket SignInTicket(string sessionId, string loginId)
    {
        var identity = new ClaimsIdentity([new Claim("sub", "user-1")], CookieAuthenticationDefaults.AuthenticationScheme);
        var properties = new AuthenticationProperties { ExpiresUtc = DateTimeOffset.UtcNow.AddHours(1) };
        properties.Items[DistributedCacheTicketStore.SessionIdPropertyKey] = sessionId;
        properties.Items[DistributedCacheTicketStore.LoginIdPropertyKey] = loginId;
        return new AuthenticationTicket(new ClaimsPrincipal(identity), properties, CookieAuthenticationDefaults.AuthenticationScheme);
    }

    private static (SessionManagementService svc, DistributedCacheTicketStore store, HookedCache cache, NonReentrantLock locks) CreateServiceWithTicketStore(TimeProvider? clock = null)
    {
        var cache = new HookedCache(new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        var locks = new NonReentrantLock();
        var store = new DistributedCacheTicketStore(
            cache,
            new EphemeralDataProtectionProvider(),
            Options.Create(new TicketStoreOptions()),
            NullLogger<DistributedCacheTicketStore>.Instance);
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var svc = new SessionManagementService(
            cache, Options.Create(config), NullLogger<SessionManagementService>.Instance,
            ticketStore: store, indexLock: locks, timeProvider: clock);
        return (svc, store, cache, locks);
    }

    /// <summary>
    /// A lock that refuses at once instead of waiting: a second acquisition of a key already held
    /// - by the same caller or another - shows up in <see cref="Refused"/>.
    /// </summary>
    private sealed class NonReentrantLock : IRefreshLock
    {
        private readonly HashSet<string> _held = new(StringComparer.Ordinal);

        public bool RefuseAll { get; set; }
        public List<string> Refused { get; } = [];
        public int Acquisitions { get; private set; }

        public Task<RefreshLockHandle> AcquireAsync(string lockKey, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            lock (_held)
            {
                Acquisitions++;
                if (RefuseAll || !_held.Add(lockKey))
                {
                    Refused.Add(lockKey);
                    return Task.FromResult(new RefreshLockHandle(false));
                }
            }

            return Task.FromResult(new RefreshLockHandle(true, () =>
            {
                lock (_held)
                {
                    _held.Remove(lockKey);
                }

                return ValueTask.CompletedTask;
            }));
        }
    }

    /// <summary>
    /// Runs <see cref="OnTicketRemoved"/> after an auth ticket is deleted, and <see cref="OnGet"/>
    /// before every read.
    /// </summary>
    private sealed class HookedCache(IDistributedCache inner) : IDistributedCache
    {
        public Func<Task>? OnTicketRemoved { get; set; }
        public Func<string, Task>? OnGet { get; set; }

        public byte[]? Get(string key) => inner.Get(key);

        public async Task<byte[]?> GetAsync(string key, CancellationToken token = default)
        {
            if (OnGet is { } hook)
            {
                await hook(key);
            }

            return await inner.GetAsync(key, token);
        }
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => inner.Set(key, value, options);
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => inner.SetAsync(key, value, options, token);
        public void Refresh(string key) => inner.Refresh(key);
        public Task RefreshAsync(string key, CancellationToken token = default) => inner.RefreshAsync(key, token);
        public void Remove(string key) => inner.Remove(key);

        public async Task RemoveAsync(string key, CancellationToken token = default)
        {
            await inner.RemoveAsync(key, token);
            if (key.StartsWith(TicketStoreOptions.DefaultCacheKeyPrefix, StringComparison.Ordinal)
                && OnTicketRemoved is { } hook)
            {
                OnTicketRemoved = null;
                await hook();
            }
        }
    }

    private static (SessionManagementService svc, IDistributedCache cache) CreateService(PortaMetrics? metrics = null)
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, metrics: metrics);
        return (svc, cache);
    }

    private static (SessionManagementService svc, IDistributedCache cache, RecordingRevocationService revocation) CreateServiceWithRevocation()
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var config = new SessionAuthenticationConfiguration { SessionTimeoutInMin = 60 };
        var revocation = new RecordingRevocationService();
        var protector = new EphemeralDataProtectionProvider();
        var svc = new SessionManagementService(cache, Options.Create(config), NullLogger<SessionManagementService>.Instance, tokenRevocationService: revocation, dataProtectionProvider: protector);
        return (svc, cache, revocation);
    }

    /// <summary>
    /// Ticket store whose RetrieveAsync can be toggled to throw, modelling a transient
    /// distributed-cache outage during the SessionExists liveness check.
    /// </summary>
    private sealed class FlakyTicketStore : ITicketStore
    {
        private readonly Dictionary<string, AuthenticationTicket> _tickets = new(StringComparer.Ordinal);

        public bool ThrowOnRetrieve { get; set; }

        public void Seed(string key) => _tickets[key] = new AuthenticationTicket(
            new ClaimsPrincipal(new ClaimsIdentity(CookieAuthenticationDefaults.AuthenticationScheme)),
            CookieAuthenticationDefaults.AuthenticationScheme);

        public Task<string> StoreAsync(AuthenticationTicket ticket) => throw new NotSupportedException();
        public Task RenewAsync(string key, AuthenticationTicket ticket) => Task.CompletedTask;

        public Task<AuthenticationTicket?> RetrieveAsync(string key) => ThrowOnRetrieve
            ? throw new InvalidOperationException("cache outage")
            : Task.FromResult(_tickets.GetValueOrDefault(key));

        public Task RemoveAsync(string key)
        {
            _tickets.Remove(key);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class RecordingRevocationService : ITokenRevocationService
    {
        public int Calls { get; private set; }
        public string? LastToken { get; private set; }
        public string? LastHint { get; private set; }
        public bool ReturnValue { get; set; } = true;
        public CancellationToken LastCancellationToken { get; private set; }

        public Task<bool> RevokeTokenAsync(string token, TokenRevocationOptions options, string? tokenTypeHint = null, CancellationToken cancellationToken = default)
            => RecordAndReturn(token, tokenTypeHint, cancellationToken);
        public Task<bool> RevokeTokenAsync(string token, string? tokenTypeHint = null, CancellationToken cancellationToken = default)
            => RecordAndReturn(token, tokenTypeHint, cancellationToken);
        public Task<TokenRevocationBatchResult> RevokeTokensAsync(TokenRevocationOptions options, CancellationToken cancellationToken, params (string Token, string? TokenTypeHint)[] tokens)
            => Task.FromResult(BuildBatch(tokens));
        public Task<TokenRevocationBatchResult> RevokeTokensAsync(CancellationToken cancellationToken, params (string Token, string? TokenTypeHint)[] tokens)
            => Task.FromResult(BuildBatch(tokens));

        private TokenRevocationBatchResult BuildBatch((string Token, string? TokenTypeHint)[] tokens)
            => new() { Outcomes = tokens.Select(t => new TokenRevocationOutcome(t.TokenTypeHint, ReturnValue)).ToList() };

        private Task<bool> RecordAndReturn(string token, string? hint, CancellationToken cancellationToken)
        {
            Calls++;
            LastToken = token;
            LastHint = hint;
            LastCancellationToken = cancellationToken;
            return Task.FromResult(ReturnValue);
        }
    }
}
