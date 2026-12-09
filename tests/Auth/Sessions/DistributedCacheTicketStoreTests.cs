using System.Security.Claims;
using System.Text.Json;

using b17s.Porta.Auth.Sessions;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace b17s.Porta.Tests.Auth.Sessions;

public class DistributedCacheTicketStoreTests
{
    [Fact]
    public async Task StoreAsync_GeneratesKeyAndPersistsTicket()
    {
        var (store, _) = CreateStore();
        var ticket = MakeTicket(sub: "user-1");

        var key = await store.StoreAsync(ticket);

        Assert.NotNull(key);
        Assert.NotEmpty(key);
        var roundTripped = await store.RetrieveAsync(key);
        Assert.NotNull(roundTripped);
        Assert.Equal("user-1", roundTripped!.Principal.FindFirst("sub")?.Value);
    }

    [Fact]
    public async Task RetrieveAsync_UnknownKey_ReturnsNull()
    {
        var (store, _) = CreateStore();

        var result = await store.RetrieveAsync("does-not-exist");

        Assert.Null(result);
    }

    [Fact]
    public async Task RetrieveAsync_EmptyKey_ReturnsNull()
    {
        var (store, _) = CreateStore();

        var result = await store.RetrieveAsync(string.Empty);

        Assert.Null(result);
    }

    [Fact]
    public async Task RenewAsync_OverwritesExistingTicket()
    {
        var (store, _) = CreateStore();
        var key = await store.StoreAsync(MakeTicket(sub: "user-old"));

        await store.RenewAsync(key, MakeTicket(sub: "user-new"));

        var roundTripped = await store.RetrieveAsync(key);
        Assert.NotNull(roundTripped);
        Assert.Equal("user-new", roundTripped!.Principal.FindFirst("sub")?.Value);
    }

    [Fact]
    public async Task RemoveAsync_DeletesTicket()
    {
        var (store, _) = CreateStore();
        var key = await store.StoreAsync(MakeTicket(sub: "user-1"));

        await store.RemoveAsync(key);

        Assert.Null(await store.RetrieveAsync(key));
    }

    [Fact]
    public async Task StoredBlob_IsNotPlaintextSerializedTicket()
    {
        var (store, cache) = CreateStore();
        var key = await store.StoreAsync(MakeTicket(sub: "secret-user-id-9482"));

        // The cache holds the protected (encrypted) blob - it must not contain the
        // raw "sub" value as plaintext bytes.
        var raw = await cache.GetAsync("porta:auth_ticket:" + key, TestContext.Current.CancellationToken);
        Assert.NotNull(raw);

        var asString = System.Text.Encoding.UTF8.GetString(raw!);
        Assert.DoesNotContain("secret-user-id-9482", asString);
    }

    // -- Ticket key and session id -------------------------------------------------------------

    [Fact]
    public async Task StoreAsync_NeverUsesTheSessionIdAsTicketKey()
    {
        // The session id is the IdP's sid, handed out again for every sign-in within one SSO
        // session. A cookie naming it would name every later sign-in too.
        var (store, cache) = CreateStore();

        var key = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-from-oidc"));

        Assert.NotEqual("sid-from-oidc", key);
        Assert.Null(await cache.GetAsync("porta:auth_ticket:sid-from-oidc", TestContext.Current.CancellationToken));
        Assert.NotNull(await cache.GetAsync("porta:auth_ticket:" + key, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task StoreAsync_EverySignInGetsItsOwnKey_EvenWithTheSameSessionId()
    {
        var (store, _) = CreateStore();

        var first = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-a"));
        var second = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-b"));

        Assert.NotEqual(first, second);
    }

    [Fact]
    public async Task ACookieFromBeforeTheLogout_DoesNotResolveToTheNextSignInOfThatSession()
    {
        // The cookie carries only the ticket key. Copied before a logout, it must stay dead when
        // the user signs in again and the IdP hands out the same sid.
        var (store, _) = CreateStore();
        var copiedKey = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-a"));
        await store.RemoveBySessionIdAsync("sid-1");

        var newKey = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-b"));

        Assert.Null(await store.RetrieveAsync(copiedKey));
        Assert.NotNull(await store.RetrieveAsync(newKey));
    }

    [Fact]
    public async Task StoreAsync_ReplacesAnEarlierSignInOfTheSameSession()
    {
        // Without a logout in between (cookie lost, signed in again): the earlier ticket would
        // stay alive for whoever still holds its cookie.
        var (store, _) = CreateStore();
        var firstTicket = MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-a");
        var first = await store.StoreAsync(firstTicket);

        var second = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-b"));

        Assert.Null(await store.RetrieveAsync(first));
        Assert.NotNull(await store.RetrieveAsync(second));
    }

    [Fact]
    public async Task SessionId_AddressesTheTicket_ForLookupAndRemoval()
    {
        var (store, _) = CreateStore();
        var key = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1"));

        var bySession = await store.RetrieveBySessionIdAsync("sid-1");
        Assert.Equal("user-1", bySession?.Principal.FindFirst("sub")?.Value);

        await store.RemoveBySessionIdAsync("sid-1");

        Assert.Null(await store.RetrieveAsync(key));
        Assert.Null(await store.RetrieveBySessionIdAsync("sid-1"));
    }

    [Fact]
    public async Task RemoveAsync_OfAnEarlierSignIn_LeavesTheSessionPointingAtTheCurrentOne()
    {
        var (store, _) = CreateStore();
        var first = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-a"));
        var second = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-b"));

        await store.RemoveAsync(first);

        Assert.NotNull(await store.RetrieveAsync(second));
        Assert.NotNull(await store.RetrieveBySessionIdAsync("sid-1"));
    }

    [Fact]
    public async Task StoredTicket_NamesItsOwnKey()
    {
        var (store, _) = CreateStore();
        var key = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1"));

        var stored = await store.RetrieveAsync(key);

        Assert.Equal(key, DistributedCacheTicketStore.GetTicketKey(stored!.Properties));
    }

    [Fact]
    public async Task ANewSignInWrittenUnderAnExistingKey_IsRefused()
    {
        // The cookie handler writes a sign-in under the key of a cookie that is still valid -
        // a key whoever planted that cookie also holds.
        var (store, _) = CreateStore();
        var key = await store.StoreAsync(MakeTicket(sub: "attacker", sessionId: "sid-old", loginId: "login-a"));

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => store.RenewAsync(key, MakeTicket(sub: "victim", sessionId: "sid-new", loginId: "login-b")));

        Assert.Equal("attacker", (await store.RetrieveAsync(key))!.Principal.FindFirst("sub")?.Value);
        Assert.Null(await store.RetrieveBySessionIdAsync("sid-new"));
        Assert.NotNull(await store.RetrieveBySessionIdAsync("sid-old"));
    }

    [Fact]
    public async Task ASignInWrittenOverATicketThatNamesNoSignIn_IsRefused()
    {
        var (store, _) = CreateStore();
        var key = await store.StoreAsync(MakeTicket(sub: "attacker"));

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => store.RenewAsync(key, MakeTicket(sub: "victim", sessionId: "sid-new", loginId: "login-b")));

        Assert.Equal("attacker", (await store.RetrieveAsync(key))!.Principal.FindFirst("sub")?.Value);
    }

    // -- Sliding renewal against refreshed tokens ----------------------------------------------

    [Fact]
    public async Task RenewAsync_FromACopyOlderThanTheStoredTokens_KeepsTheStoredTokens()
    {
        // Sliding renewal writes back the ticket as the request read it on arrival. After a token
        // refresh in between, that copy holds a refresh token the IdP has already replaced.
        var (store, _) = CreateStore();
        var now = DateTimeOffset.UtcNow;
        var beforeRefresh = MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(-1), refreshToken: "rt-old");
        var key = await store.StoreAsync(beforeRefresh);

        var afterRefresh = Refreshed(MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(30), refreshToken: "rt-new"));
        await store.RenewAsync(key, afterRefresh);

        var slidingCopy = MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(-1), refreshToken: "rt-old");
        var slidExpiry = now.AddHours(3);
        slidingCopy.Properties.ExpiresUtc = slidExpiry;
        await store.RenewAsync(key, slidingCopy);

        var stored = await store.RetrieveAsync(key);
        Assert.Equal("rt-new", stored!.Properties.GetTokenValue("refresh_token"));
        // The renewal itself still takes effect.
        Assert.Equal(slidExpiry.ToUnixTimeSeconds(), stored.Properties.ExpiresUtc!.Value.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task RenewAsync_FromARefreshWhoseTokenExpiresEarlier_ReplacesTheStoredTokens()
    {
        // A refresh forced by a 401 two minutes into a 90-minute token gets a 60-minute one: the
        // IdP's choice. Its tokens replace the stored ones all the same.
        var (store, _) = CreateStore();
        var now = DateTimeOffset.UtcNow;
        var key = await store.StoreAsync(
            MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(88), refreshToken: "rt-old"));

        await store.RenewAsync(
            key, Refreshed(MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(60), refreshToken: "rt-new")));

        Assert.Equal("rt-new", (await store.RetrieveAsync(key))!.Properties.GetTokenValue("refresh_token"));
    }

    [Fact]
    public async Task RenewAsync_FromACopyTakenAfterTheRefresh_ReplacesTheStoredOnes()
    {
        var (store, _) = CreateStore();
        var now = DateTimeOffset.UtcNow;
        var key = await store.StoreAsync(
            MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(-1), refreshToken: "rt-old"));
        await store.RenewAsync(
            key, Refreshed(MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(30), refreshToken: "rt-new")));

        var copy = (await store.RetrieveAsync(key))!;
        copy.Properties.ExpiresUtc = now.AddHours(3);
        await store.RenewAsync(key, copy);

        var stored = await store.RetrieveAsync(key);
        Assert.Equal("rt-new", stored!.Properties.GetTokenValue("refresh_token"));
        Assert.Equal(now.AddHours(3).ToUnixTimeSeconds(), stored.Properties.ExpiresUtc!.Value.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task RenewAsync_OfATicketThatNamesNoSignIn_IsNotTreatedAsAnOlderCopy()
    {
        var (store, _) = CreateStore();
        var now = DateTimeOffset.UtcNow;
        var key = await store.StoreAsync(
            Refreshed(MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(30), refreshToken: "rt-a")));

        await store.RenewAsync(
            key, MakeTicket("user-1", "sid-1", loginId: null, tokenExpiresAt: now.AddMinutes(5), refreshToken: "rt-b"));

        Assert.Equal("rt-b", (await store.RetrieveAsync(key))!.Properties.GetTokenValue("refresh_token"));
    }

    [Fact]
    public async Task RenewAsync_FromAnOlderCopy_KeepsThePrincipalTheRefreshUpdated()
    {
        // A refresh may update the principal from a new id_token (a role revoked at the IdP). A
        // sliding renewal's copy still holds the principal from before: it must not bring the
        // revoked role back.
        var (store, _) = CreateStore();
        var now = DateTimeOffset.UtcNow;
        var key = await store.StoreAsync(WithRole(
            MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(-1), refreshToken: "rt-old"), "admin"));
        var slidingCopy = (await store.RetrieveAsync(key))!;

        var refreshed = RefreshedCopy((await store.RetrieveAsync(key))!, "rt-new");
        await store.RenewAsync(key, new AuthenticationTicket(
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "user-1")], "TestScheme")), refreshed.Properties, "TestScheme"));

        slidingCopy.Properties.ExpiresUtc = now.AddHours(3);
        await store.RenewAsync(key, slidingCopy);

        var stored = (await store.RetrieveAsync(key))!;
        Assert.Null(stored.Principal.FindFirst("role"));
        Assert.Equal("rt-new", stored.Properties.GetTokenValue("refresh_token"));
        Assert.Equal(now.AddHours(3).ToUnixTimeSeconds(), stored.Properties.ExpiresUtc!.Value.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task RenewAsync_FromAnOlderCopyTheAppChanged_AfterARefreshThatUpdatedThePrincipal_KeepsTheRefreshedPrincipal()
    {
        // Both changed the principal since the copy was read: no telling which claims are
        // current. The one the IdP vouched for last stays.
        var (store, _) = CreateStore();
        var now = DateTimeOffset.UtcNow;
        var key = await store.StoreAsync(MakeTicket("user-1", "sid-1", "login-a", tokenExpiresAt: now.AddMinutes(-1), refreshToken: "rt-old"));
        var readBeforeRefresh = (await store.RetrieveAsync(key))!;

        var refreshed = RefreshedCopy((await store.RetrieveAsync(key))!, "rt-new");
        await store.RenewAsync(key, WithRole(refreshed, "from-idp"));

        await store.RenewAsync(key, WithRole(readBeforeRefresh, "from-app"));

        var stored = (await store.RetrieveAsync(key))!;
        Assert.Equal("from-idp", stored.Principal.FindFirst("role")?.Value);
        Assert.Equal("rt-new", stored.Properties.GetTokenValue("refresh_token"));
    }

    private static AuthenticationTicket RefreshedCopy(AuthenticationTicket ticket, string refreshToken)
    {
        ticket.Properties.UpdateTokenValue("refresh_token", refreshToken);
        return Refreshed(ticket);
    }

    private static AuthenticationTicket WithRole(AuthenticationTicket ticket, string role)
    {
        var identity = new ClaimsIdentity(ticket.Principal.Claims, "TestScheme");
        identity.AddClaim(new Claim("role", role));
        return new AuthenticationTicket(new ClaimsPrincipal(identity), ticket.Properties, ticket.AuthenticationScheme);
    }

    private static AuthenticationTicket Refreshed(AuthenticationTicket ticket)
    {
        DistributedCacheTicketStore.AdvanceTokenGeneration(ticket.Properties);
        return ticket;
    }

    [Theory]
    [InlineData("new", null, "new")]
    [InlineData(null, "legacy", null)]
    [InlineData("new", "legacy", "new")]
    [InlineData(null, null, null)]
    [InlineData("", null, null)]
    public void GetSessionId_ReadsTheCurrentKeyOnly(string? current, string? legacy, string? expected)
    {
        var properties = new AuthenticationProperties();
        if (current is not null) properties.Items[".porta.session_id"] = current;
        if (legacy is not null) properties.Items[".bff.session_id"] = legacy;

        Assert.Equal(expected, DistributedCacheTicketStore.GetSessionId(properties));
        Assert.Null(DistributedCacheTicketStore.GetSessionId(null));
    }

    // -- Tickets are encrypted for their key ---------------------------------------------------

    [Fact]
    public async Task TicketBlobCopiedToAnotherKey_DoesNotDecryptThere()
    {
        // Someone with write access to the cache, but without the Data Protection keys, copies
        // the victim's ticket over their own. Their valid cookie must not resolve to it.
        var (store, cache) = CreateStore();
        var victimKey = await store.StoreAsync(MakeTicket(sub: "victim", sessionId: "sid-victim"));
        var attackerKey = await store.StoreAsync(MakeTicket(sub: "attacker", sessionId: "sid-attacker"));

        var victimBlob = await cache.GetAsync("porta:auth_ticket:" + victimKey, TestContext.Current.CancellationToken);
        await cache.SetAsync(
            "porta:auth_ticket:" + attackerKey, victimBlob!, new DistributedCacheEntryOptions(), TestContext.Current.CancellationToken);

        Assert.Null(await store.RetrieveAsync(attackerKey));
        Assert.Equal("victim", (await store.RetrieveAsync(victimKey))!.Principal.FindFirst("sub")?.Value);
    }

    [Theory]
    [InlineData("porta:auth_ticket:", "porta")]
    [InlineData("shop:auth_ticket:", "shop")]
    public async Task TicketOfAnotherApplicationOn06_UnderTheSameSessionId_IsLeftAlone(string prefix, string keyNamespace)
    {
        // Another application on the same cache, still on 0.6, keeps its ticket under the default
        // key - and the session id is the IdP's sid, shared by every client of one SSO session.
        // Its Data Protection keys differ from this application's.
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var store = new DistributedCacheTicketStore(
            cache,
            new EphemeralDataProtectionProvider(),
            Options.Create(new TicketStoreOptions { CacheKeyPrefix = prefix, KeyNamespace = keyNamespace }),
            NullLogger<DistributedCacheTicketStore>.Instance);
        var otherApplication = new EphemeralDataProtectionProvider();

        await WriteTicketAs06Async(cache, otherApplication, "sid-1");
        await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-b"));
        Assert.NotNull(await cache.GetAsync("porta:auth_ticket:sid-1", TestContext.Current.CancellationToken));

        await store.RemoveBySessionIdAsync("sid-1");
        Assert.NotNull(await cache.GetAsync("porta:auth_ticket:sid-1", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task StoreAsync_RemovingTheSupersededTicketFails_ThatTicketStaysReachableBySessionId()
    {
        // The sign-in fails on a cache error. The earlier ticket still authenticates its cookie,
        // so the session id must still lead to it: moved to the new ticket first, the pointer
        // would name a ticket nobody holds a cookie for, and a back-channel logout would remove
        // that one and report success.
        var (store, cache) = CreateRecordingStore(ReplacingEveryEarlierSignIn());
        var first = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-a"));

        cache.ThrowOnRemoveOf = "porta:auth_ticket:" + first;
        await Assert.ThrowsAsync<InvalidOperationException>(
            () => store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-b")));

        Assert.Equal(first, await cache.GetStringAsync("porta:session_ticket:sid-1", TestContext.Current.CancellationToken));

        cache.ThrowOnRemoveOf = null;
        await store.RemoveBySessionIdAsync("sid-1");
        Assert.Null(await store.RetrieveAsync(first));
    }

    private static Task WriteTicketAs06Async(
        IDistributedCache cache, IDataProtectionProvider protection, string sessionId, string prefix = "porta:auth_ticket:")
    {
        var ticket = MakeTicket(sub: "user-1");
        ticket.Properties.Items[".bff.session_id"] = sessionId;
        var blob = protection.CreateProtector("Porta.AuthTickets.v1").Protect(TicketSerializer.Default.Serialize(ticket));
        return cache.SetAsync(prefix + sessionId, blob, new DistributedCacheEntryOptions());
    }

    [Fact]
    public async Task StoreAsync_KeyIsRandomAndLong()
    {
        var (store, _) = CreateStore();

        var key = await store.StoreAsync(MakeTicket(sub: "user-1"));

        // 32 random bytes, hex.
        Assert.Equal(64, key.Length);
        Assert.All(key, c => Assert.True(Uri.IsHexDigit(c)));
    }

    [Fact]
    public async Task RetrieveAsync_DecryptFailure_ReturnsNullDoesNotThrow()
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var protectorA = new EphemeralDataProtectionProvider();
        var protectorB = new EphemeralDataProtectionProvider(); // different keys

        var optionsA = Options.Create(new TicketStoreOptions());
        var storeA = new DistributedCacheTicketStore(cache, protectorA, optionsA, NullLogger<DistributedCacheTicketStore>.Instance);
        var key = await storeA.StoreAsync(MakeTicket(sub: "user-1"));

        // Now try to read it back with a *different* protector - should fail to
        // decrypt and return null without throwing.
        var optionsB = Options.Create(new TicketStoreOptions());
        var storeB = new DistributedCacheTicketStore(cache, protectorB, optionsB, NullLogger<DistributedCacheTicketStore>.Instance);

        var result = await storeB.RetrieveAsync(key);

        Assert.Null(result);
    }

    // The cookie handler's sliding renewal only rewrites the ticket; RenewAsync must
    // also slide the session metadata and sub/email revocation indexes, otherwise they
    // expire while the session is alive and sub/email-based revocation terminates
    // nothing (H1).
    [Fact]
    public async Task RenewAsync_SlidesSessionMetadataAndRevocationIndexTtls()
    {
        var (store, cache) = CreateRecordingStore();
        await SeedSessionMetadataAsync(cache, sessionId: "sid-1", userId: "user-1", email: "user@example.com");

        await store.RenewAsync("ticket-key-1", MakeTicket(sub: "user-1", sessionId: "sid-1"));

        Assert.Contains("porta:session_meta:sid-1", cache.Refreshed);
        Assert.Contains("porta:sub_sessions:user-1", cache.Refreshed);
        Assert.Contains("porta:email_sessions:user@example.com", cache.Refreshed);
    }

    [Fact]
    public async Task RenewAsync_MetadataWithoutEmail_RefreshesSubjectIndexOnly()
    {
        var (store, cache) = CreateRecordingStore();
        await SeedSessionMetadataAsync(cache, sessionId: "sid-1", userId: "user-1", email: null);

        await store.RenewAsync("ticket-key-1", MakeTicket(sub: "user-1", sessionId: "sid-1"));

        Assert.Contains("porta:sub_sessions:user-1", cache.Refreshed);
        Assert.DoesNotContain(cache.Refreshed, k => k.StartsWith("porta:email_sessions:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task RenewAsync_NoSessionMetadata_StoresTicketWithoutRefreshing()
    {
        var (store, cache) = CreateRecordingStore();

        await store.RenewAsync("sid-unknown", MakeTicket(sub: "user-1"));

        Assert.Empty(cache.Refreshed);
        Assert.NotNull(await store.RetrieveAsync("sid-unknown"));
    }

    [Fact]
    public async Task RenewAsync_RevocationRefreshFailure_StillStoresTicket()
    {
        var (store, cache) = CreateRecordingStore();
        await SeedSessionMetadataAsync(cache, sessionId: "sid-1", userId: "user-1", email: "user@example.com");
        cache.ThrowOnRefresh = true;

        await store.RenewAsync("ticket-key-1", MakeTicket(sub: "user-1", sessionId: "sid-1"));

        Assert.NotNull(await store.RetrieveAsync("ticket-key-1"));
    }

    /// <summary>
    /// Options under which no two sign-ins count as concurrent: every sign-in replaces the
    /// earlier one of its session, as one does that completes more than a moment later.
    /// </summary>
    private static IOptions<TicketStoreOptions> ReplacingEveryEarlierSignIn() =>
        Options.Create(new TicketStoreOptions());

    private static (DistributedCacheTicketStore store, RefreshRecordingCache cache) CreateRecordingStore(IOptions<TicketStoreOptions>? options = null)
    {
        var cache = new RefreshRecordingCache(new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        var protector = new EphemeralDataProtectionProvider();
        options ??= Options.Create(new TicketStoreOptions());
        var store = new DistributedCacheTicketStore(cache, protector, options, NullLogger<DistributedCacheTicketStore>.Instance);
        return (store, cache);
    }

    private static Task SeedSessionMetadataAsync(IDistributedCache cache, string sessionId, string userId, string? email)
    {
        var metadata = new SessionInfo
        {
            SessionId = sessionId,
            UserId = userId,
            Email = email,
        };
        return cache.SetStringAsync("porta:session_meta:" + sessionId, JsonSerializer.Serialize(metadata));
    }

    private sealed class RefreshRecordingCache(IDistributedCache inner) : IDistributedCache
    {
        public List<string> Refreshed { get; } = [];
        public bool ThrowOnRefresh { get; set; }

        public byte[]? Get(string key) => inner.Get(key);
        public Task<byte[]?> GetAsync(string key, CancellationToken token = default) => inner.GetAsync(key, token);
        public void Set(string key, byte[] value, DistributedCacheEntryOptions options) => inner.Set(key, value, options);
        public Task SetAsync(string key, byte[] value, DistributedCacheEntryOptions options, CancellationToken token = default) => inner.SetAsync(key, value, options, token);
        public void Remove(string key) => inner.Remove(key);
        public string? ThrowOnRemoveOf { get; set; }

        public Task RemoveAsync(string key, CancellationToken token = default) =>
            string.Equals(key, ThrowOnRemoveOf, StringComparison.Ordinal)
                ? Task.FromException(new InvalidOperationException("Simulated cache outage"))
                : inner.RemoveAsync(key, token);

        public void Refresh(string key) => RecordRefresh(key);
        public Task RefreshAsync(string key, CancellationToken token = default)
        {
            RecordRefresh(key);
            return inner.RefreshAsync(key, token);
        }

        private void RecordRefresh(string key)
        {
            if (ThrowOnRefresh)
            {
                throw new InvalidOperationException("Simulated cache outage");
            }
            Refreshed.Add(key);
        }
    }

    // -- A removed ticket is not written back ------------------------------------------------

    [Fact]
    public async Task RenewAsync_AfterTheTicketWasRemoved_DoesNotWriteItBack()
    {
        // A request authenticates, the session is terminated (admin, back-channel, logout), and
        // the request then finishes with a sliding renewal of the ticket it still holds.
        var (store, _) = CreateStore();
        var ticket = MakeTicket(sub: "user-1");
        ticket.Properties.Items[".porta.session_id"] = "sid-1";
        ticket.Properties.Items[".porta.login_id"] = "login-a";
        var key = await store.StoreAsync(ticket);

        await store.RemoveAsync(key);
        await store.RenewAsync(key, ticket);

        Assert.Null(await store.RetrieveAsync(key));
    }

    [Fact]
    public async Task RenewAsync_ANewSignInUnderTheKeyOfARemovedOne_IsRefused()
    {
        // The sign-in callback removes the ticket of the cookie the request arrived with. A
        // cookie handler that had already read that cookie still asks for the old key.
        var (store, _) = CreateStore();
        var key = await store.StoreAsync(MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-a"));
        await store.RemoveAsync(key);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => store.RenewAsync(key, MakeTicket(sub: "user-1", sessionId: "sid-1", loginId: "login-b")));

        Assert.Null(await store.RetrieveAsync(key));
        Assert.Null(await store.RetrieveBySessionIdAsync("sid-1"));
    }

    [Fact]
    public async Task RemoveAsync_OfATicketThatNamesNoSignIn_LeavesNoMarker()
    {
        // Without a login id the marker would match every other such ticket written under the
        // key later, and all their writes would be dropped.
        var (store, cache) = CreateStore();
        await store.RenewAsync("key-1", MakeTicket(sub: "user-1"));

        await store.RemoveAsync("key-1");
        Assert.Null(await cache.GetAsync("porta:auth_ticket_revoked:key-1", TestContext.Current.CancellationToken));

        await store.RenewAsync("key-1", MakeTicket(sub: "user-1"));
        Assert.NotNull(await store.RetrieveAsync("key-1"));
    }

    // -- Key namespace ------------------------------------------------------------------------

    [Fact]
    public async Task KeyNamespace_IsUsedForEveryEntryTheStoreTouches()
    {
        // Two BFFs on one cache with the same IdP see the same sid; without separate namespaces
        // each overwrites and deletes the other's ticket and session record.
        var cache = new RefreshRecordingCache(new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())));
        var store = new DistributedCacheTicketStore(
            cache,
            new EphemeralDataProtectionProvider(),
            Options.Create(new TicketStoreOptions { CacheKeyPrefix = "shop:auth_ticket:", KeyNamespace = "shop" }),
            NullLogger<DistributedCacheTicketStore>.Instance);
        await cache.SetStringAsync(
            "shop:session_meta:sid-1",
            JsonSerializer.Serialize(new SessionInfo { SessionId = "sid-1", UserId = "user-1" }),
            TestContext.Current.CancellationToken);

        var ticket = MakeTicket(sub: "user-1");
        ticket.Properties.Items[".porta.session_id"] = "sid-1";
        ticket.Properties.Items[".porta.login_id"] = "login-a";
        var key = await store.StoreAsync(ticket);

        Assert.NotNull(await cache.GetAsync("shop:auth_ticket:" + key, TestContext.Current.CancellationToken));
        Assert.Null(await cache.GetAsync("porta:auth_ticket:" + key, TestContext.Current.CancellationToken));
        Assert.Equal(key, await cache.GetStringAsync("shop:session_ticket:sid-1", TestContext.Current.CancellationToken));
        Assert.Null(await cache.GetAsync("porta:session_ticket:sid-1", TestContext.Current.CancellationToken));
        Assert.Contains("shop:session_meta:sid-1", cache.Refreshed);
        Assert.Contains("shop:sub_sessions:user-1", cache.Refreshed);

        await store.RemoveAsync(key);
        Assert.NotNull(await cache.GetAsync("shop:auth_ticket_revoked:" + key, TestContext.Current.CancellationToken));
        Assert.Null(await cache.GetAsync("shop:session_ticket:sid-1", TestContext.Current.CancellationToken));
    }

    private static (DistributedCacheTicketStore store, IDistributedCache cache, IDataProtectionProvider protection) CreateStoreWithProtection()
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var protection = new EphemeralDataProtectionProvider();
        var store = new DistributedCacheTicketStore(
            cache, protection, Options.Create(new TicketStoreOptions()), NullLogger<DistributedCacheTicketStore>.Instance);
        return (store, cache, protection);
    }

    private static (DistributedCacheTicketStore store, IDistributedCache cache) CreateStore(IOptions<TicketStoreOptions>? options = null)
    {
        var cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var protector = new EphemeralDataProtectionProvider();
        options ??= Options.Create(new TicketStoreOptions());
        var store = new DistributedCacheTicketStore(cache, protector, options, NullLogger<DistributedCacheTicketStore>.Instance);
        return (store, cache);
    }

    private static AuthenticationTicket MakeTicket(
        string sub, string? sessionId = null, string? loginId = null, DateTimeOffset? tokenExpiresAt = null, string? refreshToken = null)
    {
        var identity = new ClaimsIdentity(authenticationType: "TestScheme");
        identity.AddClaim(new Claim("sub", sub));
        var principal = new ClaimsPrincipal(identity);
        var properties = new AuthenticationProperties();
        properties.ExpiresUtc = DateTimeOffset.UtcNow.AddHours(1);
        if (sessionId is not null) properties.Items[".porta.session_id"] = sessionId;
        if (loginId is not null) properties.Items[".porta.login_id"] = loginId;
        if (tokenExpiresAt is not null)
        {
            properties.StoreTokens(
            [
                new AuthenticationToken { Name = "refresh_token", Value = refreshToken ?? "rt" },
                new AuthenticationToken { Name = "expires_at", Value = tokenExpiresAt.Value.ToString("o", System.Globalization.CultureInfo.InvariantCulture) },
            ]);
        }
        return new AuthenticationTicket(principal, properties, "TestScheme");
    }
}
