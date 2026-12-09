using System.Security.Claims;

using b17s.Porta.Auth;
using b17s.Porta.Auth.Discovery;
using b17s.Porta.Auth.Providers;
using b17s.Porta.Auth.Sessions;
using b17s.Porta.Auth.Tokens;
using b17s.Porta.Configuration;
using b17s.Porta.Services;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

using Polly;

namespace b17s.Porta.Extensions;

/// <summary>
/// Extension methods for registering BFF authentication services.
/// </summary>
public static class AuthenticationServiceExtensions
{
    /// <summary>
    /// Adds the full BFF authentication pipeline:
    /// <list type="bullet">
    ///   <item>ASP.NET Core Cookie + OpenIdConnect schemes (the framework handles state/nonce/PKCE/code-exchange/id_token validation).</item>
    ///   <item>Server-side ticket storage via <see cref="DistributedCacheTicketStore"/> - cookies carry only an opaque ticket id; tokens live in <see cref="Microsoft.Extensions.Caching.Distributed.IDistributedCache"/>, encrypted via <see cref="IDataProtector"/>.</item>
    ///   <item>Custom token services: refresh, revocation (RFC 7009), exchange (RFC 8693), API token caching.</item>
    ///   <item>Auto-refresh of access tokens before expiry via <see cref="IAccessTokenRefreshService"/>.</item>
    ///   <item>Session management (admin force-logout, back-channel logout).</item>
    /// </list>
    /// Requires an <see cref="Microsoft.Extensions.Caching.Distributed.IDistributedCache"/> registration. In production
    /// use Redis/Valkey via Aspire (<c>builder.AddRedisDistributedCache("cache")</c>) or
    /// <c>services.AddStackExchangeRedisCache()</c>. For development falls back to an
    /// in-memory cache via <c>AddDistributedMemoryCache()</c>.
    /// <para/>
    /// This method is idempotent: calling it more than once (in either overload) applies
    /// the additional options binding through the options pipeline but registers the
    /// authentication schemes and services only once.
    /// </summary>
    /// <param name="services">The service collection</param>
    /// <param name="configuration">The configuration root to bind <see cref="SessionAuthenticationConfiguration"/> from</param>
    /// <param name="configSectionName">Name of the configuration section to bind. Defaults to <c>"SessionAuthentication"</c></param>
    /// <returns>The service collection for chaining</returns>
    public static IServiceCollection AddPortaAuthentication(
        this IServiceCollection services,
        IConfiguration configuration,
        string configSectionName = "SessionAuthentication")
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);

        services.Configure<SessionAuthenticationConfiguration>(configuration.GetSection(configSectionName));

        return services.AddPortaAuthenticationCore();
    }

    /// <summary>
    /// Adds the full BFF authentication pipeline using an action to configure
    /// <see cref="SessionAuthenticationConfiguration"/>. Use this overload when callers
    /// want to bind options imperatively (or have already called
    /// <c>services.Configure&lt;SessionAuthenticationConfiguration&gt;(...)</c> elsewhere).
    /// </summary>
    /// <remarks>
    /// Single source of truth: every consumer - including the cookie/OIDC handlers and the
    /// token <see cref="HttpClient"/> - resolves <c>IOptions&lt;SessionAuthenticationConfiguration&gt;</c>.
    /// No registration-time snapshot is captured, so external
    /// <c>Configure&lt;T&gt;</c>/<c>PostConfigure&lt;T&gt;</c> composition is honored everywhere.
    /// </remarks>
    /// <param name="services">The service collection</param>
    /// <param name="configureOptions">Optional action to configure <see cref="SessionAuthenticationConfiguration"/>; pass <see langword="null"/> when options are bound elsewhere</param>
    /// <returns>The service collection for chaining</returns>
    public static IServiceCollection AddPortaAuthentication(
        this IServiceCollection services,
        Action<SessionAuthenticationConfiguration>? configureOptions = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        if (configureOptions is not null)
        {
            services.Configure(configureOptions);
        }

        return services.AddPortaAuthenticationCore();
    }

    /// <summary>
    /// Shared registration body for both <see cref="AddPortaAuthentication(IServiceCollection, IConfiguration, string)"/>
    /// and <see cref="AddPortaAuthentication(IServiceCollection, Action{SessionAuthenticationConfiguration}?)"/>.
    /// All startup-time wiring (cookie names, OIDC scheme options, resilience timeouts) binds
    /// lazily from the composed <c>IOptions&lt;SessionAuthenticationConfiguration&gt;</c> pipeline
    /// rather than an eager snapshot, so it reflects every <c>Configure</c>/<c>PostConfigure</c>
    /// the consumer registered, in any order.
    /// </summary>
    private static IServiceCollection AddPortaAuthenticationCore(
        this IServiceCollection services)
    {
        // Idempotency guard: a second pass would call AddCookie()/AddOpenIdConnect()
        // again - the duplicate scheme registration throws
        // "Scheme already exists: Cookies" at the first authentication resolve - and
        // would stack a second resilience handler on the named token HttpClient plus
        // duplicate every plain AddScoped descriptor (running SessionAuthProvider twice
        // per request through the composite). The Configure calls in the public overloads
        // run before this guard so repeated calls still compose through the options pipeline.
        if (services.Any(d => d.ServiceType == typeof(PortaAuthenticationMarker)))
        {
            return services;
        }

        services.AddSingleton<PortaAuthenticationMarker>();

        // Validate options up-front so a misconfigured BFF fails at boot rather than
        // on the first OIDC redirect. ValidateOnStart promotes validation from
        // "on first resolve" to "on host start" so the failure surfaces as a
        // startup error instead of a 500 on the first request that touches the
        // options.
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<SessionAuthenticationConfiguration>,
                SessionAuthenticationConfigurationValidator>());
        services.AddOptions<SessionAuthenticationConfiguration>().ValidateOnStart();

        AddInfrastructure(services);
        AddCookieAndOidcAuthentication(services);
        services.AddAuthenticationCore();
        services.AddTokenServices();
        services.AddSessionManagement();
        services.AddPortaOidcEndpoints();

        return services;
    }

    /// <summary>
    /// Registers infrastructure shared across the BFF auth pipeline:
    /// distributed-memory-cache fallback, ASP.NET Core session, data protection,
    /// and the custom <see cref="ITicketStore"/>.
    /// </summary>
    private static void AddInfrastructure(IServiceCollection services)
    {
        // Provide an in-memory distributed cache fallback when no real one is registered.
        // AddDistributedMemoryCache uses TryAddSingleton internally, so a previous
        // registration (e.g. AddStackExchangeRedisCache) wins - and a later one wins
        // too, because DI resolves the last IDistributedCache descriptor.
        services.AddDistributedMemoryCache();

        // Session, Data Protection and ticket-store options all bind from the composed
        // IOptions<SessionAuthenticationConfiguration> pipeline (deferred to options-build
        // time) rather than an eager registration-time snapshot, so external
        // Configure/PostConfigure of the configuration is honored.
        services.AddSession();
        services.AddOptions<Microsoft.AspNetCore.Builder.SessionOptions>()
            .Configure<IOptions<SessionAuthenticationConfiguration>>((options, cfg) =>
            {
                var config = cfg.Value;
                options.Cookie.Name = config.CookieName + ".session";
                options.Cookie.HttpOnly = config.Cookie.HttpOnly;
                options.Cookie.SecurePolicy = config.Cookie.SecurePolicy;
                options.Cookie.SameSite = config.Cookie.SameSite;
                options.IdleTimeout = TimeSpan.FromMinutes(config.SessionTimeoutInMin);
                options.Cookie.IsEssential = true;
            });

        // Data Protection is required by DistributedCacheTicketStore + revocation, so
        // register unconditionally. Persistence backends (Redis) should be layered on
        // top via Aspire or the consuming app.
        //
        // Application name and key lifetime belong to the app's Data Protection setup, which
        // other parts of the app share. Porta therefore only fills in what nobody decided:
        // an explicit SessionAuthentication:DataProtection value is applied, everything else
        // leaves a SetApplicationName(...) / SetDefaultKeyLifetime(...) of the app in place -
        // whether it was called before or after AddPortaAuthentication.
        services.AddDataProtection();
        services.AddOptions<DataProtectionOptions>()
            .Configure<IOptions<SessionAuthenticationConfiguration>, IServiceProvider>((options, cfg, sp) =>
                options.ApplicationDiscriminator = ResolveApplicationDiscriminator(
                    cfg.Value.DataProtection.ApplicationName,
                    options.ApplicationDiscriminator,
                    sp.GetApplicationUniqueIdentifier()));
        services.AddOptions<KeyManagementOptions>()
            .Configure<IOptions<SessionAuthenticationConfiguration>>((options, cfg) =>
            {
                if (cfg.Value.DataProtection.KeyLifetimeDays is { } days)
                {
                    options.NewKeyLifetime = TimeSpan.FromDays(days);
                }
            });

        // Always register the ticket store + its options. Cookies carry only an
        // opaque id; tokens live server-side.
        services.AddOptions<TicketStoreOptions>()
            .Configure<IOptions<SessionAuthenticationConfiguration>>((opts, cfg) =>
            {
                opts.DefaultSlidingExpiration = TimeSpan.FromMinutes(cfg.Value.SessionTimeoutInMin);

                // One namespace for every session entry in the cache (ticket, session record,
                // indexes), taken from SessionKeys.Prefix. A ticket prefix the consumer set
                // explicitly is left alone.
                var keyNamespace = SessionCacheKeys.Namespace(cfg.Value);
                opts.KeyNamespace = keyNamespace;
                if (opts.CacheKeyPrefix == TicketStoreOptions.DefaultCacheKeyPrefix)
                {
                    opts.CacheKeyPrefix = SessionCacheKeys.TicketPrefix(keyNamespace);
                }
            });
        services.AddSingleton<ITicketStore, DistributedCacheTicketStore>();

        // Refresh-lock auto-pick, deferred to first resolve so it observes the
        // *effective* IDistributedCache rather than a registration-time snapshot
        // (consumers may register Redis before or after AddPortaAuthentication).
        // A consumer-provided IRefreshLock always wins: TryAdd skips this factory
        // when one is already registered, and a later consumer registration
        // shadows it because DI resolves the last descriptor. Effective cache is
        // the in-memory fallback → in-process registry (correct for
        // single-instance dev/test); anything else → IDistributedCache-backed
        // lock (HA-safe by default). The startup check enforces that an HA
        // deployment without a proper distributed lock is either explicitly
        // acknowledged or refused.
        services.TryAddSingleton<IRefreshLock>(sp =>
            sp.GetRequiredService<IDistributedCache>() is MemoryDistributedCache
                ? ActivatorUtilities.CreateInstance<RefreshLockRegistry>(sp)
                : ActivatorUtilities.CreateInstance<DistributedCacheRefreshLock>(sp));

        // HA-readiness check: emit a single startup warning if the consumer hasn't
        // registered shared distributed cache or shared Data Protection persistence.
        // Both are HA-fatal: without them, running >1 replica behind a load balancer
        // will produce sign-in failures and cookies that don't decrypt cross-instance.
        // All signals are derived from the built container inside StartAsync
        // (effective IDistributedCache / IRefreshLock / marker registrations), so
        // consumer registration order relative to AddPortaAuthentication doesn't matter.
        services.AddHostedService<HaConfigurationStartupCheck>();

        // Transport-security downgrade guard: refuse to start (outside Development) when the
        // operator has loosened a secure default - SecurePolicy != Always or
        // RequireHttpsMetadata == false - either of which exposes the cookie / OIDC metadata
        // over plaintext HTTP. Reads IOptions<SessionAuthenticationConfiguration> (the effective
        // bound options) rather than the snapshot, since the OIDC path binds via Configure<>.
        services.AddHostedService<CookieSecurityStartupCheck>();
    }

    /// <summary>
    /// Registers ASP.NET Core's cookie + OpenIdConnect handlers and wires the
    /// <c>OnTokenValidated</c> event to <see cref="ISessionManagementService.RegisterSessionAsync"/>.
    /// </summary>
    private static void AddCookieAndOidcAuthentication(IServiceCollection services)
    {
        // Registered before AddOpenIdConnect so that it runs before the handler's own
        // post-configuration, which would otherwise have created the backchannel already. This
        // is the client that redeems the authorization code - client secret and code verifier in
        // the form - and calls UserInfo.
        services.AddOptions<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme)
            .PostConfigure(options => options.Backchannel ??= CreateIdpBackchannel(
                options.BackchannelHttpHandler, options.BackchannelTimeout));

        services.AddAuthentication(options =>
        {
            options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            options.DefaultChallengeScheme = ChallengeDispatchHandler.SchemeName;
            options.DefaultForbidScheme = ChallengeDispatchHandler.SchemeName;
            options.DefaultSignOutScheme = OpenIdConnectDefaults.AuthenticationScheme;
        })
        .AddCookie()
        .AddOpenIdConnect()
        .AddScheme<AuthenticationSchemeOptions, ChallengeDispatchHandler>(
            ChallengeDispatchHandler.SchemeName,
            options => options.ForwardAuthenticate = CookieAuthenticationDefaults.AuthenticationScheme);

        // Bind the cookie handler options from the composed configuration pipeline plus the
        // resolved ITicketStore. Deferring to options-build time (instead of an eager snapshot)
        // means external Configure/PostConfigure of SessionAuthenticationConfiguration is honored.
        services.AddOptions<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme)
            .Configure<IOptions<SessionAuthenticationConfiguration>, ITicketStore>((opts, cfg, store) =>
            {
                var config = cfg.Value;
                opts.Cookie.Name = config.CookieName;
                opts.Cookie.HttpOnly = config.Cookie.HttpOnly;
                opts.Cookie.SecurePolicy = config.Cookie.SecurePolicy;
                opts.Cookie.SameSite = config.Cookie.SameSite;
                opts.Cookie.IsEssential = true;
                opts.ExpireTimeSpan = TimeSpan.FromMinutes(config.Cookie.ExpireTimeSpanMinutes);
                opts.SlidingExpiration = config.Cookie.SlidingExpiration;

                // Server-side ticket storage: cookie carries only the opaque id.
                opts.SessionStore = store;
            });

        // Likewise bind the OpenIdConnect handler from the composed configuration. A prior
        // implementation snapshotted these values at registration, so callers using normal
        // Configure/PostConfigure composition could end up with an empty/default handler
        // (ClientId="", no Authority) while IOptions validated correctly.
        services.AddOptions<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme)
            .Configure<IOptions<SessionAuthenticationConfiguration>>((options, cfg) =>
            {
                var config = cfg.Value;
                options.Authority = config.Authority;
                options.ClientId = config.ClientId;
                options.ClientSecret = config.ClientSecret;
                options.RequireHttpsMetadata = config.RequireHttpsMetadata;
                options.ResponseType = "code";
                options.UsePkce = config.UsePkce;
                options.SaveTokens = true;
                options.GetClaimsFromUserInfoEndpoint = config.QueryUserInfoEndpoint;

                // The handler copies only a fixed set of UserInfo fields onto the principal, and
                // email_verified is not among them. Without it an address that only UserInfo
                // vouches for never counts as verified (see RegisterSessionAsync below).
                options.ClaimActions.MapUniqueJsonKey("email_verified", "email_verified");

                // The handler drops `iss` from the principal by default. It is what tells two
                // users with the same `sub` apart when the authority issues tokens for more
                // than one issuer (multi-tenant, federated) - per-user cache keys include it.
                options.ClaimActions.Remove("iss");

                options.Scope.Clear();
                foreach (var s in (config.Scope ?? "openid profile email").Split(' ', StringSplitOptions.RemoveEmptyEntries))
                {
                    options.Scope.Add(s);
                }

                // The signing scheme is the cookie scheme - this is what triggers
                // ITicketStore on successful sign-in.
                options.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
            })
            // Porta's event handlers are attached in PostConfigure and chain after whatever is
            // registered by then, so a consumer handler set through Configure - before or after
            // AddPortaAuthentication - is neither overwritten nor able to displace Porta's. A
            // consumer handler that answers the event (sets a result) keeps precedence.
            .PostConfigure(options =>
            {
                // A Configure that cleared it leaves the handler to create its own events object,
                // which would carry none of Porta's handlers.
                options.Events ??= new OpenIdConnectEvents();

                var tokenValidated = options.Events.OnTokenValidated;
                options.Events.OnTokenValidated = async context =>
                {
                    await tokenValidated(context);
                    if (context.Result is null)
                    {
                        await OnTokenValidatedAsync(context);
                    }
                };

                var ticketReceived = options.Events.OnTicketReceived;
                options.Events.OnTicketReceived = async context =>
                {
                    await ticketReceived(context);
                    if (context.Result is null)
                    {
                        await OnTicketReceivedAsync(context);
                    }
                };

                var redirectToIdentityProvider = options.Events.OnRedirectToIdentityProvider;
                options.Events.OnRedirectToIdentityProvider = async context =>
                {
                    await redirectToIdentityProvider(context);

                    // The scope actually requested - after any change a consumer handler made to
                    // the message - so the session's refresh grants ask for exactly what was
                    // granted. The properties are protected into the state after this event.
                    if (!string.IsNullOrEmpty(context.ProtocolMessage.Scope))
                    {
                        context.Properties.Items[AccessTokenRefreshService.SignInScopePropertyKey] = context.ProtocolMessage.Scope;
                    }
                };

                var remoteFailure = options.Events.OnRemoteFailure;
                options.Events.OnRemoteFailure = async context =>
                {
                    await remoteFailure(context);
                    if (context.Result is null)
                    {
                        await SignInFailureHandler.HandleAsync(context);
                    }
                };
            });

    }

    /// <summary>
    /// Called by the OIDC handler after id_token validation. Assigns the session id (and a
    /// per-login id) to the authentication properties, so the ticket store can point from it to
    /// the ticket and later handlers can read it. The session itself is registered in
    /// <see cref="OnTicketReceivedAsync"/>, once the principal is complete.
    /// </summary>
    private static Task OnTokenValidatedAsync(
        Microsoft.AspNetCore.Authentication.OpenIdConnect.TokenValidatedContext context)
    {
        // One value per sign-in, on every ticket - also where no session id is assigned below.
        // The ticket store tells a sign-in from an earlier one by it: a removed ticket is not
        // written back, and a renewal does not overwrite tokens refreshed in the meantime.
        context.Properties?.Items[DistributedCacheTicketStore.LoginIdPropertyKey] = Guid.NewGuid().ToString("N");

        var sp = context.HttpContext.RequestServices;
        if (sp.GetService<ISessionManagementService>() is null)
        {
            return Task.CompletedTask;
        }

        var principal = context.Principal;
        if (principal is null || string.IsNullOrEmpty(ResolveSubject(principal)))
        {
            return Task.CompletedTask;
        }

        // The cookie ticket id won't exist until SignInAsync runs (after this event).
        // Prefer the IdP-issued `sid` (per-login, addressable by back-channel logout),
        // otherwise mint a fresh per-login id. We deliberately do NOT fall back to
        // `sub`: it's stable across logins, so reusing it would collapse multiple
        // concurrent logins for one user onto a single metadata record.
        var sessionId = principal.FindFirst("sid")?.Value ?? Guid.NewGuid().ToString("N");

        // Stash the sessionId on the auth properties so that:
        //  1) DistributedCacheTicketStore can point from it to the ticket (the ticket itself
        //     is stored under a key of its own; see the remarks on that class), keeping
        //     metadata and ticket addressable by the same id, and
        //  2) AccessTokenRefreshService can sync rotated refresh tokens onto the
        //     same session metadata record.
        if (context.Properties is not null)
        {
            context.Properties.Items[DistributedCacheTicketStore.SessionIdPropertyKey] = sessionId;
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Called by the OIDC handler once the principal is complete, right before it signs the user
    /// in. Ends the session of the auth cookie the request arrived with, and registers the new
    /// session with <see cref="ISessionManagementService"/> so that admin force-logout and
    /// back-channel logout can reach it and revoke its tokens at the IdP.
    /// </summary>
    /// <remarks>
    /// This is the first point at which the principal is complete: the UserInfo endpoint is
    /// queried after <c>OnTokenValidated</c>, so an IdP that sends <c>email</c> /
    /// <c>email_verified</c> only from UserInfo would otherwise never get an email index entry.
    /// <para>
    /// Unlike the earlier events, an exception thrown here is not turned into a remote failure
    /// by the handler, so that is done explicitly.
    /// </para>
    /// </remarks>
    private static async Task OnTicketReceivedAsync(TicketReceivedContext context)
    {
        var httpContext = context.HttpContext;
        var sessionManagement = httpContext.RequestServices.GetService<ISessionManagementService>();
        var sessionId = DistributedCacheTicketStore.GetSessionId(context.Properties);

        try
        {
            await EndSessionOfRequestCookieAsync(context, sessionManagement, sessionId);

            if (sessionManagement is not null
                && context.Principal is not null
                && context.Properties is not null
                && sessionId is not null)
            {
                await RegisterSessionAsync(httpContext, sessionManagement, context.Principal, context.Properties, sessionId);
            }
        }
        catch (Exception ex) when (!ex.IsCanceledBy(httpContext.RequestAborted))
        {
            var failure = new RemoteFailureContext(context.HttpContext, context.Scheme, context.Options, ex)
            {
                Properties = context.Properties,
            };
            await context.Options.Events.RemoteFailure(failure);

            if (failure.Result is { Handled: true })
            {
                context.HandleResponse();
                return;
            }

            if (failure.Result is { Skipped: true })
            {
                context.SkipHandler();
                return;
            }

            throw new AuthenticationFailureException("An error was encountered while handling the remote login.", ex);
        }
    }

    // The claim under which the cookie handler keeps the ticket key in the cookie
    // (CookieAuthenticationHandler.SessionIdClaim, which is private).
    private const string CookieTicketKeyClaim = "Microsoft.AspNetCore.Authentication.Cookies-SessionId";

    /// <summary>
    /// Ends the session the request's auth cookie belongs to, before the new sign-in is stored.
    /// </summary>
    /// <remarks>
    /// The cookie handler signs in under the ticket key of the cookie the request arrived with,
    /// as long as that ticket still resolves - it only asks the store for a new key otherwise.
    /// The cookie on a sign-in callback is not necessarily the user's own: someone who signed in
    /// themselves, planted their cookie in another browser and sent that browser through the
    /// login would afterwards hold a cookie naming the other user's ticket. With the old ticket
    /// removed, the handler stores the new sign-in under a fresh key.
    /// </remarks>
    private static async Task EndSessionOfRequestCookieAsync(
        TicketReceivedContext context,
        ISessionManagementService? sessionManagement,
        string? newSessionId)
    {
        var httpContext = context.HttpContext;
        var cookieOptions = httpContext.RequestServices
            .GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>()
            .Get(context.Options.SignInScheme ?? CookieAuthenticationDefaults.AuthenticationScheme);

        if (cookieOptions.SessionStore is not { } store
            || string.IsNullOrEmpty(cookieOptions.Cookie.Name)
            || cookieOptions.CookieManager.GetRequestCookie(httpContext, cookieOptions.Cookie.Name) is not { Length: > 0 } cookie)
        {
            return;
        }

        var cookieTicket = cookieOptions.TicketDataFormat.Unprotect(cookie);
        if (cookieTicket?.Principal.FindFirst(CookieTicketKeyClaim)?.Value is not { Length: > 0 } ticketKey)
        {
            return;
        }

        var previous = await store.RetrieveAsync(ticketKey, httpContext, CancellationToken.None);
        if (previous is null)
        {
            return;
        }

        await store.RemoveAsync(ticketKey, httpContext, CancellationToken.None);

        // The session that ticket belonged to is over - no browser holds a cookie for it any
        // more - unless this sign-in continues it (same session id). Its record and index
        // entries go with it; its tokens are not revoked here, to keep an IdP round trip out of
        // the sign-in.
        if (sessionManagement is not null
            && DistributedCacheTicketStore.GetSessionId(previous.Properties) is { } previousSessionId
            && !string.Equals(previousSessionId, newSessionId, StringComparison.Ordinal))
        {
            await sessionManagement.TerminateSessionAsync(
                previousSessionId, revokeTokens: false, CancellationToken.None, reason: "superseded");
        }
    }

    private static string? ResolveSubject(ClaimsPrincipal principal) =>
        principal.FindFirst(ClaimTypes.NameIdentifier)?.Value
        ?? principal.FindFirst("sub")?.Value;

    private static async Task RegisterSessionAsync(
        HttpContext httpContext,
        ISessionManagementService sessionManagement,
        ClaimsPrincipal principal,
        AuthenticationProperties properties,
        string sessionId)
    {
        // `sub` is the primary identity key. It's the only OIDC claim guaranteed to be a
        // unique, stable, IdP-scoped identifier for the end user (OIDC Core §2). Without
        // it we have nothing safe to index sessions by - bail.
        var userId = ResolveSubject(principal);
        if (string.IsNullOrEmpty(userId))
        {
            return;
        }

        // Email is a *secondary* index, used only for admin lookups by address. We accept
        // it strictly when the IdP attests `email_verified=true`. We never fall back to
        // `preferred_username`: per OIDC Core §5.7 it is neither unique nor verified, so
        // using it as an email-index key would collide distinct users and let an
        // unverified account squat on another user's address.
        var email = principal.FindFirst(ClaimTypes.Email)?.Value
            ?? principal.FindFirst("email")?.Value;
        var emailVerified = principal.FindFirst("email_verified")?.Value;
        if (!string.Equals(emailVerified, "true", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(emailVerified, bool.TrueString, StringComparison.OrdinalIgnoreCase))
        {
            email = null;
        }

        // SaveTokens put the token-endpoint response on the properties.
        var refreshToken = properties.GetTokenValue("refresh_token");
        var encryptedRefreshToken = sessionManagement.ProtectRefreshToken(refreshToken);

        var ip = httpContext.Connection.RemoteIpAddress?.ToString();
        var userAgent = httpContext.Request.Headers.UserAgent.ToString();

        await sessionManagement.RegisterSessionAsync(
            sessionId,
            userId: userId,
            email: email,
            ipAddress: ip,
            userAgent: userAgent,
            encryptedRefreshToken: encryptedRefreshToken);
    }

    /// <summary>
    /// Decides the Data Protection application discriminator at the point Porta's configuration
    /// runs. An explicit Porta setting wins. Without one, a value the app set itself is kept;
    /// Porta's derived default only replaces the framework's host default
    /// (<paramref name="hostDefault"/>, the content-root path) or an unset value.
    /// </summary>
    internal static string ResolveApplicationDiscriminator(string configured, string? current, string? hostDefault)
    {
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured;
        }

        var setByApp = !string.IsNullOrEmpty(current) && !string.Equals(current, hostDefault, StringComparison.Ordinal);
        return setByApp ? current! : ResolveDataProtectionApplicationName(configured);
    }

    /// <summary>
    /// Resolves the Data Protection application name. An explicit non-empty
    /// config value wins; otherwise we derive a stable per-host name from the
    /// entry assembly so two unrelated BFFs on shared infrastructure don't
    /// collide on the purpose-string namespace. Falls back to <c>"Porta"</c> if
    /// the entry assembly can't be resolved (e.g. unit tests).
    /// </summary>
    internal static string ResolveDataProtectionApplicationName(string configured)
    {
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured;
        }

        var entry = System.Reflection.Assembly.GetEntryAssembly()?.GetName().Name;
        return string.IsNullOrWhiteSpace(entry) ? "Porta" : $"{entry}/Porta";
    }

    /// <summary>
    /// Adds core authentication providers and context services.
    /// </summary>
    private static IServiceCollection AddAuthenticationCore(
        this IServiceCollection services)
    {
        // Token storage (session-based with optional encryption)
        services.AddScoped<ITokenStorage, SessionTokenStorage>();

        // Register IReferenceTokenService for ReferenceTokenAuthProvider.
        // TryAdd so AddPortaReferenceTokenAuthentication (opt-in) doesn't double-register.
        services.TryAddSingleton<IReferenceTokenService, ReferenceTokenService>();

        // Authentication providers
        // SessionAuthProvider.RefreshAsync persists rotated tokens through the current request.
        services.AddHttpContextAccessor();
        services.AddScoped<SessionAuthProvider>();
        // ReferenceTokenAuthProvider delegates to the shared authenticator, so it must be
        // registered alongside the provider on this path too (TryAdd: AddPortaReferenceTokenAuthentication
        // may also register it).
        services.TryAddScoped<ReferenceTokenAuthenticator>();
        services.AddScoped<ReferenceTokenAuthProvider>();

        // Register SessionAuthProvider as a composable provider. Multiple providers
        // can be registered side-by-side (session + JWT + reference token + custom);
        // see CompositeAuthenticationProvider for resolution semantics.
        services.AddScoped<IAuthenticationProviderRegistration>(sp =>
            new AuthenticationProviderRegistration(sp.GetRequiredService<SessionAuthProvider>()));

        // Discovery service for OIDC configuration. TryAdd so a multi-frontend BFF that also calls
        // AddPortaReferenceTokenAuthentication (which registers the same service) ends up with a single
        // descriptor regardless of call order.
        services.TryAddSingleton<IDiscoveryService, DiscoveryService>();

        return services;
    }

    /// <summary>
    /// Registers the named <see cref="PortaHttpClients.Token"/> client and the startup check that
    /// guards it. Every path that talks to an IdP uses this client - the session flows, but also
    /// the client-credentials backend policy (AddPortaCore) and discovery for reference tokens -
    /// so each of those registrations calls this; without it they would silently fall back to the
    /// default HttpClient: no resilience pipeline, a 100 s timeout, redirects followed, cookies kept.
    /// Idempotent.
    /// </summary>
    internal static IServiceCollection AddPortaTokenHttpClient(this IServiceCollection services)
    {
        if (services.Any(d => d.ServiceType == typeof(PortaTokenHttpClientMarker)))
        {
            return services;
        }

        services.AddSingleton<PortaTokenHttpClientMarker>();

        // Add named HttpClient for token operations with resilience. No client.Timeout is
        // set here: AddStandardResilienceHandler resets HttpClient.Timeout to infinite and
        // owns all timeouts via AttemptTimeout/TotalRequestTimeout, which
        // ConfigureTokenResilience binds from the composed
        // IOptions<SessionAuthenticationConfiguration> pipeline (read at resolve /
        // options-build time) rather than an eager registration-time snapshot, so
        // external Configure/PostConfigure of the configuration is honored.
        services.AddHttpClient(PortaHttpClients.Token, client =>
        {
            // Token, revocation and discovery responses are a few kilobytes. The cap keeps a
            // broken or hostile endpoint from having an arbitrarily large body buffered.
            client.MaxResponseContentBufferSize = MaxIdpResponseBytes;
            client.DefaultRequestHeaders.Accept.Add(
                new System.Net.Http.Headers.MediaTypeWithQualityHeaderValue("application/json"));
        })
        .ConfigurePrimaryHttpMessageHandler(CreateIdpHandler)
        .AddStandardResilienceHandler()
        .Configure((options, sp) =>
        {
            // Configure resilience based on configuration
            var config = sp.GetRequiredService<IOptions<SessionAuthenticationConfiguration>>().Value;
            ConfigureTokenResilience(options, config.Resilience);
        });

        // Guard against the named-client registration getting out of sync with the
        // const string consumers resolve by. If the name is missing at startup,
        // IHttpClientFactory silently returns the default unconfigured client and
        // the standard resilience handler is bypassed for every auth call.
        services.AddHostedService<AuthHttpClientStartupCheck>();

        return services;
    }

    private sealed class PortaTokenHttpClientMarker;

    // Generous for a JWKS document with many keys, the largest response these clients read.
    internal const long MaxIdpResponseBytes = 4 * 1024 * 1024;

    /// <summary>
    /// Primary handler of the clients that talk to the IdP: token, revocation, introspection and
    /// discovery requests.
    /// </summary>
    internal static System.Net.Http.SocketsHttpHandler CreateIdpHandler() => new()
    {
        // A 307/308 makes the client repeat the request - form body included - at the new
        // location. That body carries the client secret, the refresh token, the client assertion
        // or the token being introspected; only the Authorization header is dropped on the way
        // to another origin. Endpoints come from the discovery document and are called as given.
        AllowAutoRedirect = false,

        // The handler is shared by every request; nothing an IdP sets as a cookie belongs on the
        // next one.
        UseCookies = false,
    };

    /// <summary>
    /// The client the OpenIdConnect and JwtBearer handlers make their own IdP calls with. Left
    /// alone, the handlers build one that follows redirects and keeps cookies. A handler the
    /// application set through <c>BackchannelHttpHandler</c> is used as given; a
    /// <c>Backchannel</c> it set is not replaced at all.
    /// </summary>
    internal static HttpClient CreateIdpBackchannel(HttpMessageHandler? handler, TimeSpan timeout)
    {
        var client = new HttpClient(handler ?? CreateIdpHandler())
        {
            Timeout = timeout,
            MaxResponseContentBufferSize = MaxIdpResponseBytes,
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("b17s.Porta");
        return client;
    }

    private static void AddTokenMetadataTransportCheck(this IServiceCollection services)
        => services.TryAddEnumerable(
            ServiceDescriptor.Singleton<Microsoft.Extensions.Hosting.IHostedService, TokenMetadataTransportStartupCheck>());

    /// <summary>
    /// Adds token services (refresh, exchange, revocation, introspection).
    /// </summary>
    private static IServiceCollection AddTokenServices(
        this IServiceCollection services)
    {
        services.AddPortaTokenHttpClient();

        // PortaCoreOptions is also registered by AddPortaCore; ensure the options
        // pipeline is wired here so AddPortaAuthentication standalone (no AddPortaCore)
        // still resolves the IOptions<PortaCoreOptions> dependency on
        // AccessTokenRefreshService / ApiTokenService for TokenRefreshSkew.
        // AddOptions<T>() is idempotent - any earlier Configure<PortaCoreOptions>(...)
        // wins.
        services.AddOptions<PortaCoreOptions>();

        // Register token services
        services.AddScoped<ITokenRefreshService, TokenRefreshService>();
        services.AddScoped<ITokenExchangeService, TokenExchangeService>();
        services.AddScoped<ITokenRevocationService, TokenRevocationService>();
        services.AddScoped<IApiTokenService, ApiTokenService>();
        // Refresh-lock registration is performed in AddInfrastructure; the
        // auto-pick is a resolve-time factory that observes the effective
        // IDistributedCache, so consumer registration order doesn't matter.
        services.AddScoped<IAccessTokenRefreshService>(sp => new AccessTokenRefreshService(
            sp.GetRequiredService<ITokenRefreshService>(),
            sp.GetRequiredService<IApiTokenService>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<AccessTokenRefreshService>>(),
            sp.GetRequiredService<IRefreshLock>(),
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<PortaCoreOptions>>(),
            sessionManagement: sp.GetService<ISessionManagementService>(),
            ticketStore: sp.GetService<Microsoft.AspNetCore.Authentication.Cookies.ITicketStore>(),
            metrics: sp.GetService<b17s.Porta.Telemetry.PortaMetrics>(),
            keyNamespace: SessionCacheKeys.Namespace(
                sp.GetService<Microsoft.Extensions.Options.IOptions<SessionAuthenticationConfiguration>>()?.Value)));

        return services;
    }

    /// <summary>
    /// Applies <see cref="TokenRefreshResilienceConfiguration"/> onto the standard
    /// resilience pipeline used by the token <see cref="HttpClient"/>.
    /// </summary>
    /// <remarks>
    /// <c>AddStandardResilienceHandler</c> installs a full pipeline (retry +
    /// circuit breaker + timeouts) whose strategies are always present. The
    /// <see cref="TokenRefreshResilienceConfiguration.EnableRetry"/> and
    /// <see cref="TokenRefreshResilienceConfiguration.EnableCircuitBreaker"/>
    /// flags therefore cannot remove a strategy - they must neutralize it. When a
    /// flag is <c>false</c> we explicitly disable that strategy with a
    /// <c>ShouldHandle</c> predicate that never matches (no outcome is retryable;
    /// no outcome counts as a circuit failure) so the documented opt-out actually
    /// takes effect instead of silently leaving the package defaults active.
    /// Setting <c>MaxRetryAttempts = 0</c> is not an option: Polly validates the
    /// strategy options (<c>[Range(1, ...)]</c>) when the pipeline is first built,
    /// so a zero would throw <c>OptionsValidationException</c> on the first token
    /// call.
    /// </remarks>
    internal static void ConfigureTokenResilience(
        HttpStandardResilienceOptions options,
        TokenRefreshResilienceConfiguration resilience)
    {
        options.AttemptTimeout.Timeout = TimeSpan.FromSeconds(resilience.RequestTimeoutSeconds);
        options.TotalRequestTimeout.Timeout = TimeSpan.FromSeconds(resilience.RequestTimeoutSeconds * 2);

        if (resilience.EnableRetry)
        {
            options.Retry.MaxRetryAttempts = resilience.MaxRetryAttempts;
            options.Retry.Delay = TimeSpan.FromSeconds(resilience.InitialDelaySeconds);
            options.Retry.UseJitter = resilience.UseJitter;

            // Requests that must be sent exactly once (the refresh grant) opt out per request.
            var isTransient = options.Retry.ShouldHandle;
            options.Retry.ShouldHandle = args =>
                args.Context.GetRequestMessage() is { } message
                    && message.Options.TryGetValue(TokenRefreshService.NoRetryOption, out var noRetry)
                    && noRetry
                        ? ValueTask.FromResult(false)
                        : isTransient(args);
        }
        else
        {
            // No retry strategy can be removed from the standard pipeline, so make
            // it a no-op: a predicate that never considers any outcome retryable
            // means the request is sent exactly once. MaxRetryAttempts stays at
            // its (valid) default - zeroing it fails Polly's range validation.
            options.Retry.ShouldHandle = static _ => PredicateResult.False();
        }

        if (resilience.EnableCircuitBreaker)
        {
            options.CircuitBreaker.FailureRatio = resilience.CircuitBreakerFailureRatio;
            options.CircuitBreaker.SamplingDuration = TimeSpan.FromSeconds(resilience.CircuitBreakerSamplingDurationSeconds);
            options.CircuitBreaker.MinimumThroughput = resilience.CircuitBreakerMinimumThroughput;
            options.CircuitBreaker.BreakDuration = TimeSpan.FromSeconds(resilience.CircuitBreakerBreakDurationSeconds);
        }
        else
        {
            // The circuit breaker cannot be removed either; a predicate that never
            // considers any outcome a failure keeps the circuit permanently closed.
            options.CircuitBreaker.ShouldHandle = static _ => PredicateResult.False();

            // The (inert) breaker is still validated: its sampling window must be at least twice
            // the attempt timeout, or the pipeline fails to build for RequestTimeoutSeconds > 15.
            var minimumSampling = TimeSpan.FromSeconds(resilience.RequestTimeoutSeconds * 2);
            if (options.CircuitBreaker.SamplingDuration < minimumSampling)
            {
                options.CircuitBreaker.SamplingDuration = minimumSampling;
            }
        }
    }

    /// <summary>
    /// Adds session management services for admin operations.
    /// </summary>
    private static IServiceCollection AddSessionManagement(
        this IServiceCollection services)
    {
        services.AddScoped<ISessionManagementService, SessionManagementService>();

        return services;
    }

    /// <inheritdoc cref="AddPortaReferenceTokenAuthentication"/>
    [Obsolete("Use AddPortaReferenceTokenAuthentication instead. This alias will be removed in 1.0.")]
    public static IServiceCollection AddReferenceTokenAuthentication(
        this IServiceCollection services,
        Action<ReferenceTokenAuthOptions> configureOptions,
        Action<HttpStandardResilienceOptions>? configureResilience = null)
        => services.AddPortaReferenceTokenAuthentication(configureOptions, configureResilience);

    /// <summary>
    /// Adds reference token authentication services (for API-to-API scenarios).
    /// </summary>
    /// <remarks>
    /// This method is idempotent: calling it more than once applies the additional
    /// <paramref name="configureOptions"/> through the options pipeline but registers
    /// the named <see cref="HttpClient"/>, services, and authentication provider only once.
    /// <para/>
    /// The named introspection <see cref="HttpClient"/> is registered via
    /// <see cref="ReferenceTokenServiceExtensions.AddPortaReferenceTokenService(IServiceCollection, Action{ReferenceTokenAuthOptions}?, Action{HttpClient}?, Action{HttpStandardResilienceOptions}?)"/>,
    /// whose standard resilience pipeline owns the effective timeouts
    /// (attempt timeout 10s, total request timeout 30s by default). If that method already
    /// registered the client, its resilience configuration wins and
    /// <paramref name="configureResilience"/> is not applied.
    /// </remarks>
    /// <param name="services">The service collection</param>
    /// <param name="configureOptions">Action to configure <see cref="ReferenceTokenAuthOptions"/></param>
    /// <param name="configureResilience">Optional action to configure the introspection client's resilience pipeline (timeouts, retries, circuit breaker)</param>
    /// <returns>The service collection for chaining</returns>
    public static IServiceCollection AddPortaReferenceTokenAuthentication(
        this IServiceCollection services,
        Action<ReferenceTokenAuthOptions> configureOptions,
        Action<HttpStandardResilienceOptions>? configureResilience = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);

        services.Configure(configureOptions);

        // Idempotency guard: a second call would duplicate the plain AddScoped
        // registration below, running the provider twice per request through the
        // composite. (The named introspection client is guarded separately inside
        // AddPortaReferenceTokenService.)
        if (services.Any(d => d.ServiceType == typeof(ReferenceTokenAuthenticationMarker)))
        {
            return services;
        }

        services.AddSingleton<ReferenceTokenAuthenticationMarker>();

        services.AddPortaTokenHttpClient();
        services.AddTokenMetadataTransportCheck();

        // Validate options up-front so a misconfigured BFF fails at boot - mirroring
        // the OIDC fail-at-boot posture - rather than rejecting every request at
        // introspection time (e.g. empty Authority). The runtime reads these options
        // via IOptionsMonitor.CurrentValue for hot reload; this covers the initial
        // snapshot only.
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<ReferenceTokenAuthOptions>,
                ReferenceTokenAuthOptionsValidator>());
        services.AddOptions<ReferenceTokenAuthOptions>().ValidateOnStart();

        // Delegate the named introspection HttpClient + IReferenceTokenService to the
        // single owner of that registration. A previous inline AddHttpClient here set
        // client.Timeout = 30s, which AddStandardResilienceHandler silently overrides
        // with an infinite timeout - the effective timeouts live in the resilience
        // pipeline, configurable via configureResilience. Sharing the registration also
        // prevents a consumer combining both entry points from nesting a second
        // resilience handler on the same named client.
        services.AddPortaReferenceTokenService(configureResilience: configureResilience);

        // ReferenceTokenService discovers the introspection endpoint via IDiscoveryService, which the
        // low-level AddPortaReferenceTokenService building block intentionally leaves to its consumer. A
        // reference-token-only BFF (provider or scheme) has no other path that registers it, so without
        // this the singleton introspection service can't be constructed and the BFF fails DI validation
        // at startup. TryAdd so it composes with the session/OIDC path that also registers it.
        services.TryAddSingleton<IDiscoveryService, DiscoveryService>();

        // Cached introspection verdicts are protected with Data Protection. A host that only
        // uses reference tokens has nothing else that registers it. Replicas need a shared key
        // ring to read each other's entries; without one each replica introspects for itself.
        services.AddDataProtection();

        // Shared introspection/binding/cache core. Used by both the provider (below) and the
        // PortaReferenceToken scheme; registering it here means either entry point works.
        services.TryAddScoped<ReferenceTokenAuthenticator>();

        services.TryAddScoped<ReferenceTokenAuthProvider>();
        services.AddScoped<IAuthenticationProviderRegistration>(sp =>
            new AuthenticationProviderRegistration(sp.GetRequiredService<ReferenceTokenAuthProvider>()));

        return services;
    }

    /// <summary>
    /// Registers reference-token (opaque token) authentication as a first-class ASP.NET Core
    /// authentication scheme (<see cref="PortaReferenceTokenDefaults.AuthenticationScheme"/>).
    /// Unlike <see cref="AddPortaReferenceTokenAuthentication"/> alone - which only resolves the backend
    /// <c>AuthContext</c> in-pipeline - this populates <see cref="Microsoft.AspNetCore.Http.HttpContext.User"/>
    /// via the standard authentication middleware, so <c>RequireAuth()</c> and the per-endpoint
    /// principal gate work for opaque tokens with no consumer-side auth code.
    /// </summary>
    /// <remarks>
    /// The scheme and the in-pipeline reference-token provider (<c>AddPortaReferenceTokenAuthentication</c>) share
    /// one authenticator, so an opaque token is introspected at most once per
    /// request. The scheme registers additively and becomes the default scheme only when no other
    /// default has been set, so a reference-token-only BFF needs nothing more while a multi-frontend BFF
    /// keeps its existing default (e.g. the cookie default from <c>AddPortaAuthentication</c>, so browser
    /// <c>RequireAuthorization</c> still redirects to OIDC login). When composing with cookie/OIDC or JWT
    /// bearer, register a policy scheme or <c>ForwardDefaultSelector</c> to pick per request, exactly as
    /// with any multi-scheme setup.
    /// <para/>
    /// Idempotent: the scheme is registered only once even if called more than once.
    /// </remarks>
    /// <param name="services">The service collection</param>
    /// <param name="configureOptions">Configures <see cref="ReferenceTokenAuthOptions"/> (authority, audiences, header, cache durations)</param>
    /// <param name="configureResilience">Optional resilience configuration for the introspection HttpClient</param>
    /// <returns>The service collection for chaining</returns>
    public static IServiceCollection AddPortaReferenceTokenScheme(
        this IServiceCollection services,
        Action<ReferenceTokenAuthOptions> configureOptions,
        Action<HttpStandardResilienceOptions>? configureResilience = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);

        // Reuse the existing wiring: options binding/validation, introspection HttpClient + service,
        // the shared authenticator, and the in-pipeline provider (so outbound AuthContext is
        // populated identically to the provider-only path).
        services.AddPortaReferenceTokenAuthentication(configureOptions, configureResilience);

        // Idempotency guard: a second AddScheme() for the same name throws at the first authenticate.
        if (services.Any(d => d.ServiceType == typeof(PortaReferenceTokenSchemeMarker)))
        {
            return services;
        }

        services.AddSingleton<PortaReferenceTokenSchemeMarker>();

        // Register the scheme additively (the AddScheme call forces no default), the same way
        // AddPortaJwtAuthentication registers the Bearer scheme, so it composes with cookie/OIDC and
        // JWT bearer in a multi-frontend BFF. NOTE: unlike the JWT path - which never sets a default
        // and relies on ASP.NET's single-scheme fallback - the PostConfigure below additionally
        // claims the default scheme when nothing else has, so a reference-token-only BFF needs no
        // ForwardDefaultSelector. The trade-off: in a JWT-then-reference-token composition where
        // neither path set a default, reference-token wins it - see the note on the PostConfigure.
        services.AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, PortaReferenceTokenHandler>(
                PortaReferenceTokenDefaults.AuthenticationScheme, _ => { });

        // Claim the default scheme only if nothing else already has. A reference-token-only BFF then
        // works with no further config; a multi-frontend BFF keeps its existing default (e.g. the
        // cookie default set by AddPortaAuthentication, so browser RequireAuthorization still redirects
        // to OIDC login) and selects per request via a policy scheme / ForwardDefaultSelector. Runs as
        // PostConfigure so it observes whatever any AddAuthentication(...) / AddPorta* call configured,
        // regardless of registration order.
        services.PostConfigure<AuthenticationOptions>(options =>
            options.DefaultScheme ??= PortaReferenceTokenDefaults.AuthenticationScheme);

        return services;
    }

    /// <summary>
    /// Adds JWT bearer authentication for inbound requests. Opt-in alternative to reference tokens
    /// for environments where introspection is not available.
    /// </summary>
    /// <remarks>
    /// Reference tokens remain the recommended default in a BFF context (see the README design note).
    /// Use this when your IdP issues JWTs and you cannot introspect - e.g., legacy partners, B2B
    /// federation, or third-party APIs that hand callers JWTs directly.
    /// <para/>
    /// Signing keys are fetched from the OIDC discovery document at <see cref="JwtBearerAuthOptions.Authority"/>
    /// and rotated automatically. The provider does not refresh tokens; clients must obtain new ones
    /// before expiry.
    /// <para/>
    /// The JwtBearer handler binds from the composed <c>IOptions&lt;JwtBearerAuthOptions&gt;</c>
    /// pipeline, so <c>services.Configure&lt;JwtBearerAuthOptions&gt;(...)</c> /
    /// <c>PostConfigure&lt;JwtBearerAuthOptions&gt;(...)</c> registered before or after this call
    /// (e.g. injecting the authority from a secret store) is honored.
    /// <para/>
    /// This method is idempotent: calling it more than once applies the additional
    /// <paramref name="configureOptions"/> through the options pipeline but registers
    /// the Bearer scheme, handler binding, and authentication provider only once.
    /// </remarks>
    /// <param name="services">The service collection</param>
    /// <param name="configureOptions">Action to configure <see cref="JwtBearerAuthOptions"/></param>
    /// <returns>The service collection for chaining</returns>
    /// <example>
    /// <code>
    /// builder.Services.AddPortaJwtAuthentication(options =>
    /// {
    ///     options.Authority = "https://auth.example.com";
    ///     options.ValidAudiences = ["my-porta"];
    /// });
    /// </code>
    /// </example>
    public static IServiceCollection AddPortaJwtAuthentication(
        this IServiceCollection services,
        Action<JwtBearerAuthOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configureOptions);

        services.Configure(configureOptions);

        // Idempotency guard: a second AddJwtBearer() registers the Bearer scheme twice,
        // which throws "Scheme already exists: Bearer" at the first authentication
        // resolve, and the plain AddScoped registration below would run the provider
        // twice per request through the composite.
        if (services.Any(d => d.ServiceType == typeof(PortaJwtAuthenticationMarker)))
        {
            return services;
        }

        services.AddSingleton<PortaJwtAuthenticationMarker>();

        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<JwtBearerAuthOptions>, JwtBearerAuthOptionsValidator>());
        services.AddOptions<JwtBearerAuthOptions>().ValidateOnStart();
        services.AddTokenMetadataTransportCheck();

        // Before AddJwtBearer, for the reason given in AddCookieAndOidcAuthentication. This
        // client only fetches the discovery document and the signing keys.
        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .PostConfigure(jwtOptions => jwtOptions.Backchannel ??= CreateIdpBackchannel(
                jwtOptions.BackchannelHttpHandler, jwtOptions.BackchannelTimeout));

        services.AddAuthentication()
            .AddJwtBearer();

        // Bind the JwtBearer handler from the composed IOptions<JwtBearerAuthOptions>
        // pipeline (read at options-build time) rather than a registration-time snapshot,
        // so external Configure/PostConfigure<JwtBearerAuthOptions> reaches the actual
        // handler - the same snapshot-drift fix already applied to the OpenIdConnect
        // handler in AddCookieAndOidcAuthentication.
        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<IOptions<JwtBearerAuthOptions>>((jwtOptions, auth) =>
            {
                var options = auth.Value;
                jwtOptions.Authority = options.Authority;
                jwtOptions.RequireHttpsMetadata = options.RequireHttpsMetadata;
                jwtOptions.SaveToken = true; // Required so JwtBearerAuthProvider can extract the raw token

                jwtOptions.TokenValidationParameters = new Microsoft.IdentityModel.Tokens.TokenValidationParameters
                {
                    ValidateIssuer = options.ValidateIssuer,
                    ValidIssuers = options.ValidIssuers.Count > 0 ? options.ValidIssuers : null,
                    ValidateAudience = options.ValidateAudience,
                    ValidAudiences = options.ValidAudiences,
                    ValidateLifetime = options.ValidateLifetime,
                    ClockSkew = options.ClockSkew,
                    ValidAlgorithms = JwtValidationHelper.AllowedAsymmetricAlgorithms
                };
            });

        services.TryAddScoped<JwtBearerAuthProvider>();
        services.AddScoped<IAuthenticationProviderRegistration>(sp =>
            new AuthenticationProviderRegistration(sp.GetRequiredService<JwtBearerAuthProvider>()));

        return services;
    }

    /// <summary>
    /// Registers a custom authentication provider.
    /// </summary>
    /// <typeparam name="TProvider">The custom authentication provider type implementing <see cref="IAuthenticationProvider"/></typeparam>
    /// <param name="services">The service collection</param>
    /// <returns>The service collection for chaining</returns>
    /// <remarks>
    /// Use this method to register custom authentication providers for scenarios not covered by
    /// the built-in providers (session-based OIDC or reference token).
    ///
    /// Common use cases:
    /// <list type="bullet">
    ///   <item>API key authentication</item>
    ///   <item>HMAC signature validation</item>
    ///   <item>Custom JWT validation</item>
    ///   <item>External identity provider integration</item>
    /// </list>
    /// </remarks>
    /// <example>
    /// <code>
    /// // Register custom provider
    /// builder.Services.AddPortaAuthProvider&lt;ApiKeyAuthProvider&gt;();
    ///
    /// // Or with factory
    /// builder.Services.AddPortaAuthProvider&lt;ApiKeyAuthProvider&gt;(sp =>
    ///     new ApiKeyAuthProvider(sp.GetRequiredService&lt;IApiKeyValidator&gt;()));
    /// </code>
    /// </example>
    public static IServiceCollection AddPortaAuthProvider<TProvider>(this IServiceCollection services)
        where TProvider : class, IAuthenticationProvider
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddScoped<TProvider>();
        services.AddScoped<IAuthenticationProviderRegistration>(sp =>
            new AuthenticationProviderRegistration(sp.GetRequiredService<TProvider>()));

        return services;
    }

    /// <summary>
    /// Registers a custom authentication provider using a factory function.
    /// </summary>
    /// <typeparam name="TProvider">The custom authentication provider type implementing <see cref="IAuthenticationProvider"/></typeparam>
    /// <param name="services">The service collection</param>
    /// <param name="implementationFactory">Factory function to create the provider instance</param>
    /// <returns>The service collection for chaining</returns>
    public static IServiceCollection AddPortaAuthProvider<TProvider>(
        this IServiceCollection services,
        Func<IServiceProvider, TProvider> implementationFactory)
        where TProvider : class, IAuthenticationProvider
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(implementationFactory);

        services.AddScoped<TProvider>(implementationFactory);
        services.AddScoped<IAuthenticationProviderRegistration>(sp =>
            new AuthenticationProviderRegistration(sp.GetRequiredService<TProvider>()));

        return services;
    }

    /// <summary>
    /// Marker registration recording that <see cref="AddPortaAuthenticationCore"/> has
    /// already run, making repeated <c>AddPortaAuthentication</c> calls no-ops for
    /// service registration (options configuration
    /// still composes).
    /// </summary>
    private sealed class PortaAuthenticationMarker;

    /// <summary>
    /// Marker registration recording that
    /// <see cref="AddPortaReferenceTokenAuthentication(IServiceCollection, Action{ReferenceTokenAuthOptions}, Action{HttpStandardResilienceOptions})"/>
    /// has already run, making repeated calls no-ops for service registration
    /// (options configuration still composes).
    /// </summary>
    private sealed class ReferenceTokenAuthenticationMarker;

    /// <summary>
    /// Marker registration recording that
    /// <see cref="AddPortaJwtAuthentication(IServiceCollection, Action{JwtBearerAuthOptions})"/>
    /// has already run, making repeated calls no-ops for service registration
    /// (options configuration still composes).
    /// </summary>
    internal sealed class PortaJwtAuthenticationMarker;

    /// <summary>
    /// Marker registration recording that
    /// <see cref="AddPortaReferenceTokenScheme(IServiceCollection, Action{ReferenceTokenAuthOptions}, Action{HttpStandardResilienceOptions})"/>
    /// has already registered the authentication scheme, making repeated calls no-ops for scheme
    /// registration (options configuration still composes).
    /// </summary>
    private sealed class PortaReferenceTokenSchemeMarker;
}
