# Migration Guide: 0.6 → 0.7

0.7 removes duplicated API surface ahead of 1.0. Work through the sections in order; the first four fail at compile time or at startup, the telemetry rename does not and is easy to miss.

| Change | Breaks at | Action needed |
| --- | --- | --- |
| [`AddPortaOidcAuth` / `OidcAuthOptions` removed](#1-addportaoidcauth-and-oidcauthoptions-are-removed) | Compile time | Always, if you used them |
| [Cookie options are enums](#2-cookiesamesite-and-cookiesecurepolicy-are-enums) | Compile time (code only) | Only if set in code |
| [`TokenExchangeStrategy` removed](#3-tokenexchangestrategy-is-removed) | Compile time (code only) | Only if set in code |
| [Registration methods renamed](#4-registration-methods-carry-the-porta-prefix) | Warning `CS0618` | Before 1.0 |
| [Telemetry names `bff.*` → `porta.*`](#5-telemetry-names-bff--porta) | **Silently** - dashboards and alerts go empty | Always, if you consume telemetry |
| [Existing sessions end with the upgrade](#6-existing-sessions-end-with-the-upgrade) | Every user signs in once more | Plan the rollout; no rolling upgrade with shared sessions |
| [Session termination returns a result](#9-session-termination-returns-a-result) | Compile time | Only if you call or implement `ISessionManagementService` |
| [Stricter checks and corrected behavior](#8-stricter-checks-and-corrected-behavior) | Startup, or changed responses | Read the list |
| [Sign-in failures are answered by Porta](#7-sign-in-failures-are-answered-by-porta) | Behavior change | Only if you handled them yourself |
| [Log event ids changed, new events](#10-log-events) | Log queries and alerts by event id | Only if you match on event ids |

## 1. `AddPortaOidcAuth` and `OidcAuthOptions` are removed

`AddPortaOidcAuth` was an alias for `AddPortaAuthentication` that bound a second options type and kept the two in sync. Only `AddPortaAuthentication` and `SessionAuthenticationConfiguration` remain.

```csharp
// before
builder.Services.AddPortaOidcAuth(builder.Configuration);
builder.Services.AddPortaOidcAuth(o => o.Authority = "https://auth.example.com");
builder.Services.PostConfigure<OidcAuthOptions>(o => o.ClientSecret = secret);

// after
builder.Services.AddPortaAuthentication(builder.Configuration);
builder.Services.AddPortaAuthentication(o => o.Authority = "https://auth.example.com");
builder.Services.PostConfigure<SessionAuthenticationConfiguration>(o => o.ClientSecret = secret);
```

The configuration overload now reads the `SessionAuthentication` section instead of `OidcAuth`. Either rename the section - including environment variables (`OidcAuth__ClientSecret` → `SessionAuthentication__ClientSecret`) and secret-store keys - or keep it and pass its name:

```csharp
builder.Services.AddPortaAuthentication(builder.Configuration, configSectionName: "OidcAuth");
```

If the old section name stays in a deployed environment while the code reads the new one, startup fails with `SessionAuthentication.Authority is required`.

## 2. `Cookie.SameSite` and `Cookie.SecurePolicy` are enums

`SessionAuthentication.Cookie.SameSite` is now `Microsoft.AspNetCore.Http.SameSiteMode`, `SecurePolicy` is `Microsoft.AspNetCore.Http.CookieSecurePolicy`. Values in `appsettings.json` and environment variables are unchanged.

```csharp
// before
o.Cookie.SameSite = "Lax";
o.Cookie.SecurePolicy = "Always";

// after
o.Cookie.SameSite = SameSiteMode.Lax;
o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
```

An unknown name in configuration still fails at startup; the error now comes from configuration binding rather than from Porta's validator. `SameSiteMode.Unspecified` is rejected.

## 3. `TokenExchangeStrategy` is removed

`SessionAuthentication.TokenExchangeStrategy` was never read. Delete the assignment in code; a leftover value in configuration is ignored.

## 4. Registration methods carry the `Porta` prefix

The old names still work and forward to the new ones, but are marked `[Obsolete]` and will be removed in 1.0.

| Before | After |
| --- | --- |
| `AddOidcEndpoints` | `AddPortaOidcEndpoints` |
| `AddReferenceTokenAuthentication` | `AddPortaReferenceTokenAuthentication` |
| `AddReferenceTokenService` | `AddPortaReferenceTokenService` |
| `AddTransformer<T>` | `AddPortaTransformer<T>` |
| `AddTransformerTypes` | `AddPortaTransformerTypes` |
| `AddRawForwardTransformer<T>` | `AddPortaRawForwardTransformer<T>` |

Projects that build with warnings as errors must rename now.

## 5. Telemetry names: `bff.*` → `porta.*`

Every name Porta emits changed its prefix: metrics, span names, span tags and span events. The meter and activity source are still `b17s.Porta`. Nothing fails; queries against the old names simply return no data.

Replace the prefix in dashboards, alert rules and recording rules. In Prometheus-style backends the separator is an underscore (`bff_auth_failures_total` → `porta_auth_failures_total`).

- Counters: `porta.auth.failures`, `porta.auth.successes`, `porta.auth.challenges`, `porta.auth.signin_failures` (new), `porta.token.refreshes`, `porta.token.refresh_failures`, `porta.backend.requests`, `porta.backend.errors`, `porta.csrf.validation_failures`, `porta.session.created`, `porta.session.invalidated`, `porta.session.lock_cleanup_runs`, `porta.session.stale_locks_cleaned`
- Histograms: `porta.request.duration`, `porta.backend.duration`, `porta.transformation.duration`, `porta.auth.duration`, `porta.request.size`, `porta.response.size`
- Up-down counters: `porta.requests.active`
- Removed: `bff.sessions.active` has no successor. It was never decremented when a session expired, counted per replica and reset on restart. Compare the rates of `porta.session.created` and `porta.session.invalidated` instead, or count the session records in the cache.
- Spans: `porta.request`, `porta.transformation`, `porta.raw_forward`, `porta.backend`, `porta.authentication`, `porta.token_exchange`, `porta.token_refresh`, `porta.session_admin`, `porta.backchannel_logout`, `porta.health_check`
- Span tags: `porta.component`, `porta.service.name`, `porta.backend.*`, `porta.transformation.*`, `porta.auth.*`, `porta.session.*`, `porta.health.*`

Metric tag names (`reason`, `outcome`, `service`, …) are unchanged. See [telemetry.md](telemetry.md) for the full reference.

To keep history continuous across the rollout, query both names for one retention period (for example `sum(rate(bff_auth_failures_total[5m])) + sum(rate(porta_auth_failures_total[5m]))`).

## 6. Existing sessions end with the upgrade

0.7 cannot read the session tickets 0.6 wrote, and 0.6 cannot read those of 0.7. After the upgrade every user is asked to sign in once more; with a live IdP session that is a redirect round trip without a prompt.

The reason is how tickets are encrypted. 0.6 encrypted every ticket the same way, so a ticket copied from one cache key to another was still valid there: someone with write access to the cache - and without the Data Protection keys - could put another user's ticket under the key of their own cookie. 0.7 encrypts each ticket for the key it is stored under, and such a copy no longer decrypts. Tickets of the two versions are deliberately not interchangeable; accepting the old format would have kept the hole open for as long as old tickets exist.

What follows for the rollout:

- **No rolling upgrade with shared sessions.** While 0.6 and 0.7 replicas serve the same users, a session is only valid on replicas of the version it was signed in on; a request that lands on the other version is sent to the IdP again. Upgrade all replicas together, or keep the mixed phase short and expect sign-in round trips during it. The same holds for a rollback to 0.6.
- **Ending a session only reaches the version that handles it.** A back-channel logout or session admin `DELETE` handled by a 0.7 replica does not remove the ticket 0.6 stored for that session, and the other way round. Avoid a mixed phase, or expect such sessions to live on until their ticket expires.
- 0.6 tickets left in the cache expire on their own. They show up as `Porta/14302` (`Failed to decrypt auth ticket`) warnings when their cookie is presented; that is expected after the upgrade.

The internal `AuthenticationProperties.Items` key that carries the session id on the ticket was renamed from `.bff.session_id` to `.porta.session_id`. The old key is neither read nor written any more, which only matters if you replaced Porta's ticket store with one of your own.

## 7. Sign-in failures are answered by Porta

A callback on `/signin-oidc` that the OIDC handler rejects no longer always surfaces as an unhandled exception:

- `Correlation failed`: the sign-in is restarted once, or the user is redirected to the destination when already signed in.
- No valid `state`, or an `error` reported by the IdP (`access_denied` and others): HTTP 400 `application/problem+json`.
- Code exchange and token validation failures: unchanged (unhandled) unless `SessionAuthentication:SignInFailure:ErrorPath` is set, in which case every terminal failure redirects there.

If you registered your own `OnRemoteFailure` through `Configure<OpenIdConnectOptions>`, it runs first and keeps precedence when it sets a result. Exception-handler branches that matched `Correlation failed` no longer fire. Set `SignInFailure:RestartOnCorrelationFailure` to `false` to turn the restart off. Details: [Sign-in failures](oidc.md#sign-in-failures).

## 8. Stricter checks and corrected behavior

0.7 fixes a number of defects. Each fix below changes something a correctly configured application could have relied on.

### Refused at startup

- `SessionAuthentication.Authority`, `JwtBearerAuthOptions.Authority` or `ReferenceTokenAuth.Authority` using `http` while `RequireHttpsMetadata` is `true`. Previously this failed on the first request.
- `JwtBearerAuthOptions` without an `Authority`, or with `ValidateAudience` and no `ValidAudiences`. Previously every token was rejected at request time.
- `JwtBearerAuthOptions.RequireHttpsMetadata` or `ReferenceTokenAuthOptions.RequireHttpsMetadata` set to `false` outside the Development environment, as was already the case for `SessionAuthentication`. For an IdP that is only reachable over `http` on a trusted network, call `AcknowledgeHttpIdpMetadata(reason: "…")`; it covers all three and turns the refusal into a warning.
- `SessionAuthentication.Resilience`, `SessionKeys`, `SignInFailure` or `CookieName` missing.
- `SessionAuthentication.SignInFailure.ErrorPath` containing anything but printable ASCII; percent-encode other characters.
- An endpoint that declares both `WithTokenExchange(...)` and `WithBackendAuth(...)` with a different policy.
- An aggregating transformer that configures a backend leg the endpoint does not declare in `ToBackends(...)`, or caches a leg with `varyByUser` on an endpoint that does not require authentication.
- `UseSessionAdmin` with a path that does not start with `/`.
- `SessionAuthentication.Scope` that is empty or does not contain `openid`. No sign-in could succeed with it.
- `SessionAuthentication.Resilience.CircuitBreakerSamplingDurationSeconds` below twice `RequestTimeoutSeconds` while the circuit breaker is enabled. The token client could not be built with these values, so every IdP call failed.
- **A cookie, HTTPS-metadata or JWT-validation downgrade set directly on the handler options** outside Development: `Cookie.HttpOnly = false` or a `Cookie.SecurePolicy` other than `Always` on `CookieAuthenticationOptions`, `RequireHttpsMetadata = false` on `OpenIdConnectOptions` or `JwtBearerOptions`, `ValidateIssuer = false` or `ValidateLifetime = false` on the `TokenValidationParameters` of the Bearer scheme Porta registered. The startup checks used to read Porta's own configuration only, so a `Configure` / `PostConfigure` of the handler options went unnoticed.
- Data Protection keys persisted through the framework builder (`AddDataProtection().PersistKeysTo…()`) without a key encryptor, outside Development. The check previously only saw the `AddPortaDataProtection*` helpers; such a setup logged "persistence is not configured" and started. Add `ProtectKeysWith…`, or call `AcknowledgeUnencryptedDataProtectionKeys(reason: "…")` if unencrypted keys are a deliberate choice.
- **A backend URL with a `{placeholder}` in its scheme, host or port**, whatever the backend-auth policy. Previously only user-token policies refused it; with `BasicAuth`, `ApiKey` or `ClientCredentials` the caller of `/proxy/{service}/...` chose the host the BFF's own credentials were sent to. Move the placeholder into the path, or map one endpoint per backend.
- **A `PortaCore:TrustedHosts` entry that is empty, consists of wildcards only (`*`, `*.*`), has a wildcard at the end of a multi-label host name (`api.*`), or has a path, query or fragment (`https://api.example.com/v1`).** Entries are matched by scheme, host and port only, so an entry with a path never matched anything; write `https://api.example.com`.
- **`SessionAuthentication:Cookie:HttpOnly = false` outside Development.**
- **`JwtBearerAuthOptions.ValidateIssuer = false` or `ValidateLifetime = false` outside Development.** An application that validates the issuer itself (one issuer per tenant, for instance) calls `AcknowledgeDisabledJwtIssuerValidation(reason: "…")`; there is no such opt-out for `ValidateLifetime`. `ValidateAudience = false` logs a warning, as does `SessionAuthentication:UsePkce = false`.
- **An endpoint marked `[RequireBasicAuth]` when `UseBasicAuth()` is not in the pipeline** (and `AddPortaCore` is used). The attribute alone enforced nothing; the endpoint was served to anyone.

### Sessions, sign-in and logout

- **Session admin `DELETE` needs an antiforgery token.** The requirement was documented and on by default, but never applied to users signed in through OIDC. Admin UIs that worked without a token now get 403; send the token, or set `SessionAdminOptions.RequireAntiforgery = false` for non-browser clients.
- **`sign-return-url` signs relative paths and `AllowedRedirectHosts` only.** An absolute URL that merely matches the request's `Host` header is no longer accepted.
- **Redirect targets containing a backslash or a control character are rejected** by login, logout and `sign-return-url`.
- **Back-channel logout returns 503** when the IdP metadata is unavailable or a session could not be terminated, and 400 for a malformed body. The token's `jti` is only recorded after a successful termination, so the IdP can retry.
- **`TerminateSessionsByEmailAsync` and `TerminateSessionsBySubjectAsync` throw `SessionTerminationFailedException`** when the sessions could not be looked up or not all could be terminated, instead of returning a lower count. The session admin endpoint answers 503 in that case.
- **The session admin `DELETE` responses report what happened to the tokens.** `tokensRevoked` used to repeat the `revokeTokens` parameter - `true` also when the IdP had refused the revocation. It is now `true` only when a refresh token was revoked and none was left valid; a session without a refresh token does not count as revoked. `DELETE /{sessionId}` adds `tokenRevocation` (`revoked`, `failed`, `nothing_to_revoke`, `not_requested`), `DELETE ?email=` adds `tokenRevocationFailures`. A client that treated `tokensRevoked: true` as "done" should now act on `false`: the session is gone, but its refresh token is still valid at the IdP.
- **The 401 problem response carries `"login": null`** when several login endpoints are registered and `Challenge.LoginPath` is not set. Previously the request failed with 500.
- **A sign-in whose session cannot be registered fails as a sign-in failure.** The session is now registered right before the cookie is issued instead of after id_token validation. The outcome is the same as before - no session, `sign_in_failed`, `SignInFailure:ErrorPath` when set.
- **Session admin `DELETE /{sessionId}` answers 503 when the session could not be torn down**, no longer `404 Session not found`. An unknown id is still a success. `TerminateSessionAsync` also reports `Terminated = false` now when the ticket was removed but the session record could not be read - index entries and the refresh token are then left for a retry.
- **Session admin `GET ?email=` answers 503 when the sessions could not be read**, instead of 200 with `sessionCount: 0`.
- **Back-channel logout rejects a logout token without `iat`**, or with an `iat` further in the future than `ClockSkew`, with 400. The claim is required by the specification; an IdP that omits it is not compliant.
- **`Cookie.SameSite` defaults to `Lax`** instead of `Strict`. A deployment that sets the value is not affected. With the default, the session cookie is now also sent on top-level navigations from other sites: the return from an IdP on another site and links into the application then find the user signed in. In exchange, another site can navigate a signed-in user to a `GET` URL of the application, so `GET` endpoints must not change state; cross-site `POST`, `fetch` and embedded requests still do not carry the cookie. Existing sessions stay valid. Set `SessionAuthentication:Cookie:SameSite` to `Strict` to keep the previous behavior.
- **`SessionKeys.Prefix` now namespaces tickets, session records and the per-user indexes**, not only the ASP.NET session keys. With the default prefix (`porta`) nothing changes. A deployment that already sets a different prefix gets new cache keys on upgrade: existing sessions are no longer found and every user signs in once more. `TicketStoreOptions.CacheKeyPrefix` is derived from the prefix unless you set it yourself.
- **A ticket that was removed is not written back.** Logout and session termination leave a marker (`{Prefix}:auth_ticket_revoked:{id}`) for the remaining lifetime of the ticket, so a request that was already in flight cannot restore it through sliding renewal.
- **The ticket is stored under a random key per sign-in**, no longer under the session id (the IdP's `sid`). The IdP reuses the `sid` for every sign-in within one SSO session, so the cookie of a session that was logged out or terminated became valid again as soon as the user signed back in. A new entry `{Prefix}:session_ticket:{sessionId}` points from the session id to the ticket. A new sign-in now ends an earlier one of the same IdP session: if one browser profile is signed in to the same BFF under two host names that share a cache and a `SessionKeys.Prefix`, signing in on one signs out the other - give each host its own prefix. Code that reads tickets from the cache by session id must go through the pointer.
- **Sliding renewal no longer overwrites refreshed tokens.** With `Cookie.SlidingExpiration`, a request that was in flight during a token refresh wrote its older copy of the ticket back, restoring a refresh token the IdP had already replaced; the session then ended at the next refresh. The renewal now only extends the lifetime.
- **The session is registered with the completed principal.** With `QueryUserInfoEndpoint` on, an email that only the UserInfo endpoint reports as verified is now indexed, so those sessions become reachable through the session admin `?email=` endpoints. `email_verified` from UserInfo is added to the principal as a claim.
- **Logout and back-channel logout run to completion when the caller disconnects.** The session is torn down first and the IdP revocation follows, neither tied to the request; previously a logout whose request was aborted (tab closed, page navigated away) left the session usable.
- **The session admin policy is evaluated with its authentication schemes.** A policy with `AddAuthenticationSchemes("Bearer")` now admits a bearer caller - and no longer a session user who merely meets the claim requirements.
- **Back-channel logout accepts `typ: logout+jwt` in any casing and as `application/logout+jwt`.** Back-channel and session admin responses carry `Cache-Control: no-store`.
- **Redirect targets on a loopback host must use `http` or `https`.**
- **A sign-in never reuses the ticket key of the cookie it arrived with.** The cookie handler writes a new sign-in under the key of the auth cookie the browser sent, as long as that cookie is still valid. Someone who signed in, planted their own cookie in another browser and sent that browser through the login therefore kept a cookie that now named the other user's session. The new ticket now gets a key of its own, and the session of the cookie a sign-in arrives with is ended before the new sign-in is stored; `porta.session.invalidated` counts it with the reason `superseded`. A ticket store write that would still put a sign-in under another sign-in's key is refused with an exception (log event `14308`) - this happens only when the application authenticates the cookie scheme itself earlier in the callback request, for instance in middleware placed before `UseAuthentication()`.
- **The session principal keeps the `iss` claim.** Sessions signed in with 0.7 carry it; it is part of the per-user partition of cached aggregation legs.
- **Session termination is not cancelled halfway.** The `cancellationToken` of `TerminateSessionAsync`, `TerminateSessionsByEmailAsync` and `TerminateSessionsBySubjectAsync` only aborts the lookup that precedes the teardown. Once it has started, the remaining sessions and the token revocation are completed: an admin request cut off by a gateway timeout used to leave the refresh token valid, with nothing left to revoke on a retry.
- **`TerminateSessionsByEmailAsync` covers every session in the email index**, including those whose ticket has already expired (their refresh token is now revoked) and those whose record cannot be read (reported as a failure instead of being skipped).

### Tokens and IdP calls

- **The refresh grant is sent once.** It is no longer retried by the token client's resilience pipeline, and no longer cancelled when the browser aborts the request.
- **Introspection results are never cached beyond the token's expiry**, and a cache outage no longer fails reference-token requests.
- **A claim the refreshed id_token carries explicitly empty is removed.** `"roles": []` or `"roles": null` in the new id_token clears the session's claims of that type. Claims the token does not mention stay as they were.
- **The clients that talk to the IdP follow no redirects and keep no cookies.** A redirect from the token, revocation or introspection endpoint made the client repeat the request body - client secret, refresh token - at the redirect target. Discovery uses the same client: an `Authority` that only answers its metadata through a redirect must now be configured with the final URL. Responses are capped at 4 MiB.
- **The refresh lock lives for six times `Resilience:RequestTimeoutSeconds` plus ten seconds** (minimum 30 s; 70 s with the default timeout) instead of a fixed 30 s, which a slow refresh could outlast. A refresh can include fetching the IdP metadata and its keys before the grant, each bounded by twice the request timeout.
- **Token revocation authenticates with `client_id` / `client_secret` in the form**, like the code exchange and the refresh grant, and falls back to HTTP Basic once when the IdP answers 401 or `invalid_client`. Previously it used Basic only, which IdPs enforcing `client_secret_post` rejected.
- **A refresh response without `expires_in` is treated as valid for 5 minutes** instead of as already expired, which caused a refresh on every request. A refresh or exchange response without an `access_token` counts as a failure.
- **Exchanged API tokens are cached per audience, scope and token endpoint**, not per API path. Two endpoints that exchange for the same audience share one token; tokens cached by 0.6 are not reused.
- **`IAuthenticationProvider.RefreshAsync` of the session provider goes through the session's refresh path**: it holds the per-user lock and writes the rotated tokens back. It returns `null` outside of a request. Previously it used the refresh token at the IdP without storing the result, which ended the session at the next refresh where the IdP rotates refresh tokens.
- **The OpenID Connect and JWT bearer handlers use a hardened backchannel.** The code exchange, UserInfo and the handlers' own metadata requests follow no redirects, keep no cookies and are capped at 4 MiB, like Porta's other IdP clients. A `BackchannelHttpHandler` you set on the handler options is used as given; a `Backchannel` you set is not replaced.
- **Token claims are addressable by their token name.** The JWT handlers rename some claims on the way in (`sub` to `ClaimTypes.NameIdentifier`, `role` to `ClaimTypes.Role`, `email` to `ClaimTypes.Email`, ...), so `TransformerContext.UserId`, `GetClaim("sub")` and `GetClaims("role")` were empty for session and JWT bearer users, and `AuthenticatedTransformer` answered 401 to signed-in users. `AuthContext.Claims` now lists a renamed claim under both names. Code that worked around this by reading the `ClaimTypes.*` name keeps working.
- **Reference-token claims are split into their values for transformers.** A claim the IdP returns as an array (`"role": ["admin","user"]`, a multi-valued `aud`) and the space-delimited `scope` used to reach `AuthContext.Claims` as one string, so `GetClaims("role")` never contained `admin` while `User.IsInRole("admin")` was true for the same request. Code that parsed the JSON text or split `scope` itself now gets the values directly.
- **`ReferenceTokenAuth:MaxCacheDuration` defaults to 5 minutes** instead of 1 hour. An active introspection result is cached for the token's remaining lifetime up to this limit, and a token revoked at the IdP stays accepted for as long - the previous default left a revoked long-lived token usable for up to an hour. Raise the value if the additional introspection calls are a problem and that delay is acceptable.
- **A failed ticket write after a token refresh is retried**, and if it keeps failing the request continues with the new tokens instead of the old ones. A session terminated while its refresh was in flight is signed out.
- **Client assertions are dated five seconds back** (`iat`, `nbf`), so an IdP whose clock is slightly behind accepts them.
- **API tokens from a token exchange without `expires_in` are cached for five minutes**, as refreshed session tokens already were, instead of being exchanged again on every backend call.
- **The refresh grant asks for the scope the session was signed in with**, not the scope configured today. Previously every refresh sent `SessionAuthentication:Scope`; after a scope was added there, IdPs that enforce RFC 6749 §6 refused the refresh of every existing session with `invalid_scope`, and those sessions kept a dying access token until the user signed in again. A changed `Scope` now takes effect at each user's next sign-in. Sessions that recorded no scope - signed in before this version - refresh with the configured scope as before. Custom `ITokenRefreshService` implementations get the new `RefreshWithScopeAsync`, whose default implementation calls `RefreshAsync` and ignores the scope; implement it to honour the session's scope.

### Backend calls and typed endpoints

- **Unreadable or oversized backend responses return 502** instead of the backend's own 2xx status, with a generic message. `BackendResult.StatusCode` is 502 for these failures.
- **Backend-auth configuration errors return a generic message.** The detail is logged.
- **A stalled backend response body times out with 504** after the request timeout, on typed calls too.
- **Request bodies the server rejects return their own status** (413, 415, 400) on typed endpoints instead of 500.
- **`BasicAuth` and `ApiKey` without configured credentials fail the call** as a configuration error (500 with a generic message) instead of sending the request without them. That includes a named backend with no entry of its own while `AllowGlobalBasicAuthFallback` / `AllowGlobalApiKeyFallback` is off. If such a leg only worked because the backend also answers anonymous callers, switch it to `BackendAuthPolicies.None`.
- **An invalid route value in an aggregation leg answers 400** instead of 200 with that leg missing.
- **A backend call the resilience pipeline's concurrency limiter turns away answers 502** (`Backend service unavailable`) instead of 500.
- **A typed endpoint answers 415 to a request body that is not JSON.** A body sent with another `Content-Type`, or none, used to reach the transformer as `null`; the transformer then called the backend without a body or failed. Requests without a body are unchanged. A chunked request with nothing in it counts as a request with a body.
- **`CallBackendsInParallelSafeAsync` no longer turns an invalid route value into a missing section.** It answers 400, as an aggregation leg does.
- **A query parameter from the caller no longer follows a parameter of the same name in the backend URL.** If the endpoint's backend URL fixes `?tenant=acme`, an inbound `tenant=…` is dropped instead of being appended; other parameters are forwarded as before. Names are compared by their decoded form, ignoring case.
- **`BearerToken` without an access token fails the backend call** as a backend-auth failure (502 with the default error mapper) instead of sending the request without credentials. This affects a signed-in caller for whom no access token is available, typically because the authentication provider does not match the scheme the user signed in with. Anonymous callers of an optional-auth endpoint are not affected.
- **The backend HTTP clients keep no cookies.** A `Set-Cookie` from a backend was stored in the shared handler and sent along on later requests to that host, for every user. A backend that relied on getting its own cookie back - a session or sticky-routing cookie - no longer does; identify the caller by the forwarded token instead.
- **Cached aggregation legs run with the request context.** On a cache miss the backend call ran without `HttpContext`: a leg with `WithTokenExchange` failed every time, a 401 did not trigger a token refresh, and custom auth handlers saw no claims.
- **`WithTimeout(...)` longer than `PortaCore.DefaultTimeout` is honored together with `WithRetries(...)`.** Previously each attempt was cut at the default.
- **`WithRetries(...)` no longer retries `POST` and `PATCH`.** A timeout or 5xx does not tell whether the backend performed the request, so a retry could execute a write twice. `GET`, `HEAD`, `OPTIONS`, `PUT` and `DELETE` are retried as before. Where repeating is safe (idempotency key, GraphQL query, search sent as `POST`), opt in with `WithRetries(n, retryNonIdempotent: true)`.
- **The `WithRetries` resilience pipeline is kept per backend** (scheme, host, port), so one failing backend no longer opens the circuit for the others. Circuit-breaker and concurrency settings now apply per backend.
- **A backend 401 on a `ClientCredentials` call mints a new token at most every ten seconds.**
- **Aggregation and introspection cache keys changed.** Entries written by 0.6 are not reused. The per-user partition of a cached aggregation leg now includes the token's issuer.
- **`CallBackendsInParallelAsync` cancels the other calls as soon as one throws** and rethrows that exception. Previously it waited for all calls to finish first. A backend error is not an exception: `CallNamedBackendAsync` returns it as a failed `BackendResult`, which cancels nothing - throw on `!IsSuccess` inside the call where all calls must succeed.
- **`WithTimeout(t)` together with `WithRetries(n)` is a per-attempt timeout**, with a total of twice that for all attempts. Previously the first timed-out attempt ended the call with 504, so timeouts were never retried on such endpoints; the worst-case duration of these calls rises from `t` to `2t`. `CallRawAsync` with a non-seekable body is never retried.
- **`WithGraphQLCache(...)` requires a leg declared with `WithGraphQL(...)`.** A leg that posts its query through `WithBody(...)` and is cached with `WithGraphQLCache(...)` now fails at startup. GraphQL sends errors with status 200, so such a leg cached a transient resolver failure for the whole TTL. Replace `WithBody(ctx => GraphQLExtensions.CreateRequest(query, variables))` with `WithGraphQL(query, dataPath, variables)` and change the leg's type from the response envelope to the type of the value at `data.<dataPath>`; a response with `errors` is then a failed leg and is never stored. See [caching](caching.md#graphql-query-legs-withgraphql--withgraphqlcache).
- **Form-urlencoded backend request bodies no longer depend on the server's culture.** Numbers and dates used it: under `de-DE` a decimal was sent as `1,5`, under `en-US` a date as `9/2/2026 1:05:00 PM`. Numbers now use the invariant culture (`1.5`); `DateTime`, `DateTimeOffset`, `DateOnly` and `TimeOnly` use the ISO 8601 round-trip format (`2026-09-02T13:05:00.0000000Z`, `2026-09-02`). Dictionaries, key/value sequences and pre-encoded strings now work as bodies (they failed with 500), and a collection property is sent as one field per element instead of its type name.
- **`TransformerContext.RouteValues` is case-insensitive**, like ASP.NET routing; `GetRouteValue(ctx, "id")` finds a route parameter `{Id}`. Query parameter names are looked up as in 0.6.
- **`MapPassThrough<T>().ToGraphQL(url)` is obsolete.** It sent an empty `POST` and never produced a usable response. Use `ToGraphQL(url, query, dataPath, variables)`.
- **The full inbound query string is forwarded to a single backend, as in 0.6** - now documented. Restrict it per endpoint with `AllowForwardingQueryParameters([...])` or `ForwardNoQueryParameters()`, in particular where the backend is called with the BFF's own credentials.
- **`PortaCore.TrustedHosts` entries with a trailing slash or the scheme's default port match their host** (`https://api.example.com/`, `https://api.example.com:443`); before, they matched nothing.

### Raw forward

- **Raw forward no longer relays `Access-Control-*`, `Clear-Site-Data` and `Alt-Svc` from the backend**, and no longer forwards `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Cluster-Client-IP`, `X-Original-URL`, `X-Rewrite-URL` and `X-Original-Host` from the client. If you relied on a backend's CORS headers, configure CORS on the BFF (`AddCors` / `UseCors`) or opt the headers back in with `AllowForwardingResponseHeaders([...])`. The client headers follow the existing rule for `X-Forwarded-*`: relayed from `TrustedForwardingProxies`, or opted in with `AllowForwardingHeaders([...])`.
- **A raw-forward response that fails after it started streaming aborts the connection** instead of ending as a seemingly complete, truncated body.
- **`AllowForwardingResponseHeaders(...)` on its own keeps the global request-header allow-list and trusted proxies.** It used to replace the whole pass-through configuration of the endpoint.
- **A header a raw-forward transformer adds no longer joins the client's value of the same header.** `request.Headers.Add("X-Tenant-Id", tenant)` in `ModifyRequest` used to produce `X-Tenant-Id: <client value>,<tenant>` when the client sent that header too - the backend saw the client's value first. The value the transformer adds now replaces the client's; to combine them deliberately, read the client value from the context and set one combined value. Every client header that is not on the sensitive list is still forwarded when the transformer does not set it: name the headers your backend trusts in `StripClientHeaders([...])` on the endpoint, or in `PortaCore:DefaultRawForwardHeaderPassThrough:StrippedClientHeaders`, so they can only come from the BFF.
- **A raw-forward upload the server rejects answers with its own status** - 413 for a body over the size limit - instead of 502. `CallRawAsync` with a body stream throws `BadHttpRequestException` in that case instead of returning a failed result.
- **Raw-forward uploads keep their `Content-Length`.** A request that declares a length is forwarded with that length instead of chunked, which backends that refuse chunked uploads need. Requests without a declared length are forwarded chunked as before, and so are requests whose body a middleware has replaced on the way in (`UseRequestDecompression()`, for instance), because the declared length no longer describes that body.
- **A backend response that declares more than `MaxRawForwardResponseBytes` is answered with 502** before anything is relayed, instead of an aborted connection part-way through.

### Configuration, telemetry and health

- **The IdP health check reports the exception type**, e.g. `unreachable (HttpRequestException: ConnectionError)`, instead of the exception message, and names the setting instead of echoing an invalid authority. The exception is attached to the health report entry.
- **Failed spans carry the exception type only.** The message - span status description, `error.message`, and the exception event with its stack trace - is recorded only with `PortaCore:IncludeExceptionMessagesInTraces = true`. Trace queries and alerts that match on the message text need that option, or should match on `error.type`.
- **Porta no longer overrides the app's Data Protection settings.** `SessionAuthentication:DataProtection:ApplicationName` and `KeyLifetimeDays` are applied when set. When they are not, a `SetApplicationName(...)` / `SetDefaultKeyLifetime(...)` of the app itself now stays in effect; previously Porta replaced it if the app's call came before `AddPortaAuthentication`. An app in exactly that situation gets a different application discriminator on upgrade: existing cookies can no longer be decrypted and every user signs in once more. To keep the previous value, set `ApplicationName` to `"<entry assembly name>/Porta"` explicitly. `KeyLifetimeDays` changed from `int` (default 90) to `int?` (default unset, which is the Data Protection default of 90 days).
- **Porta's spans and metrics need a subscription to be exported**: `tracing.AddPortaInstrumentation()` and `metrics.AddPortaInstrumentation()`, or `AddSource("b17s.Porta")` / `AddMeter("b17s.Porta")`. This was always the case and is now documented; see [telemetry.md](telemetry.md).
- **`AddPortaCore(configuration)` follows configuration reloads.** `IOptionsMonitor<PortaCoreOptions>` used to keep the first value. An invalid value saved at runtime now surfaces as an `OptionsValidationException` where the options are read.

## 9. Session termination returns a result

The three terminate methods of `ISessionManagementService` no longer return `bool` / `int`. A session can be ended locally while its refresh token stays valid at the IdP - the IdP refused the revocation, could not be reached, or the stored token could not be decrypted - and the old return values had no way to say so: the caller was told `true`.

| Method | Before | After |
| --- | --- | --- |
| `TerminateSessionAsync` | `Task<bool>` | `Task<SessionTerminationResult>` with `Terminated` and `TokenRevocation` |
| `TerminateSessionsByEmailAsync` | `Task<int>` | `Task<SessionsTerminationResult>` with `TerminatedCount`, `TokenRevocationFailures` and `TokensRevoked` |
| `TerminateSessionsBySubjectAsync` | `Task<int>` | `Task<SessionsTerminationResult>` |

```csharp
// before
if (await sessions.TerminateSessionAsync(sessionId, revokeTokens: true)) { ... }
var count = await sessions.TerminateSessionsByEmailAsync(email);

// after
var result = await sessions.TerminateSessionAsync(sessionId, revokeTokens: true);
if (result.Terminated) { ... }
if (result.TokenRevocationFailed) { /* session gone, refresh token still valid at the IdP */ }

var count = (await sessions.TerminateSessionsByEmailAsync(email)).TerminatedCount;
```

`TokenRevocation` is `NotRequested`, `Revoked`, `NothingToRevoke` (no live session under that id, or one that never received a refresh token) or `Failed`. A failed revocation does not make `Terminated` false and is not thrown: the session is gone either way. A missing `ITokenRevocationService` or `IDataProtectionProvider` now counts as `Failed` when revocation was requested, and is logged as a warning instead of at debug level.

Implementations of `ISessionManagementService` - test doubles included - need the new return types.

## 10. Log events

Three event ids changed, because each was used for two different events. The other event of each pair keeps its id.

| Event | 0.6 | 0.7 | Keeps the old id |
| --- | --- | --- | --- |
| Refresh-lock cache unavailable | `14405` | `14412` | `14405` session claims refreshed from the id_token |
| Refresh-lock release failed | `14406` | `14413` | `14406` session claims refresh skipped |
| No authentication scheme registered | `14700` | `14707` | `14700` cookie `SecurePolicy` warning |

Event `13802` (session terminated) now carries fingerprints of the subject and the email and the `TokenRevocation` outcome; the raw email is no longer logged.

New events:

| Id | Level | Meaning |
| --- | --- | --- |
| `9723` | Warning | Back-channel logout token rejected: `iat` missing or in the future |
| `9812` | Warning | Session admin lookup by email failed, answered 503 |
| `12000` | Warning | Sign-in callback rejected: reason, outcome |
| `13514` | Warning | Introspection cache unavailable, token introspected without it |
| `13831` | Warning | Session termination incomplete: ticket removed, session record not readable |
| `13832` | Error | Session records of an email not readable, listing refused |
| `14014` | Debug | Backend call abandoned: the server rejected the client's request body |
| `14046` | Warning | Typed endpoint request rejected (413, 415, 400) |
| `14108` | Warning | Refresh rejected with `invalid_scope` |
| `14305` | Information | Ticket write skipped: the ticket was removed while the request was in flight |
| `14306` | Warning | Ticket removal marker not readable or writable |
| `14307` | Debug | Ticket renewal from an older copy kept the stored tokens |
| `14308` | Error | Sign-in refused under the ticket key of another sign-in |
| `14409` | Information | Refresh skipped: session terminated while the request was in flight |
| `14414` | Warning | Refreshed ticket write failed, retrying |
| `14415` | Error | Refreshed ticket not written |
| `14416` | Information | Refresh discarded: session terminated during the grant |
| `14417` | Warning | Check for the refreshed ticket failed |
| `14420` | Warning | Rotated refresh token not recorded in the session metadata |
| `14705` / `14706` | Warning / Critical | `RequireHttpsMetadata = false` on JWT bearer or reference-token options (Development / refused elsewhere) |
| `14708` | Critical | `[RequireBasicAuth]` endpoint without `UseBasicAuth()` |
| `14709` / `14710` | Warning / Critical | `Cookie.HttpOnly = false` (Development / refused elsewhere) |
| `14711` | Warning | `UsePkce = false` |
| `14712` / `14713` | Warning / Critical | JWT validation flag off (warning / refused outside Development) |
| `14714` | Warning | `RequireHttpsMetadata = false` outside Development, acknowledged |
| `14715` | Warning | `ValidateIssuer = false` outside Development, acknowledged |

No event was removed.
