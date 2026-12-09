using System.Text.Json;

using b17s.Porta.Configuration;
using b17s.Porta.Extensions;

using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace b17s.Porta.Tests.Integration;

/// <summary>
/// Drives the sign-in callback into the failures the framework OIDC handler reports through
/// <c>OnRemoteFailure</c> and verifies how Porta answers them. Also pins the framework's
/// "Correlation failed." message, which is the only signal for that failure.
/// </summary>
public sealed class SignInFailureE2ETests : IDisposable
{
    private readonly FakeIdp _idp = new("https://idp.test");

    public void Dispose() => _idp.Dispose();

    [Fact]
    public async Task CorrelationCookieMissing_RestartsSignInOnce_KeepingTheDestination()
    {
        using var bff = await CreateBffAsync();
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var (callback, _) = await StartLoginAsync(client, ct);

        // First callback without its correlation cookie: a fresh challenge, not an error.
        var restart = await client.GetAsync(callback, ct);
        Assert.Equal(HttpStatusCode.Redirect, restart.StatusCode);
        Assert.Equal("idp.test", restart.Headers.Location!.Host);
        Assert.NotEqual(
            QueryHelpers.ParseQuery(new Uri("http://localhost" + callback).Query)["state"].ToString(),
            QueryHelpers.ParseQuery(restart.Headers.Location.Query)["state"].ToString());

        // The restarted attempt completes normally and lands on the original destination.
        var idpResponse = await _idp.FrontchannelClient.GetAsync(restart.Headers.Location, ct);
        var completed = await SendAsync(client, idpResponse.Headers.Location!.PathAndQuery, Cookies(restart), ct);
        Assert.Equal(HttpStatusCode.Redirect, completed.StatusCode);
        Assert.Equal("/", completed.Headers.Location!.OriginalString);
        Assert.Contains(Cookies(completed), c => c.StartsWith("__Porta=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task CorrelationCookieMissing_OnTheRestartedAttempt_IsTerminal()
    {
        using var bff = await CreateBffAsync();
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var (callback, _) = await StartLoginAsync(client, ct);
        var restart = await client.GetAsync(callback, ct);
        var idpResponse = await _idp.FrontchannelClient.GetAsync(restart.Headers.Location, ct);

        // The browser drops the cookie again: no second restart, even though the guard
        // cannot live in a cookie.
        var second = await client.GetAsync(idpResponse.Headers.Location!.PathAndQuery, ct);

        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        Assert.Equal("application/problem+json", second.Content.Headers.ContentType!.MediaType);
        Assert.Equal("no-store", second.Headers.CacheControl!.ToString());
        using var problem = JsonDocument.Parse(await second.Content.ReadAsStringAsync(ct));
        Assert.Equal("urn:porta:sign-in-failed", problem.RootElement.GetProperty("type").GetString());
        Assert.Equal("correlation_failed", problem.RootElement.GetProperty("error").GetString());
        Assert.Equal("/bff/login", problem.RootElement.GetProperty("login").GetString());
    }

    [Fact]
    public async Task CorrelationCookieMissing_WithRestartDisabled_RedirectsToErrorPath()
    {
        using var bff = await CreateBffAsync(o =>
        {
            o.RestartOnCorrelationFailure = false;
            o.ErrorPath = "/login-failed";
        });
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var (callback, _) = await StartLoginAsync(client, ct);
        var response = await client.GetAsync(callback, ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/login-failed?error=correlation_failed", response.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task ReplayedCallback_WhenAlreadySignedIn_RedirectsToTheDestination()
    {
        using var bff = await CreateBffAsync();
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var (callback, correlation) = await StartLoginAsync(client, ct);
        var signedIn = await SendAsync(client, callback, correlation, ct);
        Assert.Equal(HttpStatusCode.Redirect, signedIn.StatusCode);

        // Back button / reload: same callback URL, correlation cookie already consumed,
        // session cookie present.
        var replay = await SendAsync(client, callback, Cookies(signedIn), ct);

        Assert.Equal(HttpStatusCode.Redirect, replay.StatusCode);
        Assert.Equal("/", replay.Headers.Location!.OriginalString);
    }

    [Theory]
    [InlineData("/signin-oidc")]
    [InlineData("/signin-oidc?code=abc&state=not-a-state-we-issued")]
    public async Task CallbackWithoutUsableState_Returns400_AndNeverRestarts(string callback)
    {
        using var bff = await CreateBffAsync();
        var client = bff.CreateAuthenticatedClient();

        var response = await client.GetAsync(callback, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var problem = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal("invalid_callback", problem.RootElement.GetProperty("error").GetString());
    }

    [Fact]
    public async Task AccessDeniedFromIdp_Returns400_OrRedirectsToErrorPath()
    {
        var ct = TestContext.Current.CancellationToken;

        using (var bff = await CreateBffAsync())
        {
            var client = bff.CreateAuthenticatedClient();
            var response = await SendAsync(client, await DeniedCallbackAsync(client), _lastCorrelation, ct);

            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
            Assert.Equal("access_denied", problem.RootElement.GetProperty("error").GetString());
        }

        using (var bff = await CreateBffAsync(o => o.ErrorPath = "/login-failed"))
        {
            var client = bff.CreateAuthenticatedClient();
            var response = await SendAsync(client, await DeniedCallbackAsync(client), _lastCorrelation, ct);

            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.Equal("/login-failed?error=access_denied", response.Headers.Location!.OriginalString);
        }
    }

    [Fact]
    public async Task IdpErrorWithoutCorrelationCookie_IsReportedAsTheIdpError_NotRestarted()
    {
        // The user cancels at the IdP after the correlation cookie expired. The framework
        // reports that as a correlation failure; restarting would bounce them back to the IdP.
        using var bff = await CreateBffAsync();
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var response = await client.GetAsync(await DeniedCallbackAsync(client), ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        Assert.Equal("access_denied", problem.RootElement.GetProperty("error").GetString());
    }

    [Fact]
    public async Task ArbitraryErrorWithoutCorrelationCookie_IsACallerFault_NotAServerError()
    {
        // Anyone holding a state can append an error parameter. Without the correlation cookie
        // that must not be logged as an IdP fault or answered with a 500.
        using var bff = await CreateBffAsync();
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var (callback, _) = await StartLoginAsync(client, ct);
        var state = QueryHelpers.ParseQuery(new Uri("http://localhost" + callback).Query)["state"].ToString();
        var response = await client.GetAsync($"/signin-oidc?error=server_error&state={Uri.EscapeDataString(state)}", ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        Assert.Equal("correlation_failed", problem.RootElement.GetProperty("error").GetString());
    }

    [Fact]
    public async Task IdpErrorOnAnOtherwiseValidCallback_Returns400_NotAnUnhandledException()
    {
        // With its own correlation cookie a caller can attach any error to its own sign-in.
        // That is a client-side outcome: 400 and a warning, not a 500 and an error entry.
        using var bff = await CreateBffAsync();
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var (callback, correlation) = await StartLoginAsync(client, ct);
        var state = QueryHelpers.ParseQuery(new Uri("http://localhost" + callback).Query)["state"].ToString();
        var response = await SendAsync(
            client, $"/signin-oidc?error=server_error&state={Uri.EscapeDataString(state)}", correlation, ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        Assert.Equal("idp_error", problem.RootElement.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Restart_DoesNotCarryOverADestinationOutsideTheApplication()
    {
        // A state is only bound to a browser through correlation. One that fails correlation
        // may have been issued to someone else, so an absolute destination in it is dropped.
        using var bff = await CreateBffAsync(customize: host => host.MapEndpoints(endpoints =>
            endpoints.MapGet("/start-external", context => context.ChallengeAsync(
                OpenIdConnectDefaults.AuthenticationScheme,
                new AuthenticationProperties { RedirectUri = "https://elsewhere.example/landing" }))));
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var start = await client.GetAsync("/start-external", ct);
        var idpResponse = await _idp.FrontchannelClient.GetAsync(start.Headers.Location, ct);
        var restart = await client.GetAsync(idpResponse.Headers.Location!.PathAndQuery, ct);
        Assert.Equal("idp.test", restart.Headers.Location!.Host);

        var secondIdpResponse = await _idp.FrontchannelClient.GetAsync(restart.Headers.Location, ct);
        var completed = await SendAsync(client, secondIdpResponse.Headers.Location!.PathAndQuery, Cookies(restart), ct);

        Assert.Equal(HttpStatusCode.Redirect, completed.StatusCode);
        Assert.Equal("/", completed.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task SeveralLoginEndpoints_WithoutLoginPath_StillAnswer400_WithoutLoginLink()
    {
        using var bff = await CreateBffAsync(customize: host =>
            host.UseMiddleware(app => app.UseOidcLogin("/admin/login")));
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var response = await client.GetAsync("/signin-oidc", ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        Assert.Equal("invalid_callback", problem.RootElement.GetProperty("error").GetString());
        Assert.Equal(JsonValueKind.Null, problem.RootElement.GetProperty("login").ValueKind);
    }

    [Fact]
    public async Task CodeExchangeFailure_RedirectsToErrorPath_WhenConfigured()
    {
        using var bff = await CreateBffAsync(o => o.ErrorPath = "/login-failed");
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        // A valid state and correlation cookie, but a code the IdP never issued.
        var (callback, correlation) = await StartLoginAsync(client, ct);
        var state = QueryHelpers.ParseQuery(new Uri("http://localhost" + callback).Query)["state"].ToString();
        var response = await SendAsync(
            client, $"/signin-oidc?code=unknown&state={Uri.EscapeDataString(state)}", correlation, ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/login-failed?error=sign_in_failed", response.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task CodeExchangeFailure_WithoutErrorPath_StaysUnhandled()
    {
        using var bff = await CreateBffAsync();
        var client = bff.CreateAuthenticatedClient();
        var ct = TestContext.Current.CancellationToken;

        var (callback, correlation) = await StartLoginAsync(client, ct);
        var state = QueryHelpers.ParseQuery(new Uri("http://localhost" + callback).Query)["state"].ToString();

        await Assert.ThrowsAnyAsync<Exception>(() => SendAsync(
            client, $"/signin-oidc?code=unknown&state={Uri.EscapeDataString(state)}", correlation, ct));
    }

    private List<string> _lastCorrelation = [];

    private async Task<string> DeniedCallbackAsync(HttpClient client)
    {
        var (callback, correlation) = await StartLoginAsync(client, TestContext.Current.CancellationToken);
        _lastCorrelation = correlation;
        var state = QueryHelpers.ParseQuery(new Uri("http://localhost" + callback).Query)["state"].ToString();
        return $"/signin-oidc?error=access_denied&state={Uri.EscapeDataString(state)}";
    }

    /// <summary>Runs login + IdP authorize and returns the callback URL plus the correlation cookies.</summary>
    private async Task<(string Callback, List<string> Correlation)> StartLoginAsync(HttpClient client, CancellationToken ct)
    {
        var login = await client.GetAsync("/bff/login", ct);
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        var idpResponse = await _idp.FrontchannelClient.GetAsync(login.Headers.Location, ct);
        return (idpResponse.Headers.Location!.PathAndQuery, Cookies(login));
    }

    private static Task<HttpResponseMessage> SendAsync(
        HttpClient client, string pathAndQuery, List<string> cookies, CancellationToken ct)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, pathAndQuery);
        foreach (var cookie in cookies)
        {
            request.Headers.Add("Cookie", cookie);
        }
        return client.SendAsync(request, ct);
    }

    private static List<string> Cookies(HttpResponseMessage response)
        => response.Headers.TryGetValues("Set-Cookie", out var values)
            ? [.. values.Select(v => v.Split(';', 2)[0]).Where(v => !v.EndsWith('=')) ]
            : [];

    private Task<IHost> CreateBffAsync(
        Action<SignInFailureConfiguration>? configure = null,
        Action<PortaTestHost>? customize = null)
    {
        var host = new PortaTestHost().WithFakeIdp(_idp);
        customize?.Invoke(host);
        if (configure is not null)
        {
            host.ConfigureServices(services =>
                services.Configure<SessionAuthenticationConfiguration>(o => configure(o.SignInFailure)));
        }
        return host.StartAsync();
    }
}
