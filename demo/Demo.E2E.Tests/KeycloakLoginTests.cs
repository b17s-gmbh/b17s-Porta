using Microsoft.Playwright;

using Xunit;

namespace Demo.E2E.Tests;

/// <summary>
/// Full interactive OIDC login against Keycloak driven by a real (headless) browser:
/// /bff/login → Keycloak login form → callback → authenticated BFF session.
/// </summary>
[Collection(DemoCollection.Name)]
public sealed class KeycloakLoginTests(AppHostFixture fixture)
{
    [Fact]
    public async Task Interactive_login_establishes_an_authenticated_bff_session()
    {
        await using var context = await fixture.Browser.NewContextAsync(
            new BrowserNewContextOptions { IgnoreHTTPSErrors = true });
        var page = await context.NewPageAsync();

        // Kick off the BFF login; Porta challenges and the browser lands on the Keycloak form.
        await page.GotoAsync($"{DemoEndpoints.BffKeycloak}/bff/login");

        // Keycloak's standard login theme.
        await page.FillAsync("#username", DemoEndpoints.KeycloakUser);
        await page.FillAsync("#password", DemoEndpoints.KeycloakPassword);
        await page.ClickAsync("#kc-login");

        // After the code exchange we end up back on the BFF.
        await page.WaitForURLAsync(
            url => url.StartsWith(DemoEndpoints.BffKeycloak, StringComparison.Ordinal),
            new PageWaitForURLOptions { Timeout = 30_000 });

        // The session cookie is now set; /bff/user must return the authenticated identity.
        var response = await page.GotoAsync($"{DemoEndpoints.BffKeycloak}/bff/user");
        Assert.NotNull(response);
        Assert.Equal(200, response!.Status);

        var body = await response.TextAsync();
        Assert.Contains("\"authenticated\":true", body);
        Assert.Contains(DemoEndpoints.KeycloakUser, body);
    }

    [Fact]
    public async Task Logged_in_user_token_is_forwarded_to_the_backend()
    {
        await using var context = await fixture.Browser.NewContextAsync(
            new BrowserNewContextOptions { IgnoreHTTPSErrors = true });
        var page = await context.NewPageAsync();

        await page.GotoAsync($"{DemoEndpoints.BffKeycloak}/bff/login");
        await page.FillAsync("#username", DemoEndpoints.KeycloakUser);
        await page.FillAsync("#password", DemoEndpoints.KeycloakPassword);
        await page.ClickAsync("#kc-login");
        await page.WaitForURLAsync(
            url => url.StartsWith(DemoEndpoints.BffKeycloak, StringComparison.Ordinal),
            new PageWaitForURLOptions { Timeout = 30_000 });

        // /api/me forwards the user's access token to the backend via BackendAuthPolicies.BearerToken.
        var response = await page.GotoAsync($"{DemoEndpoints.BffKeycloak}/api/me");
        Assert.NotNull(response);
        Assert.Equal(200, response!.Status);

        var body = await response.TextAsync();
        Assert.Contains("\"userTokenForwarded\":true", body);
    }

    [Fact]
    public async Task Logout_at_the_idp_ends_the_bff_session_through_back_channel_logout()
    {
        // The session is ended at Keycloak, not at the BFF: Keycloak then posts a signed
        // logout_token to /bff/backchannel-logout. This is the one path where a real IdP's token
        // meets Porta's logout-token validation (typ header, events claim, sid).
        await using var context = await fixture.Browser.NewContextAsync(
            new BrowserNewContextOptions { IgnoreHTTPSErrors = true });
        var page = await context.NewPageAsync();

        await page.GotoAsync($"{DemoEndpoints.BffKeycloak}/bff/login");
        await page.FillAsync("#username", DemoEndpoints.KeycloakUser);
        await page.FillAsync("#password", DemoEndpoints.KeycloakPassword);
        await page.ClickAsync("#kc-login");
        await page.WaitForURLAsync(
            url => url.StartsWith(DemoEndpoints.BffKeycloak, StringComparison.Ordinal),
            new PageWaitForURLOptions { Timeout = 30_000 });

        Assert.Equal(200, await SessionStatusAsync(context));

        await LogOutAtKeycloakAsync(DemoEndpoints.KeycloakUser);

        // The browser still holds its cookie; the session behind it must be gone. Keycloak
        // delivers the logout asynchronously, so allow it a moment.
        var status = 200;
        for (var attempt = 0; attempt < 40 && status == 200; attempt++)
        {
            await Task.Delay(500, TestContext.Current.CancellationToken);
            status = await SessionStatusAsync(context);
        }

        Assert.NotEqual(200, status);
    }

    // /bff/user answers 200 for a live session; without one the BFF challenges (302 to the IdP).
    private static async Task<int> SessionStatusAsync(IBrowserContext context)
    {
        var response = await context.APIRequest.GetAsync(
            $"{DemoEndpoints.BffKeycloak}/bff/user", new APIRequestContextOptions { MaxRedirects = 0 });
        return response.Status;
    }

    private async Task LogOutAtKeycloakAsync(string username)
    {
        var ct = TestContext.Current.CancellationToken;

        using var tokenResponse = await fixture.Http.PostAsync(
            $"{DemoEndpoints.Keycloak}/realms/master/protocol/openid-connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "password",
                ["client_id"] = "admin-cli",
                ["username"] = DemoEndpoints.KeycloakAdmin,
                ["password"] = DemoEndpoints.KeycloakAdminPassword,
            }),
            ct);
        tokenResponse.EnsureSuccessStatusCode();
        using var token = System.Text.Json.JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync(ct));
        var adminToken = token.RootElement.GetProperty("access_token").GetString();

        var adminApi = $"{DemoEndpoints.Keycloak}/admin/realms/{DemoEndpoints.KeycloakRealm}";

        using var findUser = new HttpRequestMessage(HttpMethod.Get, $"{adminApi}/users?username={username}&exact=true");
        findUser.Headers.Authorization = new("Bearer", adminToken);
        using var users = await fixture.Http.SendAsync(findUser, ct);
        users.EnsureSuccessStatusCode();
        using var userList = System.Text.Json.JsonDocument.Parse(await users.Content.ReadAsStringAsync(ct));
        var userId = userList.RootElement[0].GetProperty("id").GetString();

        // Ends every session of the user and notifies each client with a back-channel logout URL.
        using var logout = new HttpRequestMessage(HttpMethod.Post, $"{adminApi}/users/{userId}/logout");
        logout.Headers.Authorization = new("Bearer", adminToken);
        using var loggedOut = await fixture.Http.SendAsync(logout, ct);
        loggedOut.EnsureSuccessStatusCode();
    }
}
