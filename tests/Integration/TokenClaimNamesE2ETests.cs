using System.Net.Http.Json;
using System.Net.Mime;
using System.Security.Claims;

using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Hosting;

namespace b17s.Porta.Tests.Integration;

/// <summary>
/// The ASP.NET Core handlers rename some token claims on the way in (<c>sub</c> becomes
/// <see cref="ClaimTypes.NameIdentifier"/>, <c>role</c> becomes <see cref="ClaimTypes.Role"/>).
/// Transformers address claims by the name they have in the token, whichever name the principal
/// carries them under.
/// </summary>
public sealed class TokenClaimNamesE2ETests
{
    private const string BackendBase = "http://backend.test";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SessionUser_IsKnownToTransformersByTheirTokenClaims(bool queryUserInfo)
    {
        // Without UserInfo the id_token is the only source of claims, and its `sub` reaches the
        // principal under the renamed type only.
        using var idp = new FakeIdp();
        using var backend = new FakeBackend(BackendBase);
        backend.MapGet("/data", async ctx =>
        {
            ctx.Response.ContentType = MediaTypeNames.Application.Json;
            await ctx.Response.WriteAsJsonAsync(new Identity());
        });

        var identity = new ClaimsIdentity(authenticationType: "fake-idp");
        identity.AddClaim(new Claim("sub", "user-1"));
        identity.AddClaim(new Claim("email", "user@example.com"));
        identity.AddClaim(new Claim("name", "Test User"));
        identity.AddClaim(new Claim("role", "admin"));
        identity.AddClaim(new Claim("role", "auditor"));
        idp.NextUserIdentity = identity;

        using var bff = await new PortaTestHost()
            .WithFakeIdp(idp)
            .WithBackend(backend)
            .WithAuthorization()
            .WithConfiguration(new Dictionary<string, string?>
            {
                ["SessionAuthentication:QueryUserInfoEndpoint"] = queryUserInfo ? "true" : "false",
            })
            .ConfigureServices(services => services.AddPortaTransformer<IdentityEcho>())
            .MapEndpoints(endpoints => endpoints
                .MapTransformer<IdentityEcho, Identity>()
                .FromGet("/api/me")
                .ToBackend("GET", $"{BackendBase}/data")
                .RequireAuth()
                .Build())
            .StartAsync();
        var ct = TestContext.Current.CancellationToken;

        var client = await bff.LoginAsync(idp, ct);
        var me = await client.GetFromJsonAsync<Identity>("/api/me", ct);

        Assert.Equal("user-1", me!.UserId);
        Assert.Equal("user@example.com", me.Email);
        Assert.Equal(["admin", "auditor"], me.Roles);

        // Per-user cache keys tell users of different issuers apart by it.
        Assert.Equal(idp.Authority, me.Issuer);
    }

    public sealed class Identity
    {
        public string? UserId { get; set; }
        public string? Email { get; set; }
        public string[] Roles { get; set; } = [];
        public string? Issuer { get; set; }
    }

    private sealed class IdentityEcho : ITransformer<Identity>
    {
        public Task<Identity> TransformAsync(TransformerContext context) =>
            Task.FromResult(new Identity
            {
                UserId = context.UserId,
                Email = context.GetClaim("email"),
                Roles = [.. context.GetClaims("role")],
                Issuer = context.GetClaim("iss"),
            });
    }
}
