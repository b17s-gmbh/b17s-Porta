using System.Security.Claims;

using b17s.Porta.Auth.Providers;

namespace b17s.Porta.Tests.Auth.Providers;

public class PrincipalClaimsTests
{
    [Fact]
    public void AClaimTheTokenHandlerRenamed_IsListedUnderItsTokenNameToo()
    {
        var claims = new Dictionary<string, string[]>();

        PrincipalClaims.CopyTo([Renamed(ClaimTypes.NameIdentifier, "sub", "user-1")], claims);

        Assert.Equal(["user-1"], claims["sub"]);
        Assert.Equal(["user-1"], claims[ClaimTypes.NameIdentifier]);
    }

    [Fact]
    public void MultiValuedClaims_KeepAllTheirValues()
    {
        var claims = new Dictionary<string, string[]>();

        PrincipalClaims.CopyTo(
            [
                Renamed(ClaimTypes.Role, "role", "admin"),
                Renamed(ClaimTypes.Role, "roles", "auditor"),
                new Claim("scope", "read"),
                new Claim("scope", "write"),
            ],
            claims);

        Assert.Equal(["admin", "auditor"], claims[ClaimTypes.Role]);
        Assert.Equal(["admin"], claims["role"]);
        Assert.Equal(["auditor"], claims["roles"]);
        Assert.Equal(["read", "write"], claims["scope"]);
    }

    [Fact]
    public void TheSameValueFromIdTokenAndUserInfo_IsListedOnce()
    {
        var claims = new Dictionary<string, string[]>();

        PrincipalClaims.CopyTo(
            [Renamed(ClaimTypes.NameIdentifier, "sub", "user-1"), new Claim("sub", "user-1")], claims);

        Assert.Equal(["user-1"], claims["sub"]);
    }

    private static Claim Renamed(string type, string tokenName, string value)
    {
        var claim = new Claim(type, value);
        claim.Properties[PrincipalClaims.TokenNameProperty] = tokenName;
        return claim;
    }
}
