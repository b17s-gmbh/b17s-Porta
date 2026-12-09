using b17s.Porta.Auth.Tokens;

namespace b17s.Porta.Tests.Auth.Tokens;

/// <summary>
/// A JWT-bearer registration with no usable authority or audience used to boot cleanly and then
/// reject every token. The validator moves that to startup.
/// </summary>
public class JwtBearerAuthOptionsValidatorTests
{
    private static JwtBearerAuthOptions Valid() => new()
    {
        Authority = "https://idp.example.com",
        ValidAudiences = ["api"],
    };

    private static Microsoft.Extensions.Options.ValidateOptionsResult Validate(JwtBearerAuthOptions options)
        => new JwtBearerAuthOptionsValidator().Validate(name: null, options);

    [Fact]
    public void Baseline_IsValid()
        => Assert.True(Validate(Valid()).Succeeded);

    [Theory]
    [InlineData("")]
    [InlineData("not-a-url")]
    [InlineData("ftp://idp.example.com")]
    public void MissingOrUnusableAuthority_Fails(string authority)
    {
        var options = Valid();
        options.Authority = authority;

        Assert.False(Validate(options).Succeeded);
    }

    [Fact]
    public void HttpAuthority_IsAccepted_OnlyWhenHttpsMetadataIsNotRequired()
    {
        var options = Valid();
        options.Authority = "http://idp.internal";
        Assert.False(Validate(options).Succeeded);

        options.RequireHttpsMetadata = false;
        Assert.True(Validate(options).Succeeded);
    }

    [Fact]
    public void AudienceValidationWithoutAudiences_Fails()
    {
        var options = Valid();
        options.ValidAudiences = [];
        Assert.False(Validate(options).Succeeded);

        options.ValidateAudience = false;
        Assert.True(Validate(options).Succeeded);
    }
}
