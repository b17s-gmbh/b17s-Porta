using Microsoft.Extensions.Options;

namespace b17s.Porta.Auth.Tokens;

/// <summary>
/// Validates <see cref="JwtBearerAuthOptions"/> at startup. Without it a missing authority (a
/// typo in a configuration key is enough) boots cleanly and then rejects every bearer token,
/// because there is no metadata to validate against.
/// </summary>
internal sealed class JwtBearerAuthOptionsValidator : IValidateOptions<JwtBearerAuthOptions>
{
    public ValidateOptionsResult Validate(string? name, JwtBearerAuthOptions options)
    {
        var errors = new List<string>();

        if (string.IsNullOrWhiteSpace(options.Authority))
        {
            errors.Add("JwtBearerAuthOptions.Authority is required.");
        }
        else if (!Uri.TryCreate(options.Authority, UriKind.Absolute, out var authority)
            || (authority.Scheme != Uri.UriSchemeHttp && authority.Scheme != Uri.UriSchemeHttps))
        {
            errors.Add($"JwtBearerAuthOptions.Authority must be an absolute http(s) URL. Got: '{options.Authority}'.");
        }
        else if (authority.Scheme == Uri.UriSchemeHttp && options.RequireHttpsMetadata)
        {
            errors.Add(
                "JwtBearerAuthOptions.Authority uses http while RequireHttpsMetadata is true. " +
                "Use an https authority (or, for local development only, set RequireHttpsMetadata=false).");
        }

        if (options.ValidateAudience && (options.ValidAudiences is null || options.ValidAudiences.Count == 0))
        {
            errors.Add(
                "JwtBearerAuthOptions.ValidAudiences must contain at least one audience when ValidateAudience " +
                "is true; with none configured every token is rejected.");
        }

        if (options.ClockSkew < TimeSpan.Zero)
        {
            errors.Add($"JwtBearerAuthOptions.ClockSkew must not be negative. Got: {options.ClockSkew}.");
        }

        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }
}
