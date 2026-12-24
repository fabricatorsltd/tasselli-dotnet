using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.Security;

namespace Tasselli.Kernel.AspNetCore;

// The start check of one API key scheme, under the scheme's name. Apart from
// the scheme's own options, so a host without a resolver validates those when
// it always did.
internal sealed class ApiKeyResolverCheck;

// A registered IApiKeyResolver answers for every API key scheme. Keys or a
// Validator of a scheme would be ignored beside it, so they stop the start.
internal sealed class ApiKeyResolverValidation(
    IServiceProviderIsService registered,
    IOptionsMonitor<ApiKeyAuthenticationOptions> schemes,
    IServiceScopeFactory scopes
) : IValidateOptions<ApiKeyResolverCheck>
{
    public ValidateOptionsResult Validate(
        string? name,
        ApiKeyResolverCheck options
    )
    {
        if (
            !registered.IsService(typeof(IApiKeyResolver))
            || Conflict(name, schemes.Get(name)) is not { } conflict
        )
        {
            return ValidateOptionsResult.Success;
        }
        // A host that registers the handler through its original constructor
        // gives it no resolver, and its schemes use what they set.
        using IServiceScope scope = scopes.CreateScope();
        return scope
            .ServiceProvider.GetRequiredService<ApiKeyAuthenticationHandler>()
            .HasResolver
            ? ValidateOptionsResult.Fail(conflict)
            : ValidateOptionsResult.Success;
    }

    // What the scheme sets that a resolver replaces; null when nothing. Never
    // a key.
    internal static string? Conflict(
        string? scheme,
        ApiKeyAuthenticationOptions options
    )
    {
        string? settings = (
            options.Keys is { Count: > 0 },
            options.Validator is not null
        ) switch
        {
            (true, true) => "Keys and Validator",
            (true, false) => "Keys",
            (false, true) => "Validator",
            _ => null,
        };
        return settings is null
            ? null
            : "The registered IApiKeyResolver answers for every API key scheme. Remove "
                + settings
                + " from the scheme '"
                + scheme
                + "', or remove the resolver.";
    }
}
