using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;

namespace Fabricators.Kernel.AspNetCore;

public static class ApiScopeEndpointExtensions
{
    /// <summary>Requires all supplied machine-consumer scopes on an endpoint.</summary>
    public static TBuilder RequireApiScope<TBuilder>(this TBuilder builder, params string[] scopes)
        where TBuilder : IEndpointConventionBuilder
        => builder.RequireApiScopeForScheme(ApiKeyDefaults.AuthenticationScheme, scopes);

    /// <summary>Requires all scopes using a specifically named API-key scheme.</summary>
    public static TBuilder RequireApiScopeForScheme<TBuilder>(
        this TBuilder builder,
        string authenticationScheme,
        params string[] scopes)
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(authenticationScheme);
        ArgumentNullException.ThrowIfNull(scopes);

        return builder.RequireAuthorization(policy => policy
            .AddAuthenticationSchemes(authenticationScheme)
            .RequireAuthenticatedUser()
            .AddRequirements(new ApiScopeRequirement(scopes)));
    }
}
