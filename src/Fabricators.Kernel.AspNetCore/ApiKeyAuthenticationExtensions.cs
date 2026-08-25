using Microsoft.AspNetCore.Authentication;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>Registration helpers for the API key authentication scheme.</summary>
public static class ApiKeyAuthenticationExtensions
{
    /// <summary>Adds the API key scheme under <see cref="ApiKeyDefaults.AuthenticationScheme"/>.</summary>
    public static AuthenticationBuilder AddApiKey(
        this AuthenticationBuilder builder,
        Action<ApiKeyAuthenticationOptions> configureOptions)
        => builder.AddApiKey(ApiKeyDefaults.AuthenticationScheme, configureOptions);

    /// <summary>Adds the API key scheme under <paramref name="authenticationScheme"/>.</summary>
    public static AuthenticationBuilder AddApiKey(
        this AuthenticationBuilder builder,
        string authenticationScheme,
        Action<ApiKeyAuthenticationOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddScheme<ApiKeyAuthenticationOptions, ApiKeyAuthenticationHandler>(
            authenticationScheme, configureOptions);
    }
}
