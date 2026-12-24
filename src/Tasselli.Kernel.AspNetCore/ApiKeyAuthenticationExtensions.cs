using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>Registration helpers for the API key authentication scheme.</summary>
public static class ApiKeyAuthenticationExtensions
{
    /// <summary>Registers the authorization handler used by <c>RequireApiScope</c>.</summary>
    public static IServiceCollection AddApiScopeAuthorization(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<IAuthorizationHandler, ApiScopeAuthorizationHandler>();
        return services;
    }

    /// <summary>Adds the API key scheme under <see cref="ApiKeyDefaults.AuthenticationScheme"/>.</summary>
    public static AuthenticationBuilder AddApiKey(
        this AuthenticationBuilder builder,
        Action<ApiKeyAuthenticationOptions> configureOptions)
        => builder.AddApiKey(ApiKeyDefaults.AuthenticationScheme, configureOptions);

    /// <summary>
    /// Adds the API key scheme under <paramref name="authenticationScheme"/>. The host does not start when an
    /// IApiKeyResolver is registered and the scheme also sets Keys or a Validator.
    /// </summary>
    public static AuthenticationBuilder AddApiKey(
        this AuthenticationBuilder builder,
        string authenticationScheme,
        Action<ApiKeyAuthenticationOptions> configureOptions)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.AddOptions<ApiKeyResolverCheck>(authenticationScheme).ValidateOnStart();
        builder.Services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<ApiKeyResolverCheck>, ApiKeyResolverValidation>());
        return builder.AddScheme<ApiKeyAuthenticationOptions, ApiKeyAuthenticationHandler>(
            authenticationScheme, configureOptions);
    }
}
