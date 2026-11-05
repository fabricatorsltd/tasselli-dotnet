using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>Registration and endpoint conventions for enforced antiforgery validation.</summary>
public static class AntiforgeryExtensions
{
    /// <summary>
    /// Registers token services with secure cookie defaults and an X-XSRF-TOKEN header.
    /// The host supplies its own cookie name and authorization configuration.
    /// </summary>
    public static IServiceCollection AddAntiforgeryEnforcement(this IServiceCollection services,
        Action<AntiforgeryOptions>? configure = null)
    {
        services.AddAntiforgery(options =>
        {
            options.HeaderName = "X-XSRF-TOKEN";
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            configure?.Invoke(options);
        });
        return services;
    }

    /// <summary>Protects an anonymous unsafe endpoint; the last explicit antiforgery convention wins.</summary>
    public static TBuilder RequireAntiforgery<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder
    {
        builder.Finally(endpoint => endpoint.Metadata.Add(AntiforgeryRequiredMetadata.Instance));
        return builder;
    }

    /// <summary>
    /// Adds the enforcing gate after UseAuthorization, before application side effects.
    /// UseAntiforgery alone does not reject invalid tokens on JSON minimal APIs.
    /// </summary>
    public static IApplicationBuilder UseAntiforgeryEnforcement(this IApplicationBuilder app) =>
        app.UseMiddleware<AntiforgeryEnforcementMiddleware>();
}

file sealed class AntiforgeryRequiredMetadata : IAntiforgeryMetadata
{
    public static readonly AntiforgeryRequiredMetadata Instance = new();
    public bool RequiresValidation => true;
}
