using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.AspNetCore;

// Endpoint metadata of RequireTasselliTenant.
internal sealed class TenantMark
{
    internal static TenantMark Instance { get; } = new();
}

// Whether UseTasselliTenant is in the pipeline, for the start check.
internal sealed class TenantPipeline
{
    internal bool Installed { get; set; }
}

// The checks of the marked endpoints. They run when an endpoint is built;
// UseTasselliTenant and the startup filter build them all before the server
// listens, so a mistake stops the start.
internal static class TenantEndpoints
{
    /// <summary>Every mapped endpoint, built and checked.</summary>
    internal static IReadOnlyList<Endpoint> All(IServiceProvider services) =>
        services.GetService<EndpointDataSource>()?.Endpoints ?? [];

    /// <summary>Checks a marked endpoint and refuses to run it outside UseTasselliTenant, or as another user than the session it admitted.</summary>
    internal static void Protect(EndpointBuilder endpoint)
    {
        // Once per endpoint, whether the convention sits on a group, on the
        // endpoint or on both.
        if (endpoint.Metadata.OfType<Protected>().Any())
        {
            return;
        }
        endpoint.Metadata.Add(Protected.Instance);
        if (endpoint.Metadata.OfType<HubMetadata>().Any())
        {
            throw new InvalidOperationException(
                "RequireTasselliTenant cannot mark a SignalR hub: a connection can outlive the membership it started with. Authorize each hub method and call ITenantScope.RunAsync: "
                    + endpoint.DisplayName
                    + "."
            );
        }
        if (endpoint.Metadata.OfType<TasselliAssuranceTenant>().Any())
        {
            throw new InvalidOperationException(
                "RequireTasselliTenant takes the tenant from the session, so its endpoint cannot name another one in RequireTasselliAssurance: "
                    + endpoint.DisplayName
                    + "."
            );
        }
        if (Missing(endpoint.ApplicationServices) is { } missing)
        {
            throw new InvalidOperationException(
                "RequireTasselliTenant needs "
                    + missing
                    + ": "
                    + endpoint.DisplayName
                    + "."
            );
        }
        RequestDelegate next = endpoint.RequestDelegate
            ?? throw new InvalidOperationException(
                "The endpoint has no request delegate to protect."
            );
        endpoint.RequestDelegate = http =>
            TenantAccess.IsAdmitted(http)
                ? next(http)
                : throw new InvalidOperationException(
                    "An endpoint with RequireTasselliTenant ran outside its tenant. Call UseTasselliTenant after UseRouting and UseAuthorization, and do not run the endpoint inside RunInTasselliTenantAsync."
                );
    }

    /// <summary>The registration an admission lacks, or null.</summary>
    internal static string? Missing(IServiceProvider services)
    {
        IServiceProviderIsService known =
            services.GetRequiredService<IServiceProviderIsService>();
        return !known.IsService(typeof(ITenantScope)) ? "AddTasselliTenantScope"
            : !known.IsService(typeof(IdentityEndpoints.IdentityRegistration))
                ? "AddTasselliIdentity"
            : !known.IsService(typeof(ISessionClaimsSource))
                ? "an ISessionClaimsSource, which says who may use a tenant"
            : null;
    }

    private sealed class Protected
    {
        internal static Protected Instance { get; } = new();
    }
}

// Stops the start when an endpoint is marked and UseTasselliTenant was never
// called: without the middleware nothing else looks at the endpoints before
// the first request. Without a scope it does nothing.
internal sealed class TenantStartupFilter(TenantPipeline pipeline)
    : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(
        Action<IApplicationBuilder> next
    ) =>
        app =>
        {
            next(app);
            if (
                pipeline.Installed
                || app
                    .ApplicationServices.GetService<IServiceProviderIsService>()
                    ?.IsService(typeof(ITenantScope))
                    is not true
            )
            {
                return;
            }
            Endpoint? marked = TenantEndpoints
                .All(app.ApplicationServices)
                .FirstOrDefault(endpoint =>
                    endpoint.Metadata.GetMetadata<TenantMark>() is not null
                );
            if (marked is not null)
            {
                throw new InvalidOperationException(
                    "Call UseTasselliTenant after UseAuthorization: RequireTasselliTenant marks "
                        + marked.DisplayName
                        + "."
                );
            }
        };

    // Also with the identity services, which every marked endpoint needs: the
    // scope can be the one of another package.
    internal static void Add(IServiceCollection services)
    {
        services.TryAddSingleton<TenantPipeline>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IStartupFilter, TenantStartupFilter>()
        );
    }
}
