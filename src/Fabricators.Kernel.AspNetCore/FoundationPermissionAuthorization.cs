using System.Security.Claims;
using Fabricators.Kernel.Security.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>
/// A current authenticated actor and resource resolved by the product.
/// </summary>
public sealed record PermissionBinding(
    PermissionActor Actor,
    PermissionResource? Resource = null
);

/// <summary>
/// Bind the authenticated principal to current trusted authority/resource state.
/// Return null for a revoked, ambiguous, mismatched or inadmissible identity.
/// </summary>
public interface IPermissionRequestBinder
{
    Task<PermissionBinding?> BindAsync(
        ClaimsPrincipal principal,
        object? resource,
        CancellationToken cancellationToken = default
    );
}

/// <summary>
/// Requires a registered capability, not a claim or a role name.
/// </summary>
public sealed class FoundationPermissionRequirement(string permission)
    : IAuthorizationRequirement
{
    public string Permission { get; } = permission;
}

/// <summary>
/// Calls product binding and live authorization; absent adapters deny.
/// </summary>
public sealed class FoundationPermissionHandler(
    PermissionChecker checker,
    IPermissionRequestBinder? binder = null
) : AuthorizationHandler<FoundationPermissionRequirement>
{
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        FoundationPermissionRequirement requirement
    )
    {
        if (
            binder is null
            || !context.User.Identities.Any(identity =>
                identity.IsAuthenticated
            )
        )
        {
            context.Fail();
            return;
        }
        CancellationToken ct = context.Resource is HttpContext http
            ? http.RequestAborted
            : CancellationToken.None;
        PermissionBinding? binding = await binder.BindAsync(
            context.User,
            context.Resource,
            ct
        );
        if (
            binding is not null
            && await checker.IsGrantedAsync(
                binding.Actor,
                requirement.Permission,
                binding.Resource,
                ct
            )
        )
        {
            context.Succeed(requirement);
        }
        else
        {
            context.Fail();
        }
    }
}

/// <summary>
/// Optional ASP.NET bindings for the provider-free permission contracts.
/// </summary>
public static class FoundationPermissionAuthorization
{
    /// <summary>
    /// Configure once with approved definitions. Register scoped product binder and
    /// authorizer separately; there is no claim-based or allow-all fallback.
    /// </summary>
    public static IServiceCollection AddFoundationAuthorization(
        this IServiceCollection services,
        params PermissionDefinition[] additionalPermissions
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(additionalPermissions);
        if (services.Any(item => item.ServiceType == typeof(PermissionCatalog)))
        {
            throw new InvalidOperationException(
                "Configure the Foundation permission catalog once."
            );
        }
        var catalog = new PermissionCatalog([
            .. FoundationPermissions.Definitions,
            .. additionalPermissions,
        ]);
        services.AddSingleton(catalog);
        services.AddScoped(provider => new PermissionChecker(
            catalog,
            provider.GetService<IPermissionAuthorizer>()
        ));
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<
                IAuthorizationHandler,
                FoundationPermissionHandler
            >()
        );
        services.AddAuthorization();
        return services;
    }

    /// <summary>
    /// Add a live permission requirement without removing other endpoint
    /// policies.
    /// </summary>
    public static TBuilder RequireFoundationPermission<TBuilder>(
        this TBuilder builder,
        string permission
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        PermissionDefinition.ValidateIdentifier(permission);
        return builder.RequireAuthorization(policy =>
            policy
                .RequireAuthenticatedUser()
                .AddRequirements(
                    new FoundationPermissionRequirement(permission)
                )
        );
    }
}
