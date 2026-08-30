using Fabricators.Kernel.Security;
using Microsoft.AspNetCore.Authorization;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>Requires every named API scope to be present on the current identity.</summary>
public sealed class ApiScopeRequirement : IAuthorizationRequirement
{
    public ApiScopeRequirement(IReadOnlyCollection<string> scopes)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        if (scopes.Count == 0 || scopes.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("At least one non-empty scope is required.", nameof(scopes));
        }

        Scopes = scopes.Distinct(StringComparer.Ordinal).ToArray();
    }

    public IReadOnlyList<string> Scopes { get; }
}

/// <summary>Evaluates <see cref="ApiScopeRequirement"/> against foundation scope claims.</summary>
public sealed class ApiScopeAuthorizationHandler : AuthorizationHandler<ApiScopeRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        ApiScopeRequirement requirement)
    {
        var granted = context.User.Identities
            .Where(static identity => identity.IsAuthenticated)
            .SelectMany(static identity => identity.FindAll(FabricatorsClaimTypes.Scope))
            .Select(static claim => claim.Value)
            .ToHashSet(StringComparer.Ordinal);

        if (context.User.Identities.Any(static identity => identity.IsAuthenticated)
            && requirement.Scopes.All(granted.Contains))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
