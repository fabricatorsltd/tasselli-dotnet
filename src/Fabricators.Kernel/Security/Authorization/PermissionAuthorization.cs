namespace Fabricators.Kernel.Security.Authorization;

/// <summary>
/// Separates human and workload subjects within an authority.
/// </summary>
public enum PermissionActorKind
{
    None,
    Human,
    Workload,
}

/// <summary>
/// A server-verified subject; never construct from caller-supplied owner IDs.
/// </summary>
public sealed record PermissionActor(
    string Authority,
    string Subject,
    PermissionActorKind Kind
);

/// <summary>
/// Opaque product-owned resource and scope keys; no example product tenancy model is
/// imposed.
/// </summary>
public sealed record PermissionResource(
    string Kind,
    string Id,
    string? Scope = null
);

/// <summary>
/// The exact registered operation and its trusted actor/resource context.
/// </summary>
public sealed record PermissionRequest(
    PermissionActor Actor,
    PermissionDefinition Permission,
    PermissionResource? Resource
);

/// <summary>
/// Evaluate current grants, resource ownership and product constraints on every call.
/// Token roles/scopes and authentication assurance do not grant permission implicitly.
/// </summary>
public interface IPermissionAuthorizer
{
    Task<bool> IsGrantedAsync(
        PermissionRequest request,
        CancellationToken cancellationToken = default
    );
}

/// <summary>
/// Reject unknown operations or missing adapters without caching decisions.
/// </summary>
public sealed class PermissionChecker(
    PermissionCatalog catalog,
    IPermissionAuthorizer? authorizer = null
)
{
    public Task<bool> IsGrantedAsync(
        PermissionActor actor,
        string permission,
        PermissionResource? resource = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(actor);
        cancellationToken.ThrowIfCancellationRequested();
        PermissionDefinition? definition = catalog.Find(permission);
        if (
            definition is null
            || authorizer is null
            || actor.Kind
                is not (
                    PermissionActorKind.Human
                    or PermissionActorKind.Workload
                )
            || !ValidKey(actor.Authority)
            || !ValidKey(actor.Subject)
            || resource is not null
                && (
                    !ValidKey(resource.Kind)
                    || !ValidKey(resource.Id)
                    || resource.Scope is not null && !ValidKey(resource.Scope)
                )
        )
        {
            return Task.FromResult(false);
        }
        return authorizer.IsGrantedAsync(
            new PermissionRequest(actor, definition, resource),
            cancellationToken
        );
    }

    private static bool ValidKey(string value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= 512
        && !value.Any(char.IsControl);
}
