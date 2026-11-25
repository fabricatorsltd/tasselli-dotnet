using System.Collections.Frozen;

namespace Fabricators.Kernel.Security.Authorization;

/// <summary>
/// Sends each request only to the authorizer of the permission's exact owner.
/// Owners without one are denied unless an explicit fallback is supplied.
/// </summary>
public sealed class PermissionOwnerRouter : IPermissionAuthorizer
{
    private readonly FrozenDictionary<string, IPermissionAuthorizer> _owners;
    private readonly IPermissionAuthorizer? _fallback;

    public PermissionOwnerRouter(
        IEnumerable<KeyValuePair<string, IPermissionAuthorizer>> owners,
        IPermissionAuthorizer? fallback = null
    )
    {
        ArgumentNullException.ThrowIfNull(owners);
        var items = new Dictionary<string, IPermissionAuthorizer>(
            StringComparer.Ordinal
        );
        foreach ((string owner, IPermissionAuthorizer authorizer) in owners)
        {
            PermissionDefinition.ValidateIdentifier(owner);
            ArgumentNullException.ThrowIfNull(authorizer);
            if (!items.TryAdd(owner, authorizer))
            {
                throw new ArgumentException("Duplicate permission owner.");
            }
        }
        _owners = items.ToFrozenDictionary(StringComparer.Ordinal);
        _fallback = fallback;
    }

    public Task<bool> IsGrantedAsync(
        PermissionRequest request,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        IPermissionAuthorizer? authorizer = _owners.TryGetValue(
            request.Permission.Owner,
            out IPermissionAuthorizer? owned
        )
            ? owned
            : _fallback;
        return authorizer is null
            ? Task.FromResult(false)
            : authorizer.IsGrantedAsync(request, cancellationToken);
    }
}
