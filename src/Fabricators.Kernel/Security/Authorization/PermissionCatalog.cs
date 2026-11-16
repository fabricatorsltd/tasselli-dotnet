using System.Collections.Frozen;

namespace Fabricators.Kernel.Security.Authorization;

/// <summary>
/// An immutable, exact-match registry. Duplicate identifiers are errors.
/// </summary>
public sealed class PermissionCatalog
{
    private readonly FrozenDictionary<
        string,
        PermissionDefinition
    > _definitions;

    public IReadOnlyCollection<PermissionDefinition> Definitions =>
        _definitions.Values;

    public PermissionCatalog(IEnumerable<PermissionDefinition> definitions)
    {
        ArgumentNullException.ThrowIfNull(definitions);
        var items = new Dictionary<string, PermissionDefinition>(
            StringComparer.Ordinal
        );
        foreach (PermissionDefinition definition in definitions)
        {
            ArgumentNullException.ThrowIfNull(definition);
            if (!items.TryAdd(definition.Id, definition))
            {
                throw new ArgumentException("Duplicate permission identifier.");
            }
        }
        _definitions = items.ToFrozenDictionary(StringComparer.Ordinal);
    }

    /// <summary>
    /// Unknown, differently cased and wildcard identifiers have no definition.
    /// </summary>
    public PermissionDefinition? Find(string id) =>
        id is not null
        && _definitions.TryGetValue(id, out PermissionDefinition? value)
            ? value
            : null;
}
