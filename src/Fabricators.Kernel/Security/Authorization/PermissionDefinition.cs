namespace Fabricators.Kernel.Security.Authorization;

/// <summary>
/// A stable capability owned by a package or product, never a role.
/// </summary>
public sealed record PermissionDefinition
{
    public string Id { get; }
    public string Owner { get; }
    public string Description { get; }

    public PermissionDefinition(string id, string owner, string description)
    {
        ValidateIdentifier(id);
        ValidateIdentifier(owner);
        ArgumentException.ThrowIfNullOrWhiteSpace(description);
        if (description.Length > 512 || description.Any(char.IsControl))
        {
            throw new ArgumentException("Invalid permission description.");
        }
        Id = id;
        Owner = owner;
        Description = description;
    }

    /// <summary>
    /// Require bounded lowercase dotted identifiers without wildcards.
    /// </summary>
    public static void ValidateIdentifier(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (
            value.Length > 128
            || value
                .Split('.')
                .Any(segment =>
                    segment.Length == 0
                    || segment[0] is < 'a' or > 'z'
                    || segment.Any(c =>
                        c
                            is not (>= 'a' and <= 'z')
                                and not (>= '0' and <= '9')
                                and not '-'
                    )
                )
        )
        {
            throw new ArgumentException("Invalid permission identifier.");
        }
    }
}

/// <summary>
/// Foundation-owned operations. Assignment belongs to the consumer.
/// </summary>
public static class FoundationPermissions
{
    public const string DiagnosticsRead = "foundation.diagnostics.read";

    public static IReadOnlyList<PermissionDefinition> Definitions { get; } =
        Array.AsReadOnly<PermissionDefinition>([
            new(
                DiagnosticsRead,
                "foundation",
                "Read server diagnostic timing for an authorized request."
            ),
        ]);
}
