using System.Globalization;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Tenancy.Catalog;

// Seals the connection of a tenant database. The purpose names the tenant, the
// index and the access role, so a value copied to another row does not open.
internal static class TenantConnectionSeal
{
    /// <summary>The longest sealed value the catalog stores.</summary>
    public const int MaximumLength = 16_384;

    public static string Seal(
        ISecretProtector protector,
        string tenantId,
        short index,
        TenantDatabaseAccess access,
        string connection
    )
    {
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentException.ThrowIfNullOrWhiteSpace(connection);
        string value = protector.Protect(
            Scope(tenantId, index, access),
            connection
        );
        return value.Length <= MaximumLength
            ? value
            : throw new ArgumentException(
                "The connection string is too long for the catalog.",
                nameof(connection)
            );
    }

    public static string Open(
        ISecretProtector protector,
        string tenantId,
        short index,
        TenantDatabaseAccess access,
        string value
    )
    {
        ArgumentNullException.ThrowIfNull(protector);
        return protector.Unprotect(Scope(tenantId, index, access), value);
    }

    // Frozen: a change makes every stored connection unreadable.
    private static SecretProtectionScope Scope(
        string tenantId,
        short index,
        TenantDatabaseAccess access
    ) =>
        new(
            "tasselli.tenancy",
            [
                "connection",
                tenantId,
                index.ToString(CultureInfo.InvariantCulture),
                access switch
                {
                    TenantDatabaseAccess.Application => "application",
                    TenantDatabaseAccess.Sealer => "sealer",
                    TenantDatabaseAccess.Retention => "retention",
                    _ => throw new ArgumentOutOfRangeException(nameof(access)),
                },
            ]
        );
}
