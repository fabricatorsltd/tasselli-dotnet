using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy.Catalog;

// A sealed connection and its version. Version 0 stands for a role without a
// stored connection.
internal sealed class TenantCredential(long version, string? value)
{
    public static readonly TenantCredential Missing = new(0, null);

    public long Version { get; } = version;

    public string? Sealed { get; } = value;
}

// What one read says of a tenant database that is active or suspended.
internal sealed class TenantCatalogRow(
    short index,
    string tenantId,
    TenantState state,
    Guid instanceId,
    TenantCredential[] credentials
)
{
    public short Index { get; } = index;

    public string TenantId { get; } = tenantId;

    public TenantState State { get; } = state;

    public Guid InstanceId { get; } = instanceId;

    public TenantCredential Credential(TenantDatabaseAccess access) =>
        credentials[(int)access];
}

internal interface ITenantCatalogSource
{
    /// <summary>Whether this process reads the connections of a role.</summary>
    bool Reads(TenantDatabaseAccess access);

    /// <summary>The active and the suspended databases, by index.</summary>
    Task<IReadOnlyList<TenantCatalogRow>> ReadAsync(
        CancellationToken cancellationToken
    );
}

// A context without the mapping a host has to apply: a mistake in the code, so
// its message says what is missing.
internal sealed class TenantMappingException(string message)
    : InvalidOperationException(message)
{
    public static TenantMappingException Catalog(Type context) =>
        new(
            "Call ApplyTasselliTenantCatalog in OnModelCreating of "
                + context.Name
                + "."
        );
}

// Reads the catalog in the account database. The login of a process has no
// grant on the connections of a role it does not use, so only the declared
// roles are read.
internal sealed class EfTenantCatalogSource<TAccount>(
    Func<IDbContextFactory<TAccount>> factory,
    IEnumerable<TenantDatabaseAccessRequirement> requirements
) : ITenantCatalogSource
    where TAccount : DbContext
{
    private readonly bool[] _roles =
    [
        true,
        requirements.Any(item => item.Access == TenantDatabaseAccess.Sealer),
        requirements.Any(item => item.Access == TenantDatabaseAccess.Retention),
    ];

    public bool Reads(TenantDatabaseAccess access) => _roles[(int)access];

    public async Task<IReadOnlyList<TenantCatalogRow>> ReadAsync(
        CancellationToken cancellationToken
    )
    {
        await using TAccount context = await factory()
            .CreateDbContextAsync(cancellationToken);
        if (context.Model.FindEntityType(typeof(TenantDatabaseRecord)) is null)
        {
            throw TenantMappingException.Catalog(typeof(TAccount));
        }
        // Index 0 is the account database and has no row.
        var databases = await context
            .Set<TenantDatabaseRecord>()
            .AsNoTracking()
            .Where(row =>
                row.Index > 0
                && (
                    row.State == TenantState.Active
                    || row.State == TenantState.Suspended
                )
            )
            .OrderBy(row => row.Index)
            .Select(row => new
            {
                row.Index,
                row.TenantId,
                row.State,
                row.InstanceId,
            })
            .ToListAsync(cancellationToken);
        // After the databases: the connections of a tenant are stored before
        // it becomes active, so a listed tenant has them.
        Dictionary<short, TenantCredential>?[] credentials =
        [
            await CredentialsAsync<TenantApplicationConnectionRecord>(
                context,
                TenantDatabaseAccess.Application,
                cancellationToken
            ),
            await CredentialsAsync<TenantSealerConnectionRecord>(
                context,
                TenantDatabaseAccess.Sealer,
                cancellationToken
            ),
            await CredentialsAsync<TenantRetentionConnectionRecord>(
                context,
                TenantDatabaseAccess.Retention,
                cancellationToken
            ),
        ];
        return
        [
            .. databases.Select(row => new TenantCatalogRow(
                row.Index,
                row.TenantId,
                row.State,
                row.InstanceId,
                [
                    .. credentials.Select(role =>
                        role?.GetValueOrDefault(row.Index)
                        ?? TenantCredential.Missing
                    ),
                ]
            )),
        ];
    }

    private async Task<Dictionary<
        short,
        TenantCredential
    >?> CredentialsAsync<T>(
        TAccount context,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
        where T : TenantConnectionRecord =>
        Reads(access)
            ? await context
                .Set<T>()
                .AsNoTracking()
                .Select(row => new
                {
                    row.Index,
                    row.CredentialVersion,
                    row.Sealed,
                })
                .ToDictionaryAsync(
                    row => row.Index,
                    row => new TenantCredential(
                        row.CredentialVersion,
                        row.Sealed
                    ),
                    cancellationToken
                )
            : null;
}
