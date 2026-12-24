using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;

namespace Tasselli.Tenancy.Catalog;

// What a tenant database without an identity row means.
internal enum TenantUnidentified
{
    /// <summary>It is refused: step 5 recorded that the database has one.</summary>
    Refused = 0,

    /// <summary>It is accepted while the database is empty: nothing was migrated yet.</summary>
    Empty = 1,

    /// <summary>It is accepted: the migration has started, or the host adopts the database.</summary>
    Accepted = 2,
}

// The steps on a tenant database that need its owner: the check before a
// migration and the identity row after it (RFC 0017, Create and migrate).
internal sealed class TenantOwnerDatabase<TTenant>(
    ITenantDatabaseHost<TTenant> host
)
    where TTenant : DbContext
{
    /// <summary>
    /// Refuses the database of another tenant before anything is migrated. It
    /// counts tables and not migrations: a database that was filled without EF
    /// Core migrations is not empty either. SQL Server shows a login only the
    /// tables it has a right on, or all of them with VIEW DEFINITION: without
    /// either, the database of another tenant looks empty here. EF Core has no
    /// question that tells the two apart, so the host must open it as db_owner.
    /// </summary>
    public async Task ExamineAsync(
        TenantDatabaseRecord row,
        TenantUnidentified unidentified,
        CancellationToken cancellationToken
    )
    {
        await using TTenant owner = await OpenAsync(row, cancellationToken);
        bool empty = !await owner
            .GetService<IRelationalDatabaseCreator>()
            .HasTablesAsync(cancellationToken);
        TenantIdentityRecord? identity = empty
            ? null
            : await FindIdentityAsync(owner, cancellationToken);
        if (identity is not null)
        {
            RequireMatch(identity, row);
        }
        else if (unidentified == TenantUnidentified.Refused)
        {
            throw new TenantProvisioningException(
                TenantProvisioningException.IdentityMissing
            );
        }
        else if (unidentified == TenantUnidentified.Empty && !empty)
        {
            throw new TenantProvisioningException(
                TenantProvisioningException.NotEmpty
            );
        }
    }

    /// <summary>
    /// Writes the schema version into the identity row, which it adds only
    /// while the tenant is created or adopted.
    /// </summary>
    public async Task IdentifyAsync(
        TenantDatabaseRecord row,
        int schemaVersion,
        bool add,
        CancellationToken cancellationToken
    )
    {
        await using TTenant owner = await OpenAsync(row, cancellationToken);
        TenantIdentityRecord? identity = await ReadIdentityAsync(
            owner,
            cancellationToken
        );
        if (identity is not null)
        {
            RequireMatch(identity, row);
        }
        else if (!add)
        {
            throw new TenantProvisioningException(
                TenantProvisioningException.IdentityMissing
            );
        }
        if (identity?.SchemaVersion == schemaVersion)
        {
            return;
        }
        try
        {
            await WriteAsync(
                owner,
                identity,
                row,
                schemaVersion,
                cancellationToken
            );
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // The answer of a write that succeeded can be lost.
            if (await IsWrittenAsync())
            {
                return;
            }
            throw;
        }
        if (!await IsWrittenAsync())
        {
            // Only another run changes the row.
            throw new TenantProvisioningException(
                TenantProvisioningException.LeaseLost
            );
        }

        async Task<bool> IsWrittenAsync()
        {
            TenantIdentityRecord? stored = await ReadIdentityAsync(
                owner,
                cancellationToken
            );
            if (stored is null)
            {
                return false;
            }
            RequireMatch(stored, row);
            return stored.SchemaVersion == schemaVersion;
        }
    }

    // Changes nothing when the row is no longer the one that was read.
    private static Task<int> WriteAsync(
        TTenant owner,
        TenantIdentityRecord? identity,
        TenantDatabaseRecord row,
        int schemaVersion,
        CancellationToken cancellationToken
    )
    {
        if (identity is null)
        {
            owner.Add(
                new TenantIdentityRecord
                {
                    TenantIdHash = row.TenantIdHash,
                    Index = row.Index,
                    InstanceId = row.InstanceId,
                    SchemaVersion = schemaVersion,
                }
            );
            return owner.SaveChangesAsync(cancellationToken);
        }
        return owner
            .Set<TenantIdentityRecord>()
            .IgnoreQueryFilters()
            .Where(stored =>
                stored.Id == identity.Id
                && stored.TenantIdHash == identity.TenantIdHash
                && stored.Index == identity.Index
                && stored.InstanceId == identity.InstanceId
                && stored.SchemaVersion == identity.SchemaVersion
            )
            .ExecuteUpdateAsync(
                set =>
                    set.SetProperty(
                        stored => stored.SchemaVersion,
                        schemaVersion
                    ),
                cancellationToken
            );
    }

    private static void RequireMatch(
        TenantIdentityRecord identity,
        TenantDatabaseRecord row
    )
    {
        if (
            identity.TenantIdHash != TenantIdHashes.Of(row.TenantId)
            || identity.Index != row.Index
            || identity.InstanceId != row.InstanceId
        )
        {
            throw new TenantProvisioningException(
                nameof(TenantDatabaseFault.Identity)
            );
        }
    }

    // Null when the database has no identity table or no row in it. A read that
    // fails for any other reason must not look like that: the database could
    // belong to another tenant.
    private static async Task<TenantIdentityRecord?> FindIdentityAsync(
        TTenant owner,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await ReadIdentityAsync(owner, cancellationToken);
        }
        catch (Exception error)
            when (error is not TenantProvisioningException
                && !cancellationToken.IsCancellationRequested
            )
        {
            if (await LacksIdentityTableAsync(owner, cancellationToken))
            {
                return null;
            }
            throw;
        }
    }

    private static async Task<TenantIdentityRecord?> ReadIdentityAsync(
        TTenant owner,
        CancellationToken cancellationToken
    )
    {
        List<TenantIdentityRecord> rows = await owner
            .Set<TenantIdentityRecord>()
            .AsNoTracking()
            .IgnoreQueryFilters()
            .OrderBy(row => row.Id)
            .Take(2)
            .ToListAsync(cancellationToken);
        return rows.Count < 2
            ? rows.SingleOrDefault()
            : throw new TenantProvisioningException(
                nameof(TenantDatabaseFault.Identity)
            );
    }

    // EF Core knows for each provider how to tell a database without a table of
    // applied migrations from one it cannot read: it then lists none and does
    // not throw. Asked for the identity table under that name, a list proves
    // that the table is missing; an existing one has other columns and throws,
    // like a lock, a lost connection or, on PostgreSQL, a missing grant on the
    // table. What a server hides looks missing: on SQL Server a table without
    // any right on it.
    private static async Task<bool> LacksIdentityTableAsync(
        TTenant owner,
        CancellationToken cancellationToken
    )
    {
        IEntityType identity = owner.Model.FindEntityType(
            typeof(TenantIdentityRecord)
        )!;
        var options = new DbContextOptionsBuilder<DbContext>();
        IDbContextOptionsBuilderInfrastructure extensions = options;
        foreach (
            IDbContextOptionsExtension extension in owner
                .GetService<IDbContextOptions>()
                .Extensions
        )
        {
            extensions.AddOrUpdateExtension(
                extension is RelationalOptionsExtension relational
                    ? relational
                        .WithMigrationsHistoryTableName(identity.GetTableName())
                        .WithMigrationsHistoryTableSchema(identity.GetSchema())
                    : extension
            );
        }
        try
        {
            await using var probe = new DbContext(options.Options);
            // The very database that did not answer, whatever the host changed
            // after it built the options.
            probe.Database.SetDbConnection(owner.Database.GetDbConnection());
            _ = await probe.Database.GetAppliedMigrationsAsync(
                cancellationToken
            );
            return true;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }

    private async Task<TTenant> OpenAsync(
        TenantDatabaseRecord row,
        CancellationToken cancellationToken
    )
    {
        TTenant owner = await host.OpenAsOwnerAsync(
            new(row.TenantId, row.Index),
            cancellationToken
        )
            ?? throw new InvalidOperationException(
                "OpenAsOwnerAsync returned no context."
            );
        if (
            owner.Model.FindEntityType(typeof(TenantIdentityRecord)) is not null
        )
        {
            return owner;
        }
        await owner.DisposeAsync();
        throw new TenantMappingException(
            "Call ApplyTasselliTenantIdentity in OnModelCreating of "
                + typeof(TTenant).Name
                + "."
        );
    }
}
