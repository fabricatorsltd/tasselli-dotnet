using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy.Catalog;

// What the provisioning reads and writes in the account database. A write is one
// SaveChanges on a new context, so the row, its connections and the audit entry
// commit together and an execution strategy can repeat it.
internal sealed class TenantCatalogStore<TAccount>(
    TenantAccountFactories<TAccount> accounts,
    TimeProvider time,
    TenantLeaseTimes times
)
    where TAccount : DbContext
{
    public TimeProvider Time { get; } = time;

    public TenantLeaseTimes Times { get; } = times;

    /// <summary>The tenants that can have stored connections, by index.</summary>
    public Task<
        List<(short Index, string TenantId)>
    > TenantsWithConnectionsAsync(CancellationToken cancellationToken) =>
        CallAsync(
            async (context, token) =>
                (
                    await context
                        .Set<TenantDatabaseRecord>()
                        .AsNoTracking()
                        .Where(row => row.State != TenantState.Retired)
                        .OrderBy(row => row.Index)
                        .Select(row => new { row.Index, row.TenantId })
                        .ToListAsync(token)
                ).ConvertAll(row => (row.Index, row.TenantId)),
            cancellationToken
        );

    /// <summary>The sealed connection of each role of a tenant database.</summary>
    public Task<TenantCredential[]> ConnectionsAsync(
        short index,
        CancellationToken cancellationToken
    ) =>
        CallAsync(
            async (context, token) =>
            {
                var credentials = new List<TenantCredential>();
                foreach (
                    TenantDatabaseAccess access in Enum.GetValues<TenantDatabaseAccess>()
                )
                {
                    TenantConnectionRecord? row = await FindConnectionAsync(
                        context,
                        index,
                        access,
                        token
                    );
                    credentials.Add(
                        row is null
                            ? TenantCredential.Missing
                            : new(row.CredentialVersion, row.Sealed)
                    );
                }
                return credentials.ToArray();
            },
            cancellationToken
        );

    /// <summary>
    /// Adds the row of a new tenant and holds it, or holds the one that is there
    /// as TakeAsync does.
    /// </summary>
    public async Task<TenantLease<TAccount>?> EnterAsync(
        string tenantId,
        short? chosen,
        Func<TenantDatabaseRecord, bool> admit,
        Func<TAccount, TenantDatabaseRecord, CancellationToken, Task> added,
        CancellationToken cancellationToken
    )
    {
        // Each round follows a row that another run added meanwhile, so this
        // ends.
        while (!await KnowsAsync(tenantId, cancellationToken))
        {
            if (
                await ReserveAsync(
                    tenantId,
                    chosen,
                    added,
                    cancellationToken
                ) is
                { } reserved
            )
            {
                return new(this, reserved, cancellationToken);
            }
        }
        return await TakeAsync(tenantId, admit, cancellationToken);
    }

    /// <summary>
    /// Holds a tenant when admit says that there is something to do, and is null
    /// when there is not. Admit throws to refuse the operation.
    /// </summary>
    public async Task<TenantLease<TAccount>?> TakeAsync(
        string tenantId,
        Func<TenantDatabaseRecord, bool> admit,
        CancellationToken cancellationToken
    )
    {
        string hash = TenantIdHashes.Of(tenantId);
        TenantDatabaseRecord? taken = await CallAsync(
            async (context, token) =>
            {
                TenantDatabaseRecord row = await context
                    .Set<TenantDatabaseRecord>()
                    .AsTracking()
                    .SingleOrDefaultAsync(
                        row => row.TenantIdHash == hash,
                        token
                    )
                    ?? throw new TenantUnknownException();
                if (!admit(row))
                {
                    return null;
                }
                DateTimeOffset now = Time.GetUtcNow();
                if (
                    row.LeaseOwner is not null
                    && row.LeaseExpiresUtcTicks > now.UtcTicks
                )
                {
                    throw Busy();
                }
                row.LeaseOwner = Guid.NewGuid();
                row.LeaseExpiresUtcTicks = (now + Times.Length).UtcTicks;
                row.Version++;
                return await SaveAsync(context, row, token)
                    ? row
                    : throw Busy();
            },
            cancellationToken
        );
        return taken is null ? null : new(this, taken, cancellationToken);
    }

    /// <summary>
    /// Changes the row of a run that still holds its tenant, and renews or
    /// releases the lease. Returns the row as it was written.
    /// </summary>
    public async Task<TenantDatabaseRecord> WriteAsync(
        TenantDatabaseRecord held,
        Func<TAccount, TenantDatabaseRecord, CancellationToken, Task>? change,
        bool release,
        CancellationToken cancellationToken
    )
    {
        // A renewal that took too long is given up and can still commit between
        // the read and the save. Each round follows such a write, and ends the
        // run when another one holds the tenant.
        while (true)
        {
            if (
                await TryWriteAsync(held, change, release, cancellationToken) is
                { } written
            )
            {
                return written;
            }
        }
    }

    /// <summary>Stores the connection of a role as its next version, in the transaction of the row.</summary>
    public async Task StoreConnectionAsync(
        TAccount context,
        short index,
        TenantDatabaseAccess access,
        string sealedConnection,
        CancellationToken cancellationToken
    )
    {
        TenantConnectionRecord? row = await FindConnectionAsync(
            context,
            index,
            access,
            cancellationToken
        );
        if (row is null)
        {
            row = access switch
            {
                TenantDatabaseAccess.Application =>
                    new TenantApplicationConnectionRecord(),
                TenantDatabaseAccess.Sealer =>
                    new TenantSealerConnectionRecord(),
                TenantDatabaseAccess.Retention =>
                    new TenantRetentionConnectionRecord(),
                _ => throw new ArgumentOutOfRangeException(nameof(access)),
            };
            row.Index = index;
            context.Add(row);
        }
        row.CredentialVersion++;
        row.Sealed = sealedConnection;
        row.UpdatedUtcTicks = Time.GetUtcNow().UtcTicks;
    }

    /// <summary>The stored connection of a role, tracked by the context; null when the role has none.</summary>
    public static async Task<TenantConnectionRecord?> FindConnectionAsync(
        TAccount context,
        short index,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    ) =>
        access switch
        {
            TenantDatabaseAccess.Application => await context
                .Set<TenantApplicationConnectionRecord>()
                .AsTracking()
                .SingleOrDefaultAsync(
                    row => row.Index == index,
                    cancellationToken
                ),
            TenantDatabaseAccess.Sealer => await context
                .Set<TenantSealerConnectionRecord>()
                .AsTracking()
                .SingleOrDefaultAsync(
                    row => row.Index == index,
                    cancellationToken
                ),
            TenantDatabaseAccess.Retention => await context
                .Set<TenantRetentionConnectionRecord>()
                .AsTracking()
                .SingleOrDefaultAsync(
                    row => row.Index == index,
                    cancellationToken
                ),
            _ => throw new ArgumentOutOfRangeException(nameof(access)),
        };

    // Also a retired one.
    private Task<bool> KnowsAsync(
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        string hash = TenantIdHashes.Of(tenantId);
        return CallAsync(
            async (context, token) =>
                await context
                    .Set<TenantDatabaseRecord>()
                    .AnyAsync(row => row.TenantIdHash == hash, token),
            cancellationToken
        );
    }

    // Null when another run took the tenant id or the index first.
    private Task<TenantDatabaseRecord?> ReserveAsync(
        string tenantId,
        short? chosen,
        Func<TAccount, TenantDatabaseRecord, CancellationToken, Task> added,
        CancellationToken cancellationToken
    ) =>
        CallAsync<TenantDatabaseRecord?>(
            async (context, token) =>
            {
                // Retired ones too. One read for the ids and the highest index,
                // so a tenant added after it takes the index first and this
                // run reads again.
                var rows = await context
                    .Set<TenantDatabaseRecord>()
                    .AsNoTracking()
                    .Select(row => new { row.Index, row.TenantId })
                    .ToListAsync(token);
                if (rows.Exists(row => IsSimilar(row.TenantId, tenantId)))
                {
                    throw new TenantProvisioningException(
                        TenantProvisioningException.IdInUse
                    );
                }
                if (chosen is { } used && rows.Exists(row => row.Index == used))
                {
                    throw new TenantProvisioningException(
                        TenantProvisioningException.IndexInUse
                    );
                }
                short highest = chosen is null
                    ? rows.Max(row => (short?)row.Index) ?? 0
                    : (short)0;
                if (highest == short.MaxValue)
                {
                    throw new TenantProvisioningException(
                        TenantProvisioningException.NoIndexLeft
                    );
                }
                DateTimeOffset now = Time.GetUtcNow();
                var row = new TenantDatabaseRecord
                {
                    Index = chosen ?? (short)(highest + 1),
                    TenantId = tenantId,
                    State = TenantState.Provisioning,
                    Step = TenantProvisioningStep.Reserved,
                    Adopted = chosen is not null,
                    InstanceId = Guid.NewGuid(),
                    LeaseOwner = Guid.NewGuid(),
                    LeaseExpiresUtcTicks = (now + Times.Length).UtcTicks,
                    Version = 1,
                    CreatedUtcTicks = now.UtcTicks,
                    UpdatedUtcTicks = now.UtcTicks,
                };
                context.Add(row);
                await added(context, row, token);
                try
                {
                    await context.SaveChangesAsync(token);
                }
                catch (Exception) when (!token.IsCancellationRequested)
                {
                    if (await IsWrittenAsync(row, token))
                    {
                        return row;
                    }
                    string hash = row.TenantIdHash;
                    short index = row.Index;
                    await using TAccount other = await OpenAsync(token);
                    if (
                        await other
                            .Set<TenantDatabaseRecord>()
                            .AnyAsync(
                                stored =>
                                    stored.TenantIdHash == hash
                                    || stored.Index == index,
                                token
                            )
                    )
                    {
                        return null;
                    }
                    throw;
                }
                return row;
            },
            cancellationToken
        );

    // Another id that some databases compare as equal, by letter case or
    // spaces at the end. The same id is a tenant that another run just added.
    private static bool IsSimilar(string stored, string tenantId) =>
        !string.Equals(stored, tenantId, StringComparison.Ordinal)
        && string.Equals(
            stored.TrimEnd(' '),
            tenantId.TrimEnd(' '),
            StringComparison.OrdinalIgnoreCase
        );

    // Null when the row was changed after it was read.
    private Task<TenantDatabaseRecord?> TryWriteAsync(
        TenantDatabaseRecord held,
        Func<TAccount, TenantDatabaseRecord, CancellationToken, Task>? change,
        bool release,
        CancellationToken cancellationToken
    )
    {
        short index = held.Index;
        return CallAsync<TenantDatabaseRecord?>(
            async (context, token) =>
            {
                TenantDatabaseRecord row = await context
                    .Set<TenantDatabaseRecord>()
                    .AsTracking()
                    .SingleAsync(row => row.Index == index, token);
                DateTimeOffset now = Time.GetUtcNow();
                if (
                    row.LeaseOwner != held.LeaseOwner
                    || row.LeaseExpiresUtcTicks is not { } expires
                    || expires <= now.UtcTicks
                )
                {
                    throw Lost();
                }
                if (change is not null)
                {
                    await change(context, row, token);
                    row.UpdatedUtcTicks = now.UtcTicks;
                }
                row.LeaseExpiresUtcTicks = release
                    ? null
                    : (now + Times.Length).UtcTicks;
                row.Version++;
                return await SaveAsync(context, row, token) ? row : null;
            },
            cancellationToken
        );
    }

    // Whether the change is in the database; false when another write changed
    // the row first.
    private async Task<bool> SaveAsync(
        TAccount context,
        TenantDatabaseRecord row,
        CancellationToken cancellationToken
    )
    {
        try
        {
            // The host can have switched it off, and the change would be lost
            // without an error.
            context.ChangeTracker.DetectChanges();
            await context.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            if (await IsWrittenAsync(row, cancellationToken))
            {
                return true;
            }
            if (error is DbUpdateConcurrencyException)
            {
                return false;
            }
            throw;
        }
    }

    // A commit can succeed while its answer is lost: the caller sees an error,
    // or the execution strategy repeats the write and finds its own change. Only
    // the run that holds the row writes under its owner, and two of its writes
    // that reach the same Version end the lease at different times.
    private async Task<bool> IsWrittenAsync(
        TenantDatabaseRecord row,
        CancellationToken cancellationToken
    )
    {
        short index = row.Index;
        Guid? owner = row.LeaseOwner;
        long version = row.Version;
        long? expires = row.LeaseExpiresUtcTicks;
        try
        {
            await using TAccount context = await OpenAsync(cancellationToken);
            return await context
                .Set<TenantDatabaseRecord>()
                .AnyAsync(
                    stored =>
                        stored.Index == index
                        && stored.LeaseOwner == owner
                        && stored.Version == version
                        && stored.LeaseExpiresUtcTicks == expires,
                    cancellationToken
                );
        }
        catch (Exception)
        {
            // The caller reports the error of the write.
            return false;
        }
    }

    private Task<T> CallAsync<T>(
        Func<TAccount, CancellationToken, Task<T>> call,
        CancellationToken cancellationToken
    ) =>
        CatalogCalls.RunAsync(
            async token =>
            {
                await using TAccount context = await OpenAsync(token);
                return await call(context, token);
            },
            Times.CatalogLimit,
            cancellationToken
        );

    private async Task<TAccount> OpenAsync(CancellationToken cancellationToken)
    {
        TAccount context = await accounts.Catalog.CreateDbContextAsync(
            cancellationToken
        );
        if (
            context.Model.FindEntityType(typeof(TenantDatabaseRecord))
            is not null
        )
        {
            return context;
        }
        await context.DisposeAsync();
        throw TenantMappingException.Catalog(typeof(TAccount));
    }

    private static TenantProvisioningException Busy() =>
        new(
            TenantProvisioningException.Busy,
            "Another operation works on the tenant. Try again when it has ended; after a process that died, that takes up to two minutes."
        );

    private static TenantProvisioningException Lost() =>
        new(TenantProvisioningException.LeaseLost);
}
