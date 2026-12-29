using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Consents;

// One database with consents. Index is null on a host without tenant
// databases.
internal sealed record ConsentDatabase(
    short? Index,
    Func<CancellationToken, ValueTask<DbContext>> Open
)
{
    // One transaction in the execution strategy, rolled back when write
    // answers false. The second argument of write is true when an earlier try
    // may have been committed without an answer: what is already as wanted is
    // then a success. The savepoints of the host stay, because an observer
    // gets the context.
    public async Task<bool> TransactAsync(
        Func<DbContext, bool, Task<bool>> write,
        CancellationToken cancellationToken
    )
    {
        int tries = 0;
        await using DbContext strategy = await Open(cancellationToken);
        return await strategy
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                bool again = tries++ > 0;
                await using DbContext context = await Open(cancellationToken);
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                if (!await write(context, again))
                {
                    return false;
                }
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return true;
            });
    }

    public override string ToString() => "[consent database]";
}

// The databases of the host: those of the router, or the one of the context
// factory. An index the host does not have is an error and not a missing
// consent, which would let any account connect.
internal sealed class ConsentDatabases<TGrant, TRevocation>(
    ConsentStorage<TGrant, TRevocation> storage,
    ITenantDatabaseRouter? router,
    Func<CancellationToken, ValueTask<DbContext>> single
)
    where TGrant : ConsentGrantRecord, new()
    where TRevocation : ConsentRevocationRecord, new()
{
    public ITenantDatabaseRouter? Router => router;

    public ConsentDatabase Single { get; } = new(null, single);

    // For the recovery, which refuses a host with several databases.
    public ConsentDatabase Account =>
        router is null ? Single : Of(router.AccountDatabase);

    public ConsentDatabase Of(TenantDatabase database) =>
        new(database.Index, token =>
            router!.OpenAsync(database, TenantDatabaseAccess.Application, token)
        );

    public async Task<ConsentDatabase> FindAsync(
        short? index,
        CancellationToken cancellationToken
    )
    {
        if (router is null)
        {
            return index is null
                ? Single
                : throw new InvalidOperationException(
                    $"A {storage.Names.Word} names a tenant database on a host without them."
                );
        }
        return
            index is { } known
            && await router.ForIndexAsync(known, cancellationToken)
                is { } database
            ? Of(database)
            : throw new InvalidOperationException(
                $"The tenant database router does not know the database of the {storage.Names.Word}. With a router, name the index of the database."
            );
    }

    public async Task<short?> IndexOfAsync(
        DbContext context,
        CancellationToken cancellationToken
    ) =>
        router is null
            ? null
            : await router.IndexOfAsync(context, cancellationToken)
                ?? throw new InvalidOperationException(
                    "The tenant database router does not know this context."
                );

    // Runs work that calls code of the host in the frame of its tenant.
    public async Task<bool> RunAsync(
        short? index,
        Func<ConsentDatabase, CancellationToken, Task<bool>> work,
        CancellationToken cancellationToken
    )
    {
        ConsentDatabase database = await FindAsync(index, cancellationToken);
        return router is null
            ? await work(database, cancellationToken)
            : await router.RunAsync(
                new TenantDatabase(database.Index!.Value),
                async (_, token) => await work(database, token),
                cancellationToken
            );
    }
}
