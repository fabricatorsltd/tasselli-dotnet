using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Tenancy;

namespace Tasselli.Recovery.EntityFrameworkCore;

internal sealed class EfRecoveryStateStore<TContext>(
    IDbContextFactory<TContext> factory,
    IServiceProvider services
) : IRecoveryStateStore
    where TContext : DbContext
{
    public async Task<RecoveryState?> ReadAsync(
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await OpenAsync(cancellationToken);
        try
        {
            RecoveryStateRecord? row = await context
                .Set<RecoveryStateRecord>()
                .AsNoTracking()
                .SingleOrDefaultAsync(
                    row => row.Id == RecoveryStateRecord.OnlyId,
                    cancellationToken
                );
            return row is null ? null : State(row);
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            throw new InvalidOperationException(
                "The table recovery_state could not be read. Check that the database answers and that its migrations have run.",
                error
            );
        }
    }

    public async Task<bool> AddAsync(
        RecoveryState next,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await OpenAsync(cancellationToken);
        context.Add(Record(next));
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // The key is taken, or the answer of this insert was lost.
            RecoveryState? stored = await ReadAsync(cancellationToken);
            if (stored is null)
            {
                throw;
            }
            return stored == next;
        }
    }

    public Task<bool> ReplaceAsync(
        RecoveryState seen,
        RecoveryState next,
        CancellationToken cancellationToken
    )
    {
        RecoveryStateRecord old = Record(seen);
        return UpdateAsync(
            row =>
                row.Environment == old.Environment
                && row.Generation == old.Generation
                && row.RestorePointUtcTicks == old.RestorePointUtcTicks
                && row.StoppedAtUtcTicks == old.StoppedAtUtcTicks
                && row.Purpose == old.Purpose
                && row.Steps == old.Steps
                && row.RunId == old.RunId
                && row.LeaseToken == old.LeaseToken
                && row.LeaseExpiresUtcTicks == old.LeaseExpiresUtcTicks,
            next,
            cancellationToken
        );
    }

    public Task<bool> WriteAsync(
        Guid token,
        RecoveryState next,
        CancellationToken cancellationToken
    ) => UpdateAsync(row => row.LeaseToken == token, next, cancellationToken);

    private async Task<bool> UpdateAsync(
        Expression<Func<RecoveryStateRecord, bool>> condition,
        RecoveryState next,
        CancellationToken cancellationToken
    )
    {
        RecoveryStateRecord row = Record(next);
        int changed;
        await using (TContext context = await OpenAsync(cancellationToken))
        {
            changed = await context
                .Set<RecoveryStateRecord>()
                .Where(stored => stored.Id == RecoveryStateRecord.OnlyId)
                .Where(condition)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                stored => stored.Environment,
                                row.Environment
                            )
                            .SetProperty(
                                stored => stored.Generation,
                                row.Generation
                            )
                            .SetProperty(
                                stored => stored.RestorePointUtcTicks,
                                row.RestorePointUtcTicks
                            )
                            .SetProperty(
                                stored => stored.StoppedAtUtcTicks,
                                row.StoppedAtUtcTicks
                            )
                            .SetProperty(stored => stored.Purpose, row.Purpose)
                            .SetProperty(stored => stored.Steps, row.Steps)
                            .SetProperty(stored => stored.RunId, row.RunId)
                            .SetProperty(
                                stored => stored.LeaseToken,
                                row.LeaseToken
                            )
                            .SetProperty(
                                stored => stored.LeaseExpiresUtcTicks,
                                row.LeaseExpiresUtcTicks
                            ),
                    cancellationToken
                );
        }
        // An execution strategy repeats a statement whose answer was lost, and
        // the second one no longer finds the row as it was.
        return changed == 1 || await ReadAsync(cancellationToken) == next;
    }

    // The kind of router decides, without a look at its list: a catalog can
    // get its first tenant later.
    private async Task<TContext> OpenAsync(CancellationToken cancellationToken)
    {
        if (
            services.GetService<ITenantDatabaseRouter>()
            is { } router
                and not ISingleTenantDatabaseRouter
        )
        {
            throw new InvalidOperationException(
                "The recovery works on one database and this host has "
                    + router.GetType().Name
                    + ". Follow the restore procedures of the tenant databases instead."
            );
        }
        TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        if (
            context.Model.FindEntityType(typeof(RecoveryStateRecord))
            is not null
        )
        {
            return context;
        }
        await context.DisposeAsync();
        throw new InvalidOperationException(
            "Call ApplyTasselliRecovery in OnModelCreating of "
                + typeof(TContext).Name
                + " and generate a migration."
        );
    }

    private static RecoveryState State(RecoveryStateRecord row) =>
        new()
        {
            Environment = row.Environment,
            Generation = row.Generation,
            RestorePoint = Instant(row.RestorePointUtcTicks),
            StoppedAt = Instant(row.StoppedAtUtcTicks),
            Purpose = row.Purpose,
            Steps = row.Steps,
            RunId = row.RunId,
            LeaseToken = row.LeaseToken,
            LeaseExpires = Instant(row.LeaseExpiresUtcTicks),
        };

    private static RecoveryStateRecord Record(RecoveryState state) =>
        new()
        {
            Environment = state.Environment,
            Generation = state.Generation,
            RestorePointUtcTicks = state.RestorePoint?.UtcTicks,
            StoppedAtUtcTicks = state.StoppedAt?.UtcTicks,
            Purpose = state.Purpose,
            Steps = state.Steps,
            RunId = state.RunId,
            LeaseToken = state.LeaseToken,
            LeaseExpiresUtcTicks = state.LeaseExpires?.UtcTicks,
        };

    private static DateTimeOffset? Instant(long? ticks) =>
        ticks is { } value ? new(value, TimeSpan.Zero) : null;
}
