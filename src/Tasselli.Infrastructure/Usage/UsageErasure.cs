using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Usage;

namespace Tasselli.Infrastructure.Usage;

/// <summary>Registers the usage stage of the subject erasure.</summary>
public static class UsageErasureRegistration
{
    /// <summary>
    /// Deletes the subject's usage rows and opt-out flag by account key, at
    /// the Product stage, and asks for a rerun after
    /// UsageOptions.ErasureRerunAfter so rows a tab wrote before the Erased
    /// session end are removed too. AddTasselliUsageStore calls it; a second
    /// call changes nothing. Requires AddTasselliUsageStore over the same
    /// context, registered first; throws InvalidOperationException otherwise.
    /// </summary>
    public static IServiceCollection AddTasselliUsageErasure<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        Type registered = UsageStoreState.For(services).Context
            ?? throw new InvalidOperationException(
                "AddTasselliUsageErasure needs AddTasselliUsageStore registered first."
            );
        if (registered != typeof(TContext))
        {
            throw new InvalidOperationException(
                "AddTasselliUsageErasure must use the context of AddTasselliUsageStore."
            );
        }
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureStore,
                EfUsageErasure<TContext>
            >()
        );
        return services;
    }
}

// The usage stage of a subject erasure. Usage rows are durable personal
// data. A tab may still flush a batch until the Erased session end, which
// the eraser publishes after the whole run, so the report asks for a rerun
// with the same ErasureId after ErasureRerunAfter counted from the erasure
// event; a rerun after that delay asks for nothing more. The delay is
// computed before Probe and the kind of scope are looked at, so a decoy run
// and a legacy run report it as a real run does. Probe runs the same lookups,
// writes nothing and reports zeros. Every run is idempotent.
internal sealed class EfUsageErasure<TContext>(
    IDbContextFactory<TContext> factory,
    IOptions<UsageOptions> options
) : ISubjectErasureStore
    where TContext : DbContext
{
    internal const string Name = "tasselli.usage";

    string ISubjectErasureStore.Name => Name;

    public SubjectErasureStage Stage => SubjectErasureStage.Product;

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(scope);
        TimeSpan? rerun = RerunAfter(scope, options.Value.ErasureRerunAfter);
        string key = scope.AccountKey;
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            IQueryable<UsageEntryRecord> entries = context
                .Set<UsageEntryRecord>()
                .Where(row => row.SubjectKey == key);
            IQueryable<UsageOptOutRecord> flags = context
                .Set<UsageOptOutRecord>()
                .Where(row => row.SubjectKey == key);
            int deletedEntries;
            int deletedFlags;
            if (scope.Probe)
            {
                // The same lookups, no writes, and the shape of a subject
                // with nothing to erase.
                _ = await entries
                    .AnyAsync(cancellationToken)
                    .ConfigureAwait(false);
                _ = await flags
                    .AnyAsync(cancellationToken)
                    .ConfigureAwait(false);
                deletedEntries = 0;
                deletedFlags = 0;
            }
            else
            {
                deletedEntries = await entries
                    .ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false);
                deletedFlags = await flags
                    .ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            return
            [
                new(Name, "usage_entries", SubjectErasureOutcome.Done)
                {
                    Deleted = deletedEntries,
                    RerunAfter = rerun,
                },
                new(Name, "usage_opt_outs", SubjectErasureOutcome.Done)
                {
                    Deleted = deletedFlags,
                },
            ];
        }
    }

    public override string ToString() => "[usage erasure]";

    private static TimeSpan? RerunAfter(
        SubjectErasureScope scope,
        TimeSpan delay
    )
    {
        if (scope.EventAt is not { } written)
        {
            return delay;
        }
        TimeSpan left = written + delay - scope.Now;
        return left > TimeSpan.Zero ? left : null;
    }
}
