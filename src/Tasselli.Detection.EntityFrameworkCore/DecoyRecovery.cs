using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Recovery;
using Tasselli.Detection.Crypto;

namespace Tasselli.Detection.EntityFrameworkCore;

// The decoy registry after a restore. A copy deletes it: a host with another
// decoy key does not start on it. In Production a backup can be older than the
// decoys, and then the empty rows the next start would write are written now,
// because the erasures read them.
internal sealed class DecoyRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    Func<IDecoyRegistryStore> registry
) : IRecoveryStep, IRecoveryTables
{
    public string Name => "tasselli.decoys";

    public RecoveryStage Stage => RecoveryStage.Outgoing;

    // The detection context is known as a Type only where decoys register.
    public static void Add(IServiceCollection services, Type detection) =>
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, DecoyRecovery>(provider =>
            {
                var opener = (DecoyRecoveryOpener)
                    ActivatorUtilities.CreateInstance(
                        provider,
                        typeof(DecoyRecoveryOpener<>).MakeGenericType(detection)
                    );
                return new DecoyRecovery(
                    opener.OpenAsync,
                    provider.GetRequiredService<IDecoyRegistryStore>
                );
            })
        );

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(DecoyRegistryShardRecord))
            is not null;
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
            context
                .Model.FindEntityType(typeof(DecoyRegistryShardRecord))
                ?.GetSchemaQualifiedTableName()
                is { } table
            ? [table]
            : [];
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await open(cancellationToken);
        IQueryable<DecoyRegistryShardRecord> rows =
            database.Set<DecoyRegistryShardRecord>();
        if (context.Request.Purpose == RecoveryPurpose.Copy)
        {
            long deleted = await RecoveryWork.PagesAsync(
                context,
                token => rows.LongCountAsync(token),
                (size, token) =>
                    rows.OrderBy(row => row.ShardId)
                        .Select(row => row.ShardId)
                        .Take(size)
                        .ToArrayAsync(token),
                (ids, token) =>
                    rows.Where(row => ids.Contains(row.ShardId))
                        .ExecuteDeleteAsync(token),
                cancellationToken
            );
            return RecoveryWork.Result(context, ("deleted", deleted));
        }
        // Some rows and not all of them stay as they are, and stop the start.
        if (await rows.AnyAsync(cancellationToken))
        {
            return RecoveryWork.Result(context, ("created", 0));
        }
        if (context.Request.Apply)
        {
            await context.ContinueAsync(cancellationToken);
            await registry().EnsureShardsAsync(cancellationToken);
        }
        return RecoveryWork.Result(
            context,
            ("created", DecoyRegistryCipher.ShardCount)
        );
    }
}

internal abstract class DecoyRecoveryOpener
{
    public abstract ValueTask<DbContext> OpenAsync(
        CancellationToken cancellationToken
    );
}

internal sealed class DecoyRecoveryOpener<TContext>(
    IDbContextFactory<TContext> factory
) : DecoyRecoveryOpener
    where TContext : DbContext
{
    public override async ValueTask<DbContext> OpenAsync(
        CancellationToken cancellationToken
    ) => await factory.CreateDbContextAsync(cancellationToken);
}
