using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Recovery;

namespace Tasselli.Detection.EntityFrameworkCore;

// Security alerts after a restore. In Production they are sent again, because
// a repeated alert is better than a lost one, and are only counted. In a copy
// they end as failed, with the fields the dispatcher leaves.
internal sealed class SecurityAlertRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    Func<IDetectionCrypto> crypto,
    TimeProvider clock
) : IRecoveryStep, IRecoveryTables
{
    public string Name => "tasselli.alerts";

    public RecoveryStage Stage => RecoveryStage.Outgoing;

    public static void Add<TContext>(IServiceCollection services)
        where TContext : DbContext =>
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, SecurityAlertRecovery>(
                provider => new SecurityAlertRecovery(
                    async token =>
                        await provider
                            .GetRequiredService<IDbContextFactory<TContext>>()
                            .CreateDbContextAsync(token),
                    provider.GetRequiredService<IDetectionCrypto>,
                    provider.GetRequiredService<TimeProvider>()
                )
            )
        );

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(SecurityAlertDeliveryRecord))
            is not null;
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
            context
                .Model.FindEntityType(typeof(SecurityAlertDeliveryRecord))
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
        IQueryable<SecurityAlertDeliveryRecord> waiting = database
            .Set<SecurityAlertDeliveryRecord>()
            .Where(row =>
                row.State == AlertDeliveryState.Pending
                || row.State == AlertDeliveryState.Leased
            );
        if (context.Request.Purpose != RecoveryPurpose.Copy)
        {
            return RecoveryWork.Result(
                context,
                ("repeated", await waiting.LongCountAsync(cancellationToken))
            );
        }
        // A bucket, as every time a finished row keeps.
        long completed = crypto().Bucket(clock.GetUtcNow());
        long ended = await RecoveryWork.PagesAsync(
            context,
            token => waiting.LongCountAsync(token),
            (size, token) =>
                waiting
                    .OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                waiting
                    .Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    AlertDeliveryState.Failed
                                )
                                .SetProperty(
                                    row => row.DueUtcTicks,
                                    row => row.CreatedBucket
                                )
                                .SetProperty(row => row.LeaseToken, (Guid?)null)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    (long?)null
                                )
                                .SetProperty(
                                    row => row.LastStatusCode,
                                    (int?)null
                                )
                                .SetProperty(row => row.LastFailure, (int?)null)
                                .SetProperty(
                                    row => row.CompletedBucket,
                                    (long?)completed
                                ),
                        token
                    ),
            cancellationToken
        );
        return RecoveryWork.Result(context, ("ended", ended));
    }
}
