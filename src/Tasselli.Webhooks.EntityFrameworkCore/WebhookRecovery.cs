using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// Not named WebhookRecovery: that is what RecoverAsync answers.
internal static class WebhookRecoveryRegistration
{
    public static void Add(IServiceCollection services)
    {
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, WebhookKeysRecovery>(
                provider => new WebhookKeysRecovery(
                    Opener(provider),
                    provider.GetRequiredService<ITenantDatabaseRouter>(),
                    provider.GetRequiredService<ISecretProtector>(),
                    provider.GetRequiredService<IBinarySecretProtector>(),
                    provider.GetRequiredService<IOptions<WebhookOptions>>(),
                    provider.GetRequiredService<TimeProvider>()
                )
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, WebhookOutgoingRecovery>(
                provider => new WebhookOutgoingRecovery(
                    Opener(provider),
                    provider.GetRequiredService<IOptions<WebhookOptions>>(),
                    provider.GetRequiredService<TimeProvider>()
                )
            )
        );
    }

    private static Func<CancellationToken, ValueTask<DbContext>> Opener(
        IServiceProvider provider
    ) =>
        token =>
        {
            ITenantDatabaseRouter router =
                provider.GetRequiredService<ITenantDatabaseRouter>();
            return router.OpenAsync(
                router.AccountDatabase,
                TenantDatabaseAccess.Application,
                token
            );
        };
}

// Webhooks after a restore. In Production the withdrawn subscriptions, all of
// them without a history, are disabled and their waiting test messages and
// challenges end, which the worker would send all the same. Their other
// deliveries end by the worker, and those of other subscriptions go out again.
// In a copy nothing waits any more.
internal sealed class WebhookOutgoingRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    IOptions<WebhookOptions> options,
    TimeProvider clock
) : IRecoveryStep, IRecoveryTables
{
    public string Name => "tasselli.webhooks";

    public RecoveryStage Stage => RecoveryStage.Outgoing;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(WebhookSubscriptionRecord))
            is not null;
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
        [
            .. new[]
            {
                typeof(WebhookSubscriptionRecord),
                typeof(WebhookMessageRecord),
                typeof(WebhookDeliveryRecord),
            }
                .Select(type =>
                    context
                        .Model.FindEntityType(type)
                        ?.GetSchemaQualifiedTableName()
                )
                .OfType<string>(),
        ];
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await open(cancellationToken);
        return context.Request.Purpose == RecoveryPurpose.Copy
            ? await CopyAsync(context, database, cancellationToken)
            : await ProductionAsync(context, database, cancellationToken);
    }

    private async Task<RecoveryStepResult> CopyAsync(
        RecoveryContext context,
        DbContext database,
        CancellationToken cancellationToken
    )
    {
        long disabled = await DisableAsync(
            context,
            database.Set<WebhookSubscriptionRecord>(),
            cancellationToken
        );
        IQueryable<WebhookMessageRecord> unsent = Unsent(database);
        long closed = await RecoveryWork.PagesAsync(
            context,
            token => unsent.LongCountAsync(token),
            (size, token) =>
                unsent
                    .OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                unsent
                    .Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    WebhookMessageState.FannedOut
                                )
                                .SetProperty(row => row.LeaseToken, (Guid?)null)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    (long?)null
                                ),
                        token
                    ),
            cancellationToken
        );
        long ended = await EndAsync(
            context,
            Waiting(database),
            cancellationToken
        );
        return RecoveryWork.Result(
            context,
            ("disabled", disabled),
            ("closed", closed),
            ("ended", ended)
        );
    }

    private async Task<RecoveryStepResult> ProductionAsync(
        RecoveryContext context,
        DbContext database,
        CancellationToken cancellationToken
    )
    {
        DbSet<WebhookSubscriptionRecord> subscriptions =
            database.Set<WebhookSubscriptionRecord>();
        IQueryable<WebhookDeliveryRecord> pings = Waiting(database)
            .Where(row => row.Ping);
        long disabled = 0;
        long ended = 0;
        long unknown = 0;
        long repeated = 0;
        long expired = 0;
        if (context.WithoutHistory)
        {
            disabled = await DisableAsync(
                context,
                subscriptions,
                cancellationToken
            );
            ended = await EndAsync(context, pings, cancellationToken);
        }
        else
        {
            Guid[][] withdrawn = await WithdrawnAsync(
                context,
                cancellationToken
            );
            foreach (Guid[] ids in withdrawn)
            {
                unknown +=
                    ids.Length
                    - await subscriptions.CountAsync(
                        row => ids.Contains(row.Id),
                        cancellationToken
                    );
                disabled += await DisableAsync(
                    context,
                    subscriptions.Where(row => ids.Contains(row.Id)),
                    cancellationToken
                );
                ended += await EndAsync(
                    context,
                    pings.Where(row => ids.Contains(row.SubscriptionId)),
                    cancellationToken
                );
            }

            // What a worker will send: the rows it can claim, less those of
            // the withdrawn subscriptions, which a dry run left as they were.
            IQueryable<WebhookDeliveryRecord> live = Waiting(database)
                .Where(row =>
                    subscriptions.Any(subscription =>
                        subscription.Id == row.SubscriptionId
                        && (
                            row.Ping
                            || subscription.State
                                == WebhookSubscriptionState.Enabled
                        )
                    )
                );
            long before =
                clock.GetUtcNow().UtcTicks - options.Value.MaximumAge.Ticks;
            IQueryable<WebhookDeliveryRecord> old = live.Where(row =>
                row.AgeFromUtcTicks <= before
            );
            repeated = await live.LongCountAsync(cancellationToken);
            expired = await old.LongCountAsync(cancellationToken);
            foreach (Guid[] ids in withdrawn)
            {
                repeated -= await live.LongCountAsync(
                    row => ids.Contains(row.SubscriptionId),
                    cancellationToken
                );
                expired -= await old.LongCountAsync(
                    row => ids.Contains(row.SubscriptionId),
                    cancellationToken
                );
            }
            repeated -= expired;
        }
        return RecoveryWork.Result(
            context,
            ("disabled", disabled),
            ("ended", ended),
            ("repeated", repeated),
            ("expired", expired),
            (
                "messages",
                await Unsent(database).LongCountAsync(cancellationToken)
            ),
            ("unknown", unknown)
        );
    }

    // In pages that a query can name: an event can come twice.
    private static async Task<Guid[][]> WithdrawnAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await context.ContinueAsync(cancellationToken);
        var ids = new HashSet<Guid>();
        await foreach (
            RecoveryEvent item in context.HistoryAsync(cancellationToken)
        )
        {
            if (item is WebhookWithdrawn withdrawn)
            {
                ids.Add(withdrawn.SubscriptionId);
            }
        }
        return [.. ids.Chunk(RecoveryWork.PageSize)];
    }

    private static IQueryable<WebhookMessageRecord> Unsent(
        DbContext database
    ) =>
        database
            .Set<WebhookMessageRecord>()
            .Where(row => row.State != WebhookMessageState.FannedOut);

    // Leases that have not expired too: no worker runs that would hold one.
    private static IQueryable<WebhookDeliveryRecord> Waiting(
        DbContext database
    ) =>
        database
            .Set<WebhookDeliveryRecord>()
            .Where(row =>
                row.State == WebhookDeliveryState.Pending
                || row.State == WebhookDeliveryState.Leased
            );

    // The proof of the endpoint stays, so a person can enable it again.
    private static Task<long> DisableAsync(
        RecoveryContext context,
        IQueryable<WebhookSubscriptionRecord> subscriptions,
        CancellationToken cancellationToken
    )
    {
        IQueryable<WebhookSubscriptionRecord> rows = subscriptions.Where(row =>
            row.State != WebhookSubscriptionState.Disabled
        );
        string actor = context.Request.ActorKey;
        return RecoveryWork.PagesAsync(
            context,
            token => rows.LongCountAsync(token),
            (size, token) =>
                rows.OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                rows.Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    WebhookSubscriptionState.Disabled
                                )
                                .SetProperty(
                                    row => row.DisabledReason,
                                    (WebhookDisableReason?)
                                        WebhookDisableReason.Person
                                )
                                .SetProperty(row => row.UpdatedBy, actor)
                                .SetProperty(
                                    row => row.Version,
                                    row => row.Version + 1
                                ),
                        token
                    ),
            cancellationToken
        );
    }

    private Task<long> EndAsync(
        RecoveryContext context,
        IQueryable<WebhookDeliveryRecord> rows,
        CancellationToken cancellationToken
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        return RecoveryWork.PagesAsync(
            context,
            token => rows.LongCountAsync(token),
            (size, token) =>
                rows.OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                rows.Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.State,
                                    WebhookDeliveryState.Failed
                                )
                                .SetProperty(
                                    row => row.EndReason,
                                    (WebhookDeliveryEndReason?)
                                        WebhookDeliveryEndReason.Disabled
                                )
                                .SetProperty(
                                    row => row.CompletedUtcTicks,
                                    (long?)now
                                )
                                .SetProperty(row => row.LeaseToken, (Guid?)null)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    (long?)null
                                ),
                        token
                    ),
            cancellationToken
        );
    }
}
