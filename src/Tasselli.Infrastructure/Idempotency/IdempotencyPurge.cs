using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Idempotency;

// Deletes expired rows every hour in every database of the router, also of a
// suspended tenant, up to 100,000 in one pass. A pass that fails is logged
// and tried again.
internal sealed class IdempotencyPurge : BackgroundService
{
    internal static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    private const int Pages = 100;

    internal TenantDatabasePasses Passes { get; }

    public IdempotencyPurge(
        ITenantDatabaseRouter router,
        EfIdempotencyStore store,
        TimeProvider clock,
        ILogger<IdempotencyPurge> logger
    ) =>
        Passes = new TenantDatabasePasses(
            router,
            new TenantDatabasePassesOptions
            {
                MinimumInterval = Interval,
                IdleInterval = Interval,
            },
            // Never says that it found work: rows over the limit of a pass
            // wait for the next hour, and an expired row answers nobody.
            async (database, token) =>
            {
                await store.PurgeAsync(database, Pages, token);
                return false;
            },
            logger,
            clock
        );

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Passes.RunAsync(stoppingToken);
}
