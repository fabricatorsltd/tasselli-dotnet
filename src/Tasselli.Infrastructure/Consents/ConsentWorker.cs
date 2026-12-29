using System.Collections.Concurrent;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Consents;

// Runs the pass every five minutes: on the one database of the host, or on
// every database of the router. A suspended tenant is not left out: somebody
// asked for that access to end. Each feature derives its worker, which gives it a
// name of its own among the background services of the host.
internal abstract class ConsentWorker<TGrant, TRevocation> : BackgroundService
    where TGrant : ConsentGrantRecord, new()
    where TRevocation : ConsentRevocationRecord, new()
{
    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    private readonly ConcurrentDictionary<short, bool> _unmapped = [];
    private readonly ConsentStorage<TGrant, TRevocation> _storage;
    private readonly ConsentDatabases<TGrant, TRevocation> _databases;
    private readonly ConsentPass<TGrant, TRevocation> _pass;
    private readonly TimeProvider _clock;
    private readonly ILogger _logger;

    // Null on a host without a router.
    internal TenantDatabasePasses? Passes { get; }

    protected ConsentWorker(
        ConsentStorage<TGrant, TRevocation> storage,
        ConsentDatabases<TGrant, TRevocation> databases,
        ConsentPass<TGrant, TRevocation> pass,
        TimeProvider clock,
        ILogger logger
    )
    {
        _storage = storage;
        _databases = databases;
        _pass = pass;
        _clock = clock;
        _logger = logger;
        if (databases.Router is { } router)
        {
            Passes = new TenantDatabasePasses(
                router,
                new TenantDatabasePassesOptions
                {
                    MinimumInterval = Interval,
                    IdleInterval = Interval,
                },
                PassAsync,
                logger,
                clock
            );
        }
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Passes?.RunAsync(stoppingToken) ?? SingleAsync(stoppingToken);

    // Never says that it found work: one pass takes everything that is due.
    private async ValueTask<bool> PassAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        ConsentDatabase target = _databases.Of(database);
        if (await _storage.IsMappedAsync(target, cancellationToken))
        {
            await _pass.RunAsync(target, cancellationToken);
        }
        else if (_unmapped.TryAdd(database.Index, true))
        {
            _storage.Log.NotMapped(_logger, database.Index);
        }
        return false;
    }

    private async Task SingleAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval, _clock);
        try
        {
            do
            {
                try
                {
                    await _pass.RunAsync(_databases.Single, stoppingToken);
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !stoppingToken.IsCancellationRequested
                    )
                {
                    _storage.Log.PassFailed(_logger, error);
                }
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }
}
