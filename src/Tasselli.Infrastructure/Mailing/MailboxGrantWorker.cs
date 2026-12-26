using System.Collections.Concurrent;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

// Runs the pass every five minutes: on the one database of the host, or on
// every database of the router. A suspended tenant is not left out: somebody
// asked for that access to end.
internal sealed class MailboxGrantWorker : BackgroundService
{
    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    private readonly ConcurrentDictionary<short, bool> _unmapped = [];
    private readonly MailboxGrantDatabases _databases;
    private readonly MailboxGrantPass _pass;
    private readonly TimeProvider _clock;
    private readonly ILogger<MailboxGrantWorker> _logger;

    // Null on a host without a router.
    internal TenantDatabasePasses? Passes { get; }

    public MailboxGrantWorker(
        MailboxGrantDatabases databases,
        MailboxGrantPass pass,
        TimeProvider clock,
        ILogger<MailboxGrantWorker> logger
    )
    {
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
        MailboxGrantDatabase target = _databases.Of(database);
        if (await target.IsMappedAsync(cancellationToken))
        {
            await _pass.RunAsync(target, cancellationToken);
        }
        else if (_unmapped.TryAdd(database.Index, true))
        {
            _logger.LogWarning(
                "Database {Index} does not map the mailbox grants; it is skipped.",
                database.Index
            );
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
                    _logger.LogError(
                        "The pass over the mailbox grants failed with {ErrorType}.",
                        error.GetType().Name
                    );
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
