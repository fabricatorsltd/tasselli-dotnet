using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// Fans out and delivers the webhooks of every database of the router. A pass
// claims what the free delivery slots of its database and of the node allow
// and starts those sends without waiting for them, so a slow endpoint holds
// only its own slots; a send that ends with half the database's slots free
// passes its database again. The rows are claimed with
// conditional statements, so dispatchers on several nodes can share a tenant
// database. A database whose context does not map the webhook tables is
// logged once and skipped. Set HostOptions.ShutdownTimeout to at least
// WebhookOptions.Timeout plus 30 seconds, so a delivery that started can
// finish and mark itself.
internal sealed class WebhookDispatcher : BackgroundService
{
    private readonly Lock _gate = new();
    private readonly Dictionary<short, WebhookWorker> _workers = [];
    private readonly HashSet<short> _mapped = [];
    private readonly HashSet<short> _unmapped = [];
    private readonly Dictionary<short, long> _maintenanceDue = [];
    private readonly ITenantDatabaseRouter _router;
    private readonly WebhookRuntime _runtime;
    private readonly ILogger<WebhookDispatcher> _logger;

    internal TenantDatabasePasses Passes { get; }

    public WebhookDispatcher(
        ITenantDatabaseRouter router,
        WebhookRuntime runtime,
        ILogger<WebhookDispatcher> logger
    )
    {
        _router = router;
        _runtime = runtime;
        _logger = logger;
        Passes = new TenantDatabasePasses(
            router,
            new TenantDatabasePassesOptions
            {
                Parallelism = runtime.Store.DatabaseParallelism,
                MinimumInterval = runtime.Store.PollInterval,
                IdleInterval = runtime.Store.IdleInterval,
                DispatchOnly = true,
            },
            PassAsync,
            logger,
            runtime.Clock
        );
    }

    // One pass of one database. Found work when messages were fanned out or
    // deliveries claimed: the passes then run the database again at once.
    // The sends it starts go on after it returns.
    internal async ValueTask<bool> PassAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        WebhookWorker worker = WorkerOf(database);
        if (!await MapsAsync(database, cancellationToken))
        {
            return false;
        }
        int fanned = await worker.FanOutAsync(cancellationToken);
        short index = database.Index;
        int claimed = await worker.StartAsync(
            () => Passes.Hint(index),
            cancellationToken
        );
        if (TakeMaintenance(database.Index))
        {
            try
            {
                await worker.MaintainAsync(cancellationToken);
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                _logger.LogError(
                    "Webhook maintenance of database {Index} failed with {ErrorType}.",
                    database.Index,
                    error.GetType().Name
                );
            }
        }
        return fanned > 0 || claimed > 0;
    }

    // The sends every worker started and that still run.
    internal Task DrainAsync()
    {
        WebhookWorker[] workers;
        lock (_gate)
        {
            workers = [.. _workers.Values];
        }
        return Task.WhenAll(workers.Select(worker => worker.DrainAsync()));
    }

    // Host shutdown stops the passes, then waits for the sends that started.
    // With Dispatch off the service still resolves at start, which checks
    // what publishing and management need, and passes nothing.
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_runtime.Dispatch)
        {
            _logger.LogInformation(
                "Webhook dispatch is off: another process must fan out, send and maintain the webhooks."
            );
            return;
        }
        _runtime.Stopping = stoppingToken;
        await Passes.RunAsync(stoppingToken);
        await DrainAsync();
    }

    private WebhookWorker WorkerOf(TenantDatabase database)
    {
        lock (_gate)
        {
            if (
                !_workers.TryGetValue(database.Index, out WebhookWorker? worker)
            )
            {
                worker = new WebhookWorker(_runtime, _router, database);
                _workers[database.Index] = worker;
            }
            return worker;
        }
    }

    // Checked once per index: a database whose context does not map the
    // tables is logged once and checked again at the next pass. One that lacks
    // only the table of a cap that is set fails its passes instead, since
    // sending without the cap is not what the host asked for.
    private async Task<bool> MapsAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        lock (_gate)
        {
            if (_mapped.Contains(database.Index))
            {
                return true;
            }
        }
        bool maps;
        bool misses;
        await using (
            DbContext context = await _router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            )
        )
        {
            maps =
                context.Model.FindEntityType(typeof(WebhookMessageRecord))
                    is not null;
            misses =
                _runtime.Options.PerGroupInFlight is not null
                && !WebhookScopeGroupRecord.IsMapped(context);
        }
        lock (_gate)
        {
            if (maps && misses)
            {
                // The passes log only the type of what fails them.
                if (_unmapped.Add(database.Index))
                {
                    _logger.LogError(
                        "PerGroupInFlight is set but database {Index} does not map webhook_scope_groups: nothing is sent, disabled or deleted there until its context calls ApplyTasselliWebhookGroups.",
                        database.Index
                    );
                }
                throw new InvalidOperationException(
                    "PerGroupInFlight needs webhook_scope_groups; call ApplyTasselliWebhookGroups in the context of every dispatched database."
                );
            }
            if (maps)
            {
                _unmapped.Remove(database.Index);
                _mapped.Add(database.Index);
                return true;
            }
            if (_unmapped.Add(database.Index))
            {
                _logger.LogWarning(
                    "Database {Index} does not map the webhook tables; it is skipped.",
                    database.Index
                );
            }
            return false;
        }
    }

    private bool TakeMaintenance(short index)
    {
        long now = _runtime.Clock.GetUtcNow().UtcTicks;
        lock (_gate)
        {
            if (_maintenanceDue.TryGetValue(index, out long due) && now < due)
            {
                return false;
            }
            _maintenanceDue[index] =
                now + _runtime.Store.MaintenanceInterval.Ticks;
            return true;
        }
    }
}
