using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>
/// Trusted host configuration of the tenant mail outbox dispatcher. The rest
/// (BatchSize, Parallelism, Lease, back-off, retention and PollInterval) comes
/// from MailOutboxOptions.
/// </summary>
public sealed class MailOutboxTenantDispatcherOptions
{
    /// <summary>Databases passed at the same time; 1 to 256, default 4.</summary>
    public int DatabaseParallelism { get; set; } = 4;

    /// <summary>Ceiling of the doubling interval of an idle database; MailOutboxOptions.PollInterval to 1 day, default 30 seconds.</summary>
    public TimeSpan IdleInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Valid against the configured MailOutboxOptions.PollInterval.</summary>
    public bool IsValid(TimeSpan pollInterval) =>
        DatabaseParallelism is >= 1 and <= 256
        && IdleInterval >= pollInterval
        && IdleInterval <= TimeSpan.FromDays(1);

    public override string ToString() =>
        "[mail outbox tenant dispatcher options]";
}

// Sends the outbox of every database of the router, one bounded batch per
// pass. The pauses are per node and keyed by (database, sender); every state
// change is the worker's conditional statement, so dispatchers on several
// nodes can share a tenant database.
internal sealed class MailOutboxTenantDispatcher : BackgroundService
{
    private readonly Lock _gate = new();
    private readonly HashSet<short> _mapped = [];
    private readonly HashSet<short> _unmapped = [];
    private readonly Dictionary<short, long> _maintenanceDue = [];
    private readonly Dictionary<short, MailOutboxRecovery> _recoveries = [];
    private readonly MailSenderPauses _pauses = new();
    private readonly MailRenderings _renderings;
    private readonly ITenantDatabaseRouter _router;
    private readonly IServiceScopeFactory _scopes;
    private readonly IOptions<MailOutboxOptions> _options;
    private readonly IOptions<MailPreviewOptions> _previewOptions;
    private readonly IBinarySecretProtector _protector;
    private readonly TimeProvider _clock;
    private readonly ILogger<MailOutboxTenantDispatcher> _logger;
    private readonly MailAttachmentPolicy _attachments;

    internal TenantDatabasePasses Passes { get; }

    public MailOutboxTenantDispatcher(
        ITenantDatabaseRouter router,
        IServiceScopeFactory scopes,
        IOptions<MailOutboxOptions> options,
        IOptions<MailOutboxTenantDispatcherOptions> tenantOptions,
        IOptions<MailPreviewOptions> previewOptions,
        [FromKeyedServices(MailOutboxRegistration.ProtectorKey)]
            IBinarySecretProtector protector,
        TimeProvider clock,
        ILogger<MailOutboxTenantDispatcher> logger,
        MailAttachmentPolicy? attachmentPolicy = null
    )
    {
        _router = router;
        _scopes = scopes;
        _options = options;
        _previewOptions = previewOptions;
        _protector = protector;
        _clock = clock;
        _logger = logger;
        _attachments = attachmentPolicy ?? MailAttachmentPolicy.Default;
        _renderings = new(scopes, clock, logger);
        Passes = new TenantDatabasePasses(
            router,
            new TenantDatabasePassesOptions
            {
                Parallelism = tenantOptions.Value.DatabaseParallelism,
                MinimumInterval = options.Value.PollInterval,
                IdleInterval = tenantOptions.Value.IdleInterval,
                DispatchOnly = true,
            },
            PassAsync,
            logger,
            clock
        );
    }

    /// <summary>Fails start when no IMailOutboxRenderer can be resolved.</summary>
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await using (AsyncServiceScope scope = _scopes.CreateAsyncScope())
        {
            scope.ServiceProvider.GetRequiredService<IMailOutboxRenderer>();
        }
        await base.StartAsync(cancellationToken);
    }

    // One batch of one database. Found work only when an item was claimed or
    // a full batch of expired submissions was swept: the passes rerun such a
    // database at once, after a pass of every other due database.
    internal async ValueTask<bool> PassAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        MailOutboxWorker worker = Worker(database);
        if (!await MapsOutboxAsync(database, worker, cancellationToken))
        {
            return false;
        }
        MailOutboxPass pass = await Recovery(database.Index)
            .DispatchAsync(worker, cancellationToken);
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
                    "Mail outbox maintenance of database {Index} failed with {ErrorType}.",
                    database.Index,
                    error.GetType().Name
                );
            }
        }
        return pass.Claimed > 0 || pass.SweptFull;
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        Passes.RunAsync(stoppingToken);

    private MailOutboxWorker Worker(TenantDatabase database) =>
        new(
            cancellationToken =>
                _router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    cancellationToken
                ),
            database.Index,
            _router is ISingleTenantDatabaseRouter,
            _scopes,
            _options,
            _previewOptions,
            _protector,
            _clock,
            _logger,
            _attachments,
            _pauses,
            _renderings
        );

    // Checked once per index. A database whose context does not map the
    // outbox is logged once and skipped, and checked again at the next pass;
    // any other failure reaches the passes.
    private async Task<bool> MapsOutboxAsync(
        TenantDatabase database,
        MailOutboxWorker worker,
        CancellationToken cancellationToken
    )
    {
        short index = database.Index;
        lock (_gate)
        {
            if (_mapped.Contains(index))
            {
                return true;
            }
        }
        bool maps;
        await using (
            DbContext context = await _router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            )
        )
        {
            maps =
                context.Model.FindEntityType(typeof(MailOutboxRecord))
                    is not null;
        }
        if (!maps)
        {
            bool first;
            lock (_gate)
            {
                first = _unmapped.Add(index);
            }
            if (first)
            {
                _logger.LogWarning(
                    "Database {Index} does not map the mail outbox; it is skipped.",
                    index
                );
            }
            return false;
        }
        await worker.RequireModelAsync(cancellationToken);
        lock (_gate)
        {
            _unmapped.Remove(index);
            _mapped.Add(index);
        }
        return true;
    }

    private bool TakeMaintenance(short index)
    {
        long now = _clock.GetUtcNow().UtcTicks;
        lock (_gate)
        {
            if (_maintenanceDue.TryGetValue(index, out long due) && now < due)
            {
                return false;
            }
            _maintenanceDue[index] =
                now + _options.Value.MaintenanceInterval.Ticks;
            return true;
        }
    }

    private MailOutboxRecovery Recovery(short index)
    {
        lock (_gate)
        {
            if (!_recoveries.TryGetValue(index, out MailOutboxRecovery? found))
            {
                _recoveries[index] = found = new(_clock);
            }
            return found;
        }
    }
}
