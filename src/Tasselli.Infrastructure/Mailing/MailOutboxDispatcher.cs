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
/// Sends outbox items. Each claim, transition and mark is a conditional
/// statement keyed by the item id and its lease token, so several dispatchers
/// on several nodes can share one table. Host shutdown never cancels a
/// submission that started; set HostOptions.ShutdownTimeout to at least
/// SubmitTimeout plus 30 seconds for the marks.
/// </summary>
public sealed class MailOutboxDispatcher<TContext>(
    IDbContextFactory<TContext> factory,
    IServiceScopeFactory scopes,
    IOptions<MailOutboxOptions> options,
    IOptions<MailPreviewOptions> previewOptions,
    IBinarySecretProtector protector,
    TimeProvider clock,
    ILogger<MailOutboxDispatcher<TContext>> logger,
    ITenantDatabaseRouter? router = null,
    MailAttachmentPolicy? attachmentPolicy = null
) : BackgroundService
    where TContext : DbContext
{
    // The database this dispatcher reads: the account database of a router,
    // or none on a host without one. A version 2 payload must name it.
    private readonly MailOutboxWorker _worker = new(
        async cancellationToken =>
            await factory.CreateDbContextAsync(cancellationToken),
        router?.AccountDatabase.Index,
        scopes,
        options,
        previewOptions,
        protector,
        clock,
        logger,
        attachmentPolicy ?? MailAttachmentPolicy.Default,
        new MailSenderPauses()
    );

    /// <summary>Fails start when no IMailOutboxRenderer can be resolved.</summary>
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await using (AsyncServiceScope scope = scopes.CreateAsyncScope())
        {
            scope.ServiceProvider.GetRequiredService<IMailOutboxRenderer>();
        }
        await base.StartAsync(cancellationToken);
    }

    /// <summary>
    /// Sweeps expired submissions, then claims and sends one batch. Returns the
    /// number of items claimed. The hosted loop calls it; tests and manual
    /// drains may call it directly.
    /// </summary>
    public async Task<int> DispatchOnceAsync(
        CancellationToken stoppingToken = default
    )
    {
        await _worker.RequireModelAsync(stoppingToken);
        return await _worker.DispatchOnceAsync(stoppingToken);
    }

    /// <summary>
    /// Purges completed rows, expired markers and previews and, when a
    /// retention is set, the delivery log; nulls old unknown payloads; and
    /// delivers observer calls that failed earlier.
    /// </summary>
    public Task MaintainAsync(CancellationToken cancellationToken = default) =>
        _worker.MaintainAsync(cancellationToken);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        MailOutboxOptions settings = options.Value;
        long maintenance = 0;
        using PeriodicTimer timer = new(settings.PollInterval, clock);
        try
        {
            do
            {
                try
                {
                    if (Now() >= maintenance)
                    {
                        maintenance =
                            Now() + settings.MaintenanceInterval.Ticks;
                        await MaintainAsync(stoppingToken);
                    }
                    while (
                        await HostedBatchAsync(stoppingToken)
                            == settings.BatchSize
                        && !stoppingToken.IsCancellationRequested
                    ) { }
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !stoppingToken.IsCancellationRequested
                    )
                {
                    logger.LogError(
                        "Mail outbox dispatch failed with {ErrorType}.",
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

    internal static Task<int> ClaimRowAsync(
        DbSet<MailOutboxRecord> set,
        Guid id,
        long now,
        Guid token,
        long until,
        CancellationToken cancellationToken
    ) =>
        MailOutboxWorker.ClaimRowAsync(
            set,
            id,
            now,
            token,
            until,
            cancellationToken
        );

    internal static Task<int> SupersedeLeasedAsync(
        DbSet<MailOutboxRecord> set,
        Guid id,
        Guid? token,
        long now,
        CancellationToken cancellationToken
    ) =>
        MailOutboxWorker.SupersedeLeasedAsync(
            set,
            id,
            token,
            now,
            cancellationToken
        );

    internal static MailFailureVerdict Clamp(
        MailFailureVerdict verdict,
        Exception error,
        bool started
    ) => MailOutboxWorker.Clamp(verdict, error, started);

    internal static bool ValidVerdict(MailFailureVerdict? verdict) =>
        MailOutboxWorker.ValidVerdict(verdict);

    private long Now() => clock.GetUtcNow().UtcTicks;

    private long _recoveryDue;

    // One batch of the hosted loop: the sweep of expired submissions and the
    // read of expired leases run at most every RecoveryInterval.
    internal async Task<int> HostedBatchAsync(
        CancellationToken stoppingToken = default
    )
    {
        await _worker.RequireModelAsync(stoppingToken);
        long now = Now();
        bool recover = now >= _recoveryDue;
        if (recover)
        {
            _recoveryDue = now + MailOutboxWorker.RecoveryInterval.Ticks;
        }
        return await _worker.DispatchAsync(recover, stoppingToken);
    }
}
