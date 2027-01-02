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
/// SubmitTimeout plus 30 seconds for the marks, and to at least 65 seconds when
/// a renderer or a locale resolver of the host can ignore its token.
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
    MailAttachmentPolicy? attachmentPolicy = null,
    [FromKeyedServices(MailOutboxRegistration.ProtectorKey)]
        IBinarySecretProtector? outboxProtector = null
) : BackgroundService
    where TContext : DbContext
{
    // The database this dispatcher reads: the account database of a router,
    // or none on a host without one. A version 2 payload must name it.
    private readonly MailOutboxWorker _worker = new(
        async cancellationToken =>
            await factory.CreateDbContextAsync(cancellationToken),
        router?.AccountDatabase.Index,
        router is null or ISingleTenantDatabaseRouter,
        scopes,
        options,
        previewOptions,
        outboxProtector ?? protector,
        clock,
        logger,
        attachmentPolicy ?? MailAttachmentPolicy.Default,
        new MailSenderPauses(),
        new MailRenderings(scopes, clock, logger)
    );

    private readonly MailOutboxRecovery _recovery = new(clock);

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
    /// Sweeps expired submissions, then claims and sends one batch, expired
    /// leases first. Returns the number of items claimed. For tests and manual
    /// drains: the hosted loop looks for expired rows only every 30 seconds,
    /// and on every batch while more of them wait.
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
                    MailOutboxPass pass;
                    do
                    {
                        pass = await HostedBatchAsync(stoppingToken);
                    } while (
                        (pass.Claimed == settings.BatchSize || pass.SweptFull)
                        && !stoppingToken.IsCancellationRequested
                    );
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

    // One batch of the hosted loop.
    internal async Task<MailOutboxPass> HostedBatchAsync(
        CancellationToken stoppingToken = default
    )
    {
        await _worker.RequireModelAsync(stoppingToken);
        return await _recovery.DispatchAsync(_worker, stoppingToken);
    }

    private long Now() => clock.GetUtcNow().UtcTicks;
}
