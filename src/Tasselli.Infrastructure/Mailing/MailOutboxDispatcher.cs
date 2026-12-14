using System.Collections.Concurrent;
using System.Data.Common;
using System.Globalization;
using System.Linq.Expressions;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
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
    private const int MarkAttempts = 3;
    private static readonly TimeSpan MarkTimeout = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<string, long> _paused = new(
        StringComparer.Ordinal
    );
    private readonly MailAttachmentPolicy _attachments = attachmentPolicy
        ?? MailAttachmentPolicy.Default;
    private int _checked;

    // The database this dispatcher reads: the account database of a router,
    // or none on a host without one. A version 2 payload must name it.
    private short? DatabaseIndex => router?.AccountDatabase.Index;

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
        MailOutboxOptions settings = options.Value;
        await RequireModelAsync(stoppingToken);
        await SweepAsync(settings, stoppingToken);
        MailOutboxRecord[] rows = await ClaimAsync(settings, stoppingToken);
        await Parallel.ForEachAsync(
            rows,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = settings.Parallelism,
            },
            async (row, _) => await ProcessAsync(row, settings, stoppingToken)
        );
        return rows.Length;
    }

    /// <summary>
    /// Purges completed rows, expired markers and previews and, when a
    /// retention is set, the delivery log; nulls old unknown payloads; and
    /// delivers observer calls that failed earlier.
    /// </summary>
    public async Task MaintainAsync(
        CancellationToken cancellationToken = default
    )
    {
        MailOutboxOptions settings = options.Value;
        long now = Now();
        int batch = settings.PurgeBatchSize;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await MailStoreParts.DeleteBeforeAsync(
            context
                .Set<MailOutboxRecord>()
                .Where(row =>
                    row.CompletedUtcTicks != null && !row.NotifyPending
                ),
            row => row.CompletedUtcTicks,
            (long?)(now - settings.CompletedRetention.Ticks),
            batch,
            cancellationToken
        );
        long unknownBefore = now - settings.UnknownPayloadRetention.Ticks;
        await context
            .Set<MailOutboxRecord>()
            .Where(row =>
                row.State == MailOutboxState.UnknownOutcome
                && row.CompletedUtcTicks < unknownBefore
                && (row.Payload != null || row.RenderedPayload != null)
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.Payload, (byte[]?)null)
                        .SetProperty(row => row.RenderedPayload, (byte[]?)null),
                cancellationToken
            );
        if (
            MailStoreParts.Maps<MailOutboxMarkerRecord>(
                context,
                nameof(MailOutboxMarkerRecord.ExpiresUtcTicks)
            )
        )
        {
            await MailStoreParts.DeleteBeforeAsync(
                context
                    .Set<MailOutboxMarkerRecord>()
                    .Where(row => row.ExpiresUtcTicks != null),
                row => row.ExpiresUtcTicks,
                (long?)now,
                batch,
                cancellationToken
            );
        }
        if (context.Model.FindEntityType(typeof(MailPreviewRecord)) is not null)
        {
            await MailStoreParts.DeleteBeforeAsync(
                context.Set<MailPreviewRecord>(),
                row => row.ExpiresUtcTicks,
                now,
                batch,
                cancellationToken
            );
        }
        if (
            settings.DeliveryLogRetention is { } retention
            && context.Model.FindEntityType(typeof(MailDeliveryLogRecord))
                is not null
        )
        {
            await MailStoreParts.DeleteBeforeAsync(
                context.Set<MailDeliveryLogRecord>(),
                row => row.AttemptedUtcTicks,
                now - retention.Ticks,
                batch,
                cancellationToken
            );
        }
        await RedeliverAsync(settings, cancellationToken);
    }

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
                        await DispatchOnceAsync(stoppingToken)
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

    // Exactly one item per supersede key survives: the newest by
    // (CreatedUtcTicks, Id) in the database's own Guid order.
    internal static Expression<Func<MailOutboxRecord, bool>> Superseded(
        IQueryable<MailOutboxRecord> set
    ) =>
        row =>
            row.SupersedeKey != null
            && set.Any(newer =>
                newer.SupersedeKey == row.SupersedeKey
                && newer.State != MailOutboxState.Superseded
                && newer.State != MailOutboxState.Cancelled
                && (
                    newer.CreatedUtcTicks > row.CreatedUtcTicks
                    || newer.CreatedUtcTicks == row.CreatedUtcTicks
                        && newer.Id > row.Id
                )
            );

    // One autocommit statement per row, keyed by the primary key; the
    // predicate re-checks the state, so a concurrent claimer gets 0 rows.
    internal static Task<int> ClaimRowAsync(
        DbSet<MailOutboxRecord> set,
        Guid id,
        long now,
        Guid token,
        long until,
        CancellationToken cancellationToken
    ) =>
        set.Where(row => row.Id == id)
            .Where(
                OutboxStates
                    .IsPending.And(row => row.DueUtcTicks <= now)
                    .Or(
                        OutboxStates.IsLeased.And(row =>
                            row.LeaseExpiresUtcTicks <= now
                        )
                    )
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.State, OutboxStates.ToLeased)
                        .SetProperty(row => row.LeaseToken, token)
                        .SetProperty(row => row.LeaseExpiresUtcTicks, until)
                        .SetProperty(
                            row => row.Attempts,
                            row => row.Attempts + 1
                        ),
                cancellationToken
            );

    // A supersede that arrives between the claim and the send stops the send.
    internal static Expression<Func<MailOutboxRecord, bool>> NotSuperseded(
        IQueryable<MailOutboxRecord> set
    )
    {
        Expression<Func<MailOutboxRecord, bool>> superseded = Superseded(set);
        return Expression.Lambda<Func<MailOutboxRecord, bool>>(
            Expression.Not(superseded.Body),
            superseded.Parameters
        );
    }

    internal static Task<int> SupersedeLeasedAsync(
        DbSet<MailOutboxRecord> set,
        Guid id,
        Guid? token,
        long now,
        CancellationToken cancellationToken
    ) =>
        set.Where(item => item.Id == id && item.LeaseToken == token)
            .Where(OutboxStates.IsLeased)
            .Where(Superseded(set))
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            item => item.State,
                            MailOutboxState.Superseded
                        )
                        .SetProperty(item => item.Payload, (byte[]?)null)
                        .SetProperty(
                            item => item.RenderedPayload,
                            (byte[]?)null
                        )
                        .SetProperty(item => item.CompletedUtcTicks, now),
                cancellationToken
            );

    // A clamped verdict: after submission started, only an error known to
    // mean "not sent" may be retried or failed. Any other verdict becomes
    // Unknown, whose path applies ResendUnknownOutcome, so a resent item keeps
    // its unknown bookkeeping and never ends Failed. A cancellation is not
    // proof: an HTTP timeout can fire after the request left.
    internal static MailFailureVerdict Clamp(
        MailFailureVerdict verdict,
        Exception error,
        bool started
    ) =>
        started
        && verdict.Decision != MailRetryDecision.Unknown
        && !KnownNotSent(error)
            ? verdict with
            {
                Decision = MailRetryDecision.Unknown,
            }
            : verdict;

    internal static bool ValidVerdict(MailFailureVerdict? verdict) =>
        verdict is { Reason.Length: > 0 }
        && Enum.IsDefined(verdict.Decision)
        && verdict.RetryAfter is null or { Ticks: >= 0 }
        && verdict.PauseSender is null or { Ticks: >= 0 };

    private static bool KnownNotSent(Exception error) =>
        error is MailSubmissionException submission
        && submission.Failure != MailFailure.UnknownOutcome;

    private static string Describe(string reason, Exception? error)
    {
        string text = reason;
        if (error is MailSubmissionException failure)
        {
            text = string.Join(
                "; ",
                new[]
                {
                    reason,
                    "failure=" + failure.Failure,
                    failure.StatusCode is { } status
                        ? "status="
                            + status.ToString(CultureInfo.InvariantCulture)
                        : null,
                    failure.ProviderErrorCode is { } code
                        ? "code=" + code
                        : null,
                    failure.Diagnostics is { } diagnostics
                        ? "cause=" + diagnostics.Cause
                        : null,
                }.Where(part => part is not null)
            );
        }
        return text.Length > 512 ? text[..512] : text;
    }

    private static MailOutboxEntry Entry(MailOutboxRecord row) =>
        new(
            row.Id,
            row.AppId,
            row.TemplateKey,
            row.Recipient,
            row.Locale,
            row.Sender,
            row.MessageId,
            OutboxStates.Public(row.State),
            row.Attempts,
            row.CorrelationKey,
            row.Context,
            new DateTimeOffset(row.CreatedUtcTicks, TimeSpan.Zero)
        );

    private long Now() => clock.GetUtcNow().UtcTicks;

    private async Task RequireModelAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _checked) == 1)
        {
            return;
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        bool converted = context
            .Model.FindEntityType(typeof(MailOutboxRecord))
            ?.GetProperties()
            .Any(property =>
                property.Name
                    is nameof(MailOutboxRecord.DueUtcTicks)
                        or nameof(MailOutboxRecord.LeaseExpiresUtcTicks)
                && property.GetValueConverter() is not null
            )
            ?? throw new InvalidOperationException(
                "Map MailOutboxRecord in the context before dispatching mail."
            );
        if (
            converted
            && context.Database.ProviderName?.EndsWith(
                ".Sqlite",
                StringComparison.Ordinal
            ) == true
        )
        {
            throw new InvalidOperationException(
                "DueUtcTicks and LeaseExpiresUtcTicks must stay ticks on SQLite."
            );
        }
        Volatile.Write(ref _checked, 1);
    }

    private async Task<MailOutboxRecord[]> ClaimAsync(
        MailOutboxOptions settings,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        int take = 3 * settings.BatchSize;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        DbSet<MailOutboxRecord> set = context.Set<MailOutboxRecord>();
        var pending = await set.AsNoTracking()
            .Where(OutboxStates.IsPending)
            .Where(row => row.DueUtcTicks <= now)
            .OrderBy(row => row.DueUtcTicks)
            .ThenBy(row => row.Id)
            .Take(take)
            .Select(row => new { row.Id, row.Sender })
            .ToArrayAsync(cancellationToken);
        var expired = await set.AsNoTracking()
            .Where(OutboxStates.IsLeased)
            .Where(row => row.LeaseExpiresUtcTicks <= now)
            .OrderBy(row => row.LeaseExpiresUtcTicks)
            .ThenBy(row => row.Id)
            .Take(take)
            .Select(row => new { row.Id, row.Sender })
            .ToArrayAsync(cancellationToken);
        Guid[] candidates =
        [
            .. pending
                .Concat(expired)
                .Where(candidate => Paused(candidate.Sender, now) is null)
                .Select(candidate => candidate.Id)
                .Distinct(),
        ];
        RandomNumberGenerator.Shuffle(candidates.AsSpan());
        var token = Guid.NewGuid();
        long until = now + settings.Lease.Ticks;
        int won = 0;
        foreach (Guid id in candidates)
        {
            if (won >= settings.BatchSize)
            {
                break;
            }
            try
            {
                won += await ClaimRowAsync(
                    set,
                    id,
                    now,
                    token,
                    until,
                    cancellationToken
                );
            }
            catch (DbException)
            {
                // A lock conflict or deadlock loses this claim only.
            }
        }
        return won == 0
            ? []
            : await set.AsNoTracking()
                .Where(row => row.LeaseToken == token)
                .Where(OutboxStates.IsLeased)
                .ToArrayAsync(cancellationToken);
    }

    // Expired Submitting rows: the node may have sent the mail, so the
    // outcome is unknown. The lease token stays for a late completion.
    private async Task SweepAsync(
        MailOutboxOptions settings,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        MailOutboxRecord[] rows;
        await using (
            TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            )
        )
        {
            rows = await context
                .Set<MailOutboxRecord>()
                .AsNoTracking()
                .Where(OutboxStates.IsSubmitting)
                .Where(row => row.LeaseExpiresUtcTicks <= now)
                .OrderBy(row => row.LeaseExpiresUtcTicks)
                .Take(settings.BatchSize)
                .Select(row => new MailOutboxRecord
                {
                    Id = row.Id,
                    AppId = row.AppId,
                    TemplateKey = row.TemplateKey,
                    Recipient = row.Recipient,
                    Locale = row.Locale,
                    Sender = row.Sender,
                    MessageId = row.MessageId,
                    State = row.State,
                    Attempts = row.Attempts,
                    UnknownAttempts = row.UnknownAttempts,
                    LeaseToken = row.LeaseToken,
                    SupersedeKey = row.SupersedeKey,
                    CorrelationKey = row.CorrelationKey,
                    Context = row.Context,
                    ResolvedLocale = row.ResolvedLocale,
                    TemplateRevision = row.TemplateRevision,
                    LayoutRevision = row.LayoutRevision,
                    CreatedUtcTicks = row.CreatedUtcTicks,
                })
                .ToArrayAsync(cancellationToken);
        }
        foreach (MailOutboxRecord row in rows)
        {
            Outcome outcome = UnknownOutcome(
                row,
                settings,
                "LeaseExpired",
                now
            );
            await MarkAsync(
                row,
                OutboxStates.Submitting,
                outcome with
                {
                    Log = Log(
                        row,
                        MailDeliveryStatus.UnknownOutcome,
                        outcome.Error
                    ),
                },
                expired: now
            );
        }
    }

    private async Task ProcessAsync(
        MailOutboxRecord row,
        MailOutboxOptions settings,
        CancellationToken stoppingToken
    )
    {
        try
        {
            await ProcessCoreAsync(row, settings, stoppingToken);
        }
        catch (Exception error)
        {
            // The lease expires and another claim retries or sweeps the item.
            logger.LogError(
                "Mail outbox item {ItemId} failed with {ErrorType}.",
                row.Id,
                error.GetType().Name
            );
        }
    }

    private async Task ProcessCoreAsync(
        MailOutboxRecord row,
        MailOutboxOptions settings,
        CancellationToken stoppingToken
    )
    {
        if (row.Attempts > settings.MaxAttempts)
        {
            Outcome exhausted = Terminal(row, "AttemptsExhausted", null);
            await MarkAsync(
                row,
                OutboxStates.Leased,
                exhausted with
                {
                    Log = Log(row, exhausted.LogStatus, exhausted.Error),
                }
            );
            return;
        }
        if (row.SupersedeKey is not null && await SupersedeAsync(row))
        {
            return;
        }
        if (Paused(row.Sender, Now()) is { } pausedUntil)
        {
            await ReleaseAsync(row, pausedUntil);
            return;
        }
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        IServiceProvider services = scope.ServiceProvider;
        MailOutboxEntry entry = Entry(row);
        MailOutboxEnvelope.ModelContent model;
        try
        {
            model = MailOutboxEnvelope.ReadModel(
                row.Id,
                protector.Unprotect(
                    MailOutboxEnvelope.ModelScope(settings),
                    row.Payload
                        ?? throw new CryptographicException(
                            "The outbox payload was purged."
                        ),
                    settings.MaximumPayloadBytes
                ),
                row.Recipient,
                row.FromAddress,
                row.Sender
            );
            if (model.Versioned && model.Database != DatabaseIndex)
            {
                throw new CryptographicException(
                    "The outbox payload was written to another database."
                );
            }
        }
        catch (Exception error)
        {
            await FailAsync(
                row,
                services,
                MailFailureStage.Prepare,
                error,
                null
            );
            return;
        }
        MailOutboxRendering rendering;
        string? locale = row.Locale;
        try
        {
            if (row.RenderedPayload is { } stored)
            {
                rendering = MailOutboxEnvelope.ReadRendered(
                    row.Id,
                    protector.Unprotect(
                        MailOutboxEnvelope.RenderedScope(settings),
                        stored,
                        settings.MaximumPayloadBytes
                    )
                );
            }
            else
            {
                if (
                    locale is null
                    && services.GetService<IMailOutboxLocaleResolver>()
                        is { } resolver
                )
                {
                    locale = await resolver.ResolveAsync(entry, stoppingToken);
                }
                rendering = await services
                    .GetRequiredService<IMailOutboxRenderer>()
                    .RenderAsync(
                        entry,
                        model.Model,
                        locale,
                        model.Images,
                        stoppingToken
                    );
                if (!await StoreRenderingAsync(row, rendering, settings))
                {
                    return;
                }
            }
        }
        catch (Exception) when (stoppingToken.IsCancellationRequested)
        {
            // A renderer may report a host stop with its own exception type,
            // such as a Scriban abort; nothing was sent, so release the claim.
            await ReleaseAsync(row, Now());
            return;
        }
        catch (Exception error)
        {
            await FailAsync(
                row,
                services,
                MailFailureStage.Render,
                error,
                null
            );
            return;
        }
        OutgoingMail mail;
        Func<OutgoingMail, CancellationToken, Task<MailSubmission>> submit;
        MailAttachmentResolution? resolution = null;
        try
        {
            mail = rendering.Mail.ToOutgoingMail(
                row.MessageId,
                row.FromAddress ?? settings.DefaultFrom!,
                [row.Recipient],
                rendering.Images
            ) with
            {
                Cc = model.Cc,
                Bcc = model.Bcc,
                ReplyTo = model.ReplyTo,
                ListUnsubscribe = model.ListUnsubscribe,
                Attachments = model.Attachments,
            };
            submit = Transport(row.Sender, services);
            resolution = await MailAttachments.ResolveAsync(
                mail,
                services.GetService<IMailAttachmentSource>(),
                _attachments,
                DatabaseIndex,
                new MailAttachmentResolveContext
                {
                    OutboxItemId = row.Id,
                    AppId = row.AppId,
                    ReleaseAfter = HalfOfLease(row),
                },
                stoppingToken
            );
            mail = resolution.Mail;
        }
        catch (MailAttachmentBusyException)
        {
            // The node's attachment memory is full: try again after a poll,
            // without spending an attempt.
            await ReleaseAsync(row, Now() + settings.PollInterval.Ticks);
            return;
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            await ReleaseAsync(row, Now());
            return;
        }
        catch (Exception error)
        {
            await FailAsync(
                row,
                services,
                MailFailureStage.Prepare,
                error,
                rendering
            );
            return;
        }
        using MailAttachmentResolution? held = resolution;
        if (stoppingToken.IsCancellationRequested)
        {
            await ReleaseAsync(row, Now());
            return;
        }
        if (!await StartSubmissionAsync(row, settings))
        {
            // Superseded meanwhile, or the lease was lost: mark the former
            // without an observer call and leave the latter to its owner.
            await SupersedeAsync(row);
            return;
        }
        MailSubmission submission;
        using (
            var timeout = new CancellationTokenSource(
                settings.SubmitTimeout,
                clock
            )
        )
        {
            try
            {
                submission = await submit(mail, timeout.Token);
            }
            catch (Exception error)
            {
                held?.Dispose();
                await FailAsync(
                    row,
                    services,
                    MailFailureStage.Submit,
                    error,
                    rendering
                );
                return;
            }
        }
        held?.Dispose();
        await AcceptAsync(row, submission, rendering);
        if (previewOptions.Value.Enabled)
        {
            await MailPreviewCapture.CaptureAsync(
                factory,
                services,
                previewOptions.Value,
                protector,
                settings,
                entry,
                model.Model,
                [
                    row.Recipient,
                    .. row.FromAddress is null ? [] : new[] { row.FromAddress },
                    .. model.Cc,
                    .. model.Bcc,
                    .. model.ReplyTo,
                ],
                rendering,
                Now(),
                logger,
                stoppingToken
            );
        }
    }

    // An item waits for the attachment memory at most half of what is left of
    // its lease, so the lease outlives the wait.
    private TimeSpan HalfOfLease(MailOutboxRecord row) =>
        TimeSpan.FromTicks(
            Math.Max(0, (row.LeaseExpiresUtcTicks ?? Now()) - Now()) / 2
        );

    private static Func<
        OutgoingMail,
        CancellationToken,
        Task<MailSubmission>
    > Transport(string? sender, IServiceProvider services)
    {
        if (sender is null)
        {
            IMailTransport transport = services.GetService<IMailTransport>()
                ?? throw new MailSubmissionException(
                    MailFailure.InvalidConfiguration
                );
            return transport.SubmitAsync;
        }
        IConnectedMailTransport connected =
            services.GetService<IConnectedMailTransport>()
            ?? throw new MailSubmissionException(
                MailFailure.InvalidConfiguration
            );
        return (mail, token) => connected.SubmitAsync(sender, mail, token);
    }

    private async Task<bool> StoreRenderingAsync(
        MailOutboxRecord row,
        MailOutboxRendering rendering,
        MailOutboxOptions settings
    )
    {
        byte[] envelope = MailOutboxEnvelope.Rendered(row.Id, rendering);
        if (envelope.Length > settings.MaximumPayloadBytes)
        {
            throw new ArgumentException(
                "The rendered mail exceeds MaximumPayloadBytes."
            );
        }
        byte[] stored = protector.Protect(
            MailOutboxEnvelope.RenderedScope(settings),
            envelope,
            settings.MaximumPayloadBytes
        );
        LocalizedMail mail = rendering.Mail;
        Guid? token = row.LeaseToken;
        await using TContext context = await factory.CreateDbContextAsync();
        return await context
                .Set<MailOutboxRecord>()
                .Where(item => item.Id == row.Id && item.LeaseToken == token)
                .Where(OutboxStates.IsLeased)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(item => item.RenderedPayload, stored)
                        .SetProperty(item => item.ResolvedLocale, mail.Locale)
                        .SetProperty(
                            item => item.TemplateRevision,
                            mail.Revision
                        )
                        .SetProperty(
                            item => item.LayoutRevision,
                            mail.LayoutRevision
                        )
                ) == 1;
    }

    // Leased to Submitting needs the token and an unexpired lease; the lease
    // restarts, so the whole SubmitTimeout fits inside it.
    private async Task<bool> StartSubmissionAsync(
        MailOutboxRecord row,
        MailOutboxOptions settings
    )
    {
        long now = Now();
        long until = now + settings.Lease.Ticks;
        Guid? token = row.LeaseToken;
        await using TContext context = await factory.CreateDbContextAsync();
        DbSet<MailOutboxRecord> set = context.Set<MailOutboxRecord>();
        return await set.Where(item =>
                    item.Id == row.Id
                    && item.LeaseToken == token
                    && item.LeaseExpiresUtcTicks > now
                )
                .Where(OutboxStates.IsLeased)
                .Where(NotSuperseded(set))
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            item => item.State,
                            OutboxStates.ToSubmitting
                        )
                        .SetProperty(
                            item => item.SubmissionStartedUtcTicks,
                            now
                        )
                        .SetProperty(item => item.LeaseExpiresUtcTicks, until)
                ) == 1;
    }

    private async Task<bool> SupersedeAsync(MailOutboxRecord row)
    {
        await using TContext context = await factory.CreateDbContextAsync();
        return await SupersedeLeasedAsync(
                context.Set<MailOutboxRecord>(),
                row.Id,
                row.LeaseToken,
                Now(),
                CancellationToken.None
            ) == 1;
    }

    // Returns an unattempted claim to Pending without spending an attempt.
    private Task ReleaseAsync(MailOutboxRecord row, long due) =>
        MarkAsync(
            row,
            OutboxStates.Leased,
            new Outcome(OutboxStates.Pending, "Released")
            {
                Due = due,
                ReleaseAttempt = true,
            }
        );

    private async Task FailAsync(
        MailOutboxRecord row,
        IServiceProvider services,
        MailFailureStage stage,
        Exception error,
        MailOutboxRendering? rendering
    )
    {
        MailOutboxOptions settings = options.Value;
        bool started = stage == MailFailureStage.Submit;
        var context = new MailFailureContext(
            Entry(row),
            row.Attempts,
            stage,
            error,
            started
        );
        MailFailureVerdict? verdict;
        try
        {
            verdict = (
                services.GetService<IMailFailureClassifier>()
                ?? new DefaultMailFailureClassifier(settings)
            ).Classify(context);
        }
        catch (Exception)
        {
            verdict = null;
        }
        MailFailureVerdict checkedVerdict = Clamp(
            ValidVerdict(verdict)
                ? verdict!
                : new DefaultMailFailureClassifier(settings).Classify(context),
            error,
            started
        );
        if (checkedVerdict.PauseSender is { } pause && pause > TimeSpan.Zero)
        {
            TimeSpan bounded =
                pause < settings.MaxRetryAfter ? pause : settings.MaxRetryAfter;
            _paused[row.Sender ?? ""] = Now() + bounded.Ticks;
        }
        var failure = error as MailSubmissionException;
        string reason =
            checkedVerdict.Reason.Length > 128
                ? checkedVerdict.Reason[..128]
                : checkedVerdict.Reason;
        MailRetryDecision decision =
            checkedVerdict.Decision == MailRetryDecision.Unknown && !started
                ? MailRetryDecision.Retry
                : checkedVerdict.Decision;
        Outcome outcome = decision switch
        {
            MailRetryDecision.Retry when row.Attempts < settings.MaxAttempts =>
                new Outcome(OutboxStates.Pending, reason)
                {
                    Due =
                        Now()
                        + Backoff(
                            row.Attempts,
                            checkedVerdict.RetryAfter,
                            settings
                        ),
                    LogStatus = MailDeliveryStatus.Failed,
                    Logged = started,
                },
            MailRetryDecision.Unknown => UnknownOutcome(
                row,
                settings,
                reason,
                Now(),
                checkedVerdict.RetryAfter
            ),
            _ => Terminal(row, reason, failure),
        };
        outcome = outcome with
        {
            Failure = failure?.Failure ?? outcome.Failure,
            StatusCode = failure?.StatusCode,
            Error = Describe(reason, error),
        };
        await MarkAsync(
            row,
            started ? OutboxStates.Submitting : OutboxStates.Leased,
            outcome with
            {
                Log = outcome.Logged
                    ? Log(
                        row,
                        outcome.LogStatus,
                        outcome.Error,
                        rendering,
                        failure
                    )
                    : null,
            }
        );
        logger.LogWarning(
            "Mail outbox item {ItemId} attempt {Attempt} ended {State} with {Failure} {StatusCode}.",
            row.Id,
            row.Attempts,
            outcome.Target,
            failure?.Failure,
            failure?.StatusCode
        );
    }

    // Unknown outcomes are resent only when the host opted in and attempts
    // remain; the item keeps its token and its rendered content.
    private static Outcome UnknownOutcome(
        MailOutboxRecord row,
        MailOutboxOptions settings,
        string reason,
        long now,
        TimeSpan? retryAfter = null
    ) =>
        settings.ResendUnknownOutcome && row.Attempts < settings.MaxAttempts
            ? new Outcome(OutboxStates.Pending, reason)
            {
                Due = now + Backoff(row.Attempts, retryAfter, settings),
                KeepToken = true,
                CountUnknown = true,
                Failure = MailFailure.UnknownOutcome,
                LogStatus = MailDeliveryStatus.UnknownOutcome,
                Error = reason,
            }
            : UnknownEnd(reason, true);

    private static Outcome UnknownEnd(string reason, bool counted) =>
        new(MailOutboxState.UnknownOutcome, reason)
        {
            KeepToken = true,
            CountUnknown = counted,
            Complete = true,
            Failure = MailFailure.UnknownOutcome,
            LogStatus = MailDeliveryStatus.UnknownOutcome,
            Observer = ObserverCall.Unknown,
            Error = reason,
        };

    // Failed, unless an earlier attempt's outcome is unknown: such an item may
    // have been delivered, so it ends UnknownOutcome.
    private static Outcome Terminal(
        MailOutboxRecord row,
        string reason,
        MailSubmissionException? failure
    ) =>
        row.UnknownAttempts > 0
            ? UnknownEnd(reason, false) with
            {
                LogStatus = MailDeliveryStatus.Failed,
            }
            : new Outcome(MailOutboxState.Failed, reason)
            {
                Complete = true,
                ClearPayloads = true,
                Failure = failure?.Failure,
                LogStatus = MailDeliveryStatus.Failed,
                Observer = ObserverCall.Failed,
                Error = reason,
            };

    private static long Backoff(
        int attempts,
        TimeSpan? retryAfter,
        MailOutboxOptions settings
    )
    {
        double exponential =
            settings.BackOffBase.Ticks * Math.Pow(2, Math.Max(0, attempts - 1));
        long delay = (long)Math.Min(settings.BackOffMax.Ticks, exponential);
        delay = delay * RandomNumberGenerator.GetInt32(80, 121) / 100;
        if (retryAfter is { } after && after > TimeSpan.Zero)
        {
            long bounded = Math.Min(after.Ticks, settings.MaxRetryAfter.Ticks);
            delay = Math.Max(delay, bounded);
        }
        return delay;
    }

    private MailDeliveryRecord Log(
        MailOutboxRecord row,
        MailDeliveryStatus status,
        string? error,
        MailOutboxRendering? rendering = null,
        MailSubmissionException? failure = null,
        MailSubmission? submission = null
    )
    {
        DateTimeOffset at = clock.GetUtcNow();
        string? transport = submission?.Transport ?? failure?.Transport;
        return new(
            row.Recipient,
            row.TemplateKey,
            rendering?.Mail.Locale ?? row.ResolvedLocale ?? row.Locale ?? "",
            rendering?.Mail.Subject ?? "",
            status,
            at
        )
        {
            Id = Guid.CreateVersion7(at),
            AppId = row.AppId,
            Error = error,
            Failure = failure?.Failure,
            StatusCode = failure?.StatusCode,
            ProviderErrorCode = failure?.ProviderErrorCode,
            Transport = MailTransportNames.IsValid(transport)
                ? transport
                : null,
            ConnectionId = row.Sender,
            MessageId = row.MessageId,
            ProviderMessageId = submission?.ProviderMessageId,
            ProviderRequestId = submission?.ProviderRequestId,
            OutboxItemId = row.Id,
            Attempt = row.Attempts,
            TemplateRevision = rendering?.Mail.Revision ?? row.TemplateRevision,
            LayoutRevision = rendering?.Mail.LayoutRevision
                ?? row.LayoutRevision,
            CorrelationKey = row.CorrelationKey,
        };
    }

    private long? Paused(string? sender, long now) =>
        _paused.TryGetValue(sender ?? "", out long until) && until > now
            ? until
            : null;

    // Submitting, a late completion after the sweeper, or a resend requeue
    // that kept the token: each moves to Accepted. The log row is written
    // even when another claim already owns the item.
    private async Task AcceptAsync(
        MailOutboxRecord row,
        MailSubmission submission,
        MailOutboxRendering rendering
    )
    {
        MailDeliveryRecord log = Log(
            row,
            MailDeliveryStatus.Accepted,
            null,
            rendering,
            null,
            submission
        );
        Guid? token = row.LeaseToken;
        for (int attempt = 1; ; attempt++)
        {
            using var bound = new CancellationTokenSource(MarkTimeout, clock);
            try
            {
                await TransactAsync(
                    async context =>
                    {
                        long now = Now();
                        await context
                            .Set<MailOutboxRecord>()
                            .Where(item =>
                                item.Id == row.Id && item.LeaseToken == token
                            )
                            .Where(
                                OutboxStates
                                    .IsSubmitting.Or(OutboxStates.IsPending)
                                    .Or(item =>
                                        item.State
                                        == MailOutboxState.UnknownOutcome
                                    )
                            )
                            .ExecuteUpdateAsync(
                                update =>
                                    update
                                        .SetProperty(
                                            item => item.State,
                                            MailOutboxState.Accepted
                                        )
                                        .SetProperty(
                                            item => item.Payload,
                                            (byte[]?)null
                                        )
                                        .SetProperty(
                                            item => item.RenderedPayload,
                                            (byte[]?)null
                                        )
                                        .SetProperty(
                                            item => item.NotifyPending,
                                            false
                                        )
                                        .SetProperty(
                                            item => item.LastError,
                                            (string?)null
                                        )
                                        .SetProperty(
                                            item => item.CompletedUtcTicks,
                                            now
                                        ),
                                bound.Token
                            );
                        MailDeliveryLogRows.Add(context, log);
                        return true;
                    },
                    bound.Token
                );
                return;
            }
            catch (Exception error)
                when (error is DbException or DbUpdateException
                    && attempt < MarkAttempts
                ) { }
        }
    }

    private async Task MarkAsync(
        MailOutboxRecord row,
        MailOutboxState expected,
        Outcome outcome,
        long? expired = null
    )
    {
        bool notify = outcome.Observer != ObserverCall.None;
        for (int attempt = 1; ; attempt++)
        {
            using var bound = new CancellationTokenSource(MarkTimeout, clock);
            try
            {
                if (
                    !await MarkCoreAsync(
                        row,
                        expected,
                        outcome,
                        expired,
                        notify,
                        bound.Token
                    )
                )
                {
                    return;
                }
                // The observer threw and the mark rolled back; commit it
                // without the observer and deliver the call during maintenance.
                notify = false;
                logger.LogWarning(
                    "Mail outbox observer failed for item {ItemId}; the call is retried.",
                    row.Id
                );
            }
            catch (Exception error)
                when (error is DbException or DbUpdateException
                    && attempt < MarkAttempts
                ) { }
        }
    }

    // Returns true when the observer threw and the transaction rolled back.
    private async Task<bool> MarkCoreAsync(
        MailOutboxRecord row,
        MailOutboxState expected,
        Outcome outcome,
        long? expired,
        bool notify,
        CancellationToken cancellationToken
    )
    {
        Guid? token = row.LeaseToken;
        long now = Now();
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        IMailOutboxObserver? observer =
            outcome.Observer == ObserverCall.None
                ? null
                : scope.ServiceProvider.GetService<IMailOutboxObserver>();
        bool observerFailed = false;
        await TransactAsync(
            async context =>
            {
                DbSet<MailOutboxRecord> set = context.Set<MailOutboxRecord>();
                IQueryable<MailOutboxRecord> mine = set.Where(item =>
                        item.Id == row.Id && item.LeaseToken == token
                    )
                    .Where(OutboxStates.Is(expected));
                if (expired is { } limit)
                {
                    mine = mine.Where(item =>
                        item.LeaseExpiresUtcTicks <= limit
                    );
                }
                bool superseded =
                    row.SupersedeKey is not null
                    && await mine.Where(Superseded(set))
                        .ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(
                                        item => item.State,
                                        MailOutboxState.Superseded
                                    )
                                    .SetProperty(
                                        item => item.Payload,
                                        (byte[]?)null
                                    )
                                    .SetProperty(
                                        item => item.RenderedPayload,
                                        (byte[]?)null
                                    )
                                    .SetProperty(
                                        item => item.CompletedUtcTicks,
                                        now
                                    ),
                            cancellationToken
                        ) == 1;
                if (
                    !superseded
                    && await mine.ExecuteUpdateAsync(
                        update =>
                            Apply(
                                update,
                                outcome,
                                now,
                                observer is not null && !notify
                            ),
                        cancellationToken
                    ) == 0
                )
                {
                    // Another claim or the sweeper owns the item now.
                    return false;
                }
                if (outcome.Log is { } log)
                {
                    MailDeliveryLogRows.Add(context, log);
                }
                if (superseded || !notify || observer is null)
                {
                    return true;
                }
                var call = new MailOutboxOutcome(
                    row.Id,
                    row.AppId,
                    row.TemplateKey,
                    row.Recipient,
                    row.CorrelationKey,
                    row.Context,
                    row.Attempts,
                    outcome.Failure,
                    outcome.Reason,
                    outcome.StatusCode
                );
                try
                {
                    await (
                        outcome.Observer == ObserverCall.Failed
                            ? observer.OnFailedAsync(
                                call,
                                context,
                                cancellationToken
                            )
                            : observer.OnUnknownOutcomeAsync(
                                call,
                                context,
                                cancellationToken
                            )
                    );
                }
                catch (Exception)
                {
                    observerFailed = true;
                    return false;
                }
                return true;
            },
            cancellationToken
        );
        return observerFailed;
    }

    private static void Apply(
        Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<MailOutboxRecord> update,
        Outcome outcome,
        long now,
        bool notifyLater
    )
    {
        if (outcome.Target == OutboxStates.Pending)
        {
            update.SetProperty(item => item.State, OutboxStates.ToPending);
        }
        else
        {
            update.SetProperty(item => item.State, outcome.Target);
        }
        update.SetProperty(item => item.LastError, outcome.Error);
        update.SetProperty(item => item.NotifyPending, notifyLater);
        update.SetProperty(item => item.NotifyAttempts, notifyLater ? 1 : 0);
        if (
            outcome.Failure is not null
            || outcome.Target != OutboxStates.Pending
        )
        {
            update.SetProperty(item => item.LastFailure, outcome.Failure);
            update.SetProperty(item => item.LastStatusCode, outcome.StatusCode);
        }
        if (!outcome.KeepToken)
        {
            update.SetProperty(item => item.LeaseToken, (Guid?)null);
        }
        if (outcome.Due is { } due)
        {
            long at = Math.Max(due, now);
            update.SetProperty(item => item.DueUtcTicks, at);
        }
        if (outcome.ReleaseAttempt)
        {
            update.SetProperty(
                item => item.Attempts,
                item => item.Attempts - 1
            );
        }
        if (outcome.CountUnknown)
        {
            update.SetProperty(
                item => item.UnknownAttempts,
                item => item.UnknownAttempts + 1
            );
        }
        if (outcome.ClearPayloads)
        {
            update.SetProperty(item => item.Payload, (byte[]?)null);
            update.SetProperty(item => item.RenderedPayload, (byte[]?)null);
        }
        update.SetProperty(
            item => item.CompletedUtcTicks,
            outcome.Complete ? now : null
        );
    }

    // Observer calls whose first delivery threw, each in its own transaction
    // that clears the flag.
    private async Task RedeliverAsync(
        MailOutboxOptions settings,
        CancellationToken cancellationToken
    )
    {
        MailOutboxRecord[] rows;
        await using (
            TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            )
        )
        {
            rows = await context
                .Set<MailOutboxRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.NotifyPending
                    && (
                        row.State == MailOutboxState.Failed
                        || row.State == MailOutboxState.UnknownOutcome
                    )
                )
                .OrderBy(row => row.CompletedUtcTicks)
                .Take(settings.BatchSize)
                .Select(row => new MailOutboxRecord
                {
                    Id = row.Id,
                    AppId = row.AppId,
                    TemplateKey = row.TemplateKey,
                    Recipient = row.Recipient,
                    State = row.State,
                    Attempts = row.Attempts,
                    CorrelationKey = row.CorrelationKey,
                    Context = row.Context,
                    LastFailure = row.LastFailure,
                    LastStatusCode = row.LastStatusCode,
                    LastError = row.LastError,
                    NotifyAttempts = row.NotifyAttempts,
                })
                .ToArrayAsync(cancellationToken);
        }
        foreach (MailOutboxRecord row in rows)
        {
            try
            {
                await TransactAsync(
                    async context =>
                    {
                        if (
                            await context
                                .Set<MailOutboxRecord>()
                                .Where(item =>
                                    item.Id == row.Id && item.NotifyPending
                                )
                                .ExecuteUpdateAsync(
                                    update =>
                                        update.SetProperty(
                                            item => item.NotifyPending,
                                            false
                                        ),
                                    cancellationToken
                                ) == 0
                        )
                        {
                            return false;
                        }
                        await using AsyncServiceScope scope =
                            scopes.CreateAsyncScope();
                        IMailOutboxObserver? observer =
                            scope.ServiceProvider.GetService<IMailOutboxObserver>();
                        if (observer is null)
                        {
                            return true;
                        }
                        string reason = row.LastError?.Split(';')[0] ?? "";
                        MailOutboxOutcome call = new(
                            row.Id,
                            row.AppId,
                            row.TemplateKey,
                            row.Recipient,
                            row.CorrelationKey,
                            row.Context,
                            row.Attempts,
                            row.LastFailure,
                            reason,
                            row.LastStatusCode
                        );
                        await (
                            row.State == MailOutboxState.Failed
                                ? observer.OnFailedAsync(
                                    call,
                                    context,
                                    cancellationToken
                                )
                                : observer.OnUnknownOutcomeAsync(
                                    call,
                                    context,
                                    cancellationToken
                                )
                        );
                        return true;
                    },
                    cancellationToken
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException)
            {
                bool abandon =
                    row.NotifyAttempts + 1 >= settings.MaxObserverAttempts;
                await using TContext context =
                    await factory.CreateDbContextAsync(CancellationToken.None);
                await context
                    .Set<MailOutboxRecord>()
                    .Where(item => item.Id == row.Id && item.NotifyPending)
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    item => item.NotifyAttempts,
                                    item => item.NotifyAttempts + 1
                                )
                                .SetProperty(
                                    item => item.NotifyPending,
                                    !abandon
                                ),
                        CancellationToken.None
                    );
                if (abandon)
                {
                    logger.LogError(
                        "Mail outbox observer delivery for item {ItemId} was abandoned after {Attempts} attempts.",
                        row.Id,
                        row.NotifyAttempts + 1
                    );
                }
                else
                {
                    logger.LogWarning(
                        "Mail outbox observer redelivery failed for item {ItemId}.",
                        row.Id
                    );
                }
            }
        }
    }

    // One transaction inside the context's execution strategy; the action
    // returns false to roll back without an error.
    private async Task TransactAsync(
        Func<TContext, Task<bool>> action,
        CancellationToken cancellationToken
    )
    {
        await using TContext strategyContext =
            await factory.CreateDbContextAsync(cancellationToken);
        await strategyContext
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using TContext context =
                    await factory.CreateDbContextAsync(cancellationToken);
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                if (await action(context))
                {
                    await context.SaveChangesAsync(cancellationToken);
                    await transaction.CommitAsync(cancellationToken);
                }
            });
    }

    private enum ObserverCall
    {
        None,
        Failed,
        Unknown,
    }

    private sealed record Outcome(MailOutboxState Target, string Reason)
    {
        public long? Due { get; init; }
        public bool KeepToken { get; init; }
        public bool ReleaseAttempt { get; init; }
        public bool CountUnknown { get; init; }
        public bool Complete { get; init; }
        public bool ClearPayloads { get; init; }
        public bool Logged { get; init; } = true;
        public MailFailure? Failure { get; init; }
        public int? StatusCode { get; init; }
        public string? Error { get; init; }
        public MailDeliveryStatus LogStatus { get; init; }
        public MailDeliveryRecord? Log { get; init; }
        public ObserverCall Observer { get; init; }
    }
}
