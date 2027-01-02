using System.Collections.Concurrent;
using System.Globalization;
using System.Linq.Expressions;
using System.Net.Sockets;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Infrastructure.Persistence;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>
/// The claim, render, resolve, submit and mark code of the mail outbox for
/// one database, behind a context opener and the index that database has in
/// the host's router (null without one). The dispatchers own the loops, the
/// work hint and the pauses; the worker owns one item at a time.
/// </summary>
internal sealed class MailOutboxWorker(
    Func<CancellationToken, ValueTask<DbContext>> open,
    short? databaseIndex,
    bool oneDatabase,
    IServiceScopeFactory scopes,
    IOptions<MailOutboxOptions> options,
    IOptions<MailPreviewOptions> previewOptions,
    IBinarySecretProtector protector,
    TimeProvider clock,
    ILogger logger,
    MailAttachmentPolicy attachments,
    MailSenderPauses pauses,
    MailRenderings renderings
)
{
    private const int MarkAttempts = 3;
    private static readonly TimeSpan MarkTimeout = TimeSpan.FromSeconds(30);

    // A pause after so many sends in a row that ran out of time. It starts at
    // BackOffBase and doubles with each further one, up to the longest.
    private const int TimeoutsBeforePause = 3;
    private static readonly TimeSpan LongestTimeoutPause = TimeSpan.FromMinutes(
        5
    );

    // Marks the last error of an item that waits without spending attempts.
    private const string AttemptKept = "; attempt=kept";

    // Reads of the due rows of one share, to find senders behind the backlogs
    // of others.
    private const int MaximumReads = 10;

    private int _checked;

    // The database this worker reads. A version 2 payload must name it.
    private short? DatabaseIndex => databaseIndex;

    /// <summary>
    /// Sweeps expired submissions, then claims and sends one batch, expired
    /// leases first. Returns the number of items claimed. Tests and manual
    /// drains call it; the hosted loops go through MailOutboxRecovery.
    /// </summary>
    public async Task<int> DispatchOnceAsync(
        CancellationToken stoppingToken = default
    ) => (await DispatchAsync(true, stoppingToken)).Claimed;

    // With recover, the sweep and the expired-lease read run too.
    internal async Task<MailOutboxPass> DispatchAsync(
        bool recover,
        CancellationToken stoppingToken
    )
    {
        MailOutboxOptions settings = options.Value;
        bool swept = recover && await SweepAsync(settings, stoppingToken);
        (MailOutboxRecord[] rows, bool left) = await ClaimAsync(
            settings,
            recover,
            stoppingToken
        );
        await Parallel.ForEachAsync(
            rows,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = settings.Parallelism,
            },
            async (row, _) => await ProcessAsync(row, settings, stoppingToken)
        );
        return new(rows.Length, swept, left);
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
        await using DbContext context = await open(cancellationToken);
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

    // Fails when the context does not map the outbox as the dispatcher needs;
    // checked once per worker.
    internal async Task RequireModelAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _checked) == 1)
        {
            return;
        }
        await using DbContext context = await open(cancellationToken);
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

    // The oldest due rows of a share, on the (State, DueUtcTicks) index.
    internal static IQueryable<MailOutboxCandidate> Due(
        IQueryable<MailOutboxRecord> set,
        MailOutboxShare share,
        long now,
        int take
    ) =>
        Of(
                set.Where(row =>
                    row.State == MailOutboxState.Pending
                    && row.DueUtcTicks <= now
                ),
                share
            )
            .OrderBy(row => row.DueUtcTicks)
            .ThenBy(row => row.Id)
            .Take(take)
            .Select(row => new MailOutboxCandidate(row.Id, row.Sender));

    // The rows of the other senders. A row without a sender uses the system
    // transport.
    internal static IQueryable<MailOutboxRecord> Without(
        IQueryable<MailOutboxRecord> rows,
        bool system,
        IReadOnlyCollection<string> connections
    )
    {
        if (system)
        {
            rows = rows.Where(row => row.Sender != null);
        }
        if (connections.Count == 0)
        {
            return rows;
        }
        Expression<Func<MailOutboxRecord, string?>> sender = row => row.Sender;
        Expression<Func<MailOutboxRecord, bool>> named = MailStoreParts.In(
            sender,
            connections
        );
        return rows.Where(
            Expression.Lambda<Func<MailOutboxRecord, bool>>(
                Expression.OrElse(
                    Expression.Equal(
                        sender.Body,
                        Expression.Constant(null, typeof(string))
                    ),
                    Expression.Not(named.Body)
                ),
                sender.Parameters
            )
        );
    }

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
        set.Where(row =>
                row.Id == id
                && (
                    row.State == MailOutboxState.Pending
                        && row.DueUtcTicks <= now
                    || row.State == MailOutboxState.Leased
                        && row.LeaseExpiresUtcTicks <= now
                )
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.State, MailOutboxState.Leased)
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
        set.Where(item =>
                item.Id == id
                && item.LeaseToken == token
                && item.State == MailOutboxState.Leased
            )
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

    private static bool Waits(string? lastError) =>
        lastError?.Contains(AttemptKept, StringComparison.Ordinal) == true;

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

    private MailOutboxEntry Entry(MailOutboxRecord row) =>
        new(
            row.Id,
            row.AppId,
            row.TemplateKey,
            row.Recipient,
            row.Locale,
            row.Sender,
            row.MessageId,
            row.State,
            row.Attempts,
            row.CorrelationKey,
            row.Context,
            new DateTimeOffset(row.CreatedUtcTicks, TimeSpan.Zero)
        )
        {
            DatabaseIndex = DatabaseIndex,
        };

    private long Now() => clock.GetUtcNow().UtcTicks;

    // Leases that ended, on the (State, LeaseExpiresUtcTicks) index.
    private static IQueryable<MailOutboxCandidate> Expired(
        IQueryable<MailOutboxRecord> set,
        MailOutboxShare share,
        long now,
        int take
    ) =>
        Of(
                set.Where(row =>
                    row.State == MailOutboxState.Leased
                    && row.LeaseExpiresUtcTicks <= now
                ),
                share
            )
            .OrderBy(row => row.LeaseExpiresUtcTicks)
            .ThenBy(row => row.Id)
            .Take(take)
            .Select(row => new MailOutboxCandidate(row.Id, row.Sender));

    private static IQueryable<MailOutboxRecord> Of(
        IQueryable<MailOutboxRecord> rows,
        MailOutboxShare share
    ) => share.Rows is { } lane ? rows.Where(lane) : rows;

    // Every share fills its own places first, expired leases before pending
    // rows, so neither a backlog nor another lane holds them back; the places
    // an idle share leaves go to the others. A share reads only its oldest rows,
    // without those of paused senders. Left is true when expired leases that
    // could be claimed remain, or when a read came back full and may hide some.
    private async Task<(MailOutboxRecord[] Rows, bool Left)> ClaimAsync(
        MailOutboxOptions settings,
        bool includeExpired,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        int take = 3 * settings.BatchSize;
        (bool system, string[] held) = pauses.Held(databaseIndex, now);
        await using DbContext context = await open(cancellationToken);
        DbSet<MailOutboxRecord> set = context.Set<MailOutboxRecord>();
        MailOutboxShare[] shares = MailOutboxShare.Of(settings);
        var queues = new ClaimQueue[shares.Length];
        bool left = false;
        for (int index = 0; index < shares.Length; index++)
        {
            MailOutboxShare share = shares[index];
            Task<MailOutboxCandidate[]> ReadAsync(string[] connections) =>
                Due(
                        Without(set.AsNoTracking(), system, connections),
                        share,
                        now,
                        take
                    )
                    .ToArrayAsync(cancellationToken);
            string[] without = held;
            MailOutboxCandidate[] page = await ReadAsync(without);
            MailOutboxCandidate[] pending = page;
            for (int read = 1; read < MaximumReads; read++)
            {
                string[] crowding =
                    page.Length == take
                        ? Crowding(pending, without, 2 * settings.BatchSize)
                        : [];
                if (crowding.Length == 0)
                {
                    break;
                }
                // Their oldest rows fill the read and may hide other senders.
                without = [.. without, .. crowding];
                page = await ReadAsync(without);
                pending = [.. pending, .. page];
            }
            MailOutboxCandidate[] expired = includeExpired
                ? await Expired(set.AsNoTracking(), share, now, take)
                    .ToArrayAsync(cancellationToken)
                : [];
            left |= expired.Length == take;
            queues[index] = Queue(pending, expired, now);
        }
        var token = Guid.NewGuid();
        long until = now + settings.Lease.Ticks;
        var won = new List<Guid>(settings.BatchSize);
        async Task FillAsync(ClaimQueue queue, int places)
        {
            int limit = Math.Min(won.Count + places, settings.BatchSize);
            while (won.Count < limit && queue.Next < queue.Ids.Length)
            {
                int index = queue.Next++;
                Guid id = queue.Ids[index];
                if (won.Contains(id))
                {
                    // An item of two lanes, claimed for the first one.
                    continue;
                }
                try
                {
                    if (
                        await ClaimRowAsync(
                            set,
                            id,
                            now,
                            token,
                            until,
                            cancellationToken
                        ) == 1
                    )
                    {
                        won.Add(id);
                    }
                }
                catch (Exception error)
                    when (StoreFailure.Is(error)
                        || error is RetryLimitExceededException
                    )
                {
                    // A lock conflict or deadlock loses this claim only.
                    left |= index < queue.Recovered;
                }
            }
        }
        for (int index = 0; index < shares.Length; index++)
        {
            await FillAsync(queues[index], shares[index].Places);
        }
        foreach (ClaimQueue queue in queues)
        {
            await FillAsync(queue, settings.BatchSize);
            left |= queue.Next < queue.Recovered;
        }
        MailTelemetry.OutboxClaimed.Add(won.Count);
        MailOutboxRecord[] rows =
            won.Count == 0
                ? []
                : await set.AsNoTracking()
                    .Where(row =>
                        row.LeaseToken == token
                        && row.State == MailOutboxState.Leased
                    )
                    .ToArrayAsync(cancellationToken);
        // Sent in the order claimed: the reserved places go first and the
        // senders take turns.
        return ([.. rows.OrderBy(row => won.IndexOf(row.Id))], left);
    }

    // The connections with several of the rows read that are not left out yet.
    // None once the rows show enough senders to choose from, more than a batch
    // has places. The mail of the host itself never counts: a long newsletter
    // would make every batch read through all of it.
    private static string[] Crowding(
        MailOutboxCandidate[] read,
        string[] without,
        int enough
    )
    {
        IGrouping<string?, MailOutboxCandidate>[] senders =
        [
            .. read.GroupBy(candidate => candidate.Sender),
        ];
        return senders.Length > enough
            ? []
            :
            [
                .. senders
                    .Where(sender => sender.Skip(1).Any())
                    .Select(sender => sender.Key)
                    .OfType<string>()
                    .Except(without),
            ];
    }

    // The rows whose sender is not paused, the expired leases first.
    private ClaimQueue Queue(
        MailOutboxCandidate[] pending,
        MailOutboxCandidate[] expired,
        long now
    )
    {
        Guid[] recovered = TakeTurns(expired, now);
        Guid[] due = [.. TakeTurns(pending, now).Except(recovered)];
        return new([.. recovered, .. due], recovered.Length);
    }

    // One row of each sender, then the second of each, and so on: a sender has
    // more places than another only when the other has no more rows. The order
    // is otherwise random, so that several nodes seldom try the same row.
    private Guid[] TakeTurns(MailOutboxCandidate[] candidates, long now)
    {
        MailOutboxCandidate[] free =
        [
            .. candidates
                .Where(candidate => Paused(candidate.Sender, now) is null)
                .DistinctBy(candidate => candidate.Id),
        ];
        RandomNumberGenerator.Shuffle(free.AsSpan());
        (Guid Id, int Turn)[] turns =
        [
            .. free.GroupBy(candidate => candidate.Sender)
                .SelectMany(sender =>
                    sender.Select((candidate, turn) => (candidate.Id, turn))
                ),
        ];
        RandomNumberGenerator.Shuffle(turns.AsSpan());
        return [.. turns.OrderBy(row => row.Turn).Select(row => row.Id)];
    }

    // Expired Submitting rows: the node may have sent the mail, so the
    // outcome is unknown. The lease token stays for a late completion. Returns
    // whether the read came back full, so more rows may wait.
    private async Task<bool> SweepAsync(
        MailOutboxOptions settings,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        MailOutboxRecord[] rows;
        await using (DbContext context = await open(cancellationToken))
        {
            rows = await context
                .Set<MailOutboxRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.State == MailOutboxState.Submitting
                    && row.LeaseExpiresUtcTicks <= now
                )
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
                MailOutboxState.Submitting,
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
        return rows.Length == settings.BatchSize;
    }

    // A host with one database writes no index without a router and 0 with the
    // built-in one, which features such as the idempotency store register. Both
    // name the same database, so a mail queued before the change is still sent,
    // and hosts that share the outbox need not have the same features.
    private bool IsOwn(short? written) =>
        oneDatabase
            ? (written ?? 0) == (DatabaseIndex ?? 0)
            : written == DatabaseIndex;

    private async Task ProcessAsync(
        MailOutboxRecord row,
        MailOutboxOptions settings,
        CancellationToken stoppingToken
    )
    {
        try
        {
            // Cleared when the item ends, so work that outlives it reads null.
            using IDisposable ambient = MailDispatchContext.Begin(
                DatabaseIndex
            );
            await ProcessCoreAsync(row, settings, stoppingToken);
        }
        catch (Exception error)
        {
            // The lease expires and another claim retries or sweeps the item.
            logger.LogError(
                "Mail outbox item {ItemId} in database {DatabaseIndex} failed with {ErrorType}.",
                row.Id,
                DatabaseIndex,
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
                MailOutboxState.Leased,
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
        if (stoppingToken.IsCancellationRequested)
        {
            // A renderer that ignores its token would hold the stop.
            await ReleaseAsync(row, Now());
            return;
        }
        MailOutboxEntry entry = Entry(row);
        if (row.RenderedPayload is null && renderings.Wait(entry) is { } wait)
        {
            await PostponeAsync(row, wait, settings);
            return;
        }
        await using AsyncServiceScope scope = scopes.CreateAsyncScope();
        IServiceProvider services = scope.ServiceProvider;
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
            if (model.Versioned && !IsOwn(model.Database))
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
                rendering = await renderings.RunAsync(
                    entry,
                    false,
                    async (provider, token) =>
                    {
                        string? locale = row.Locale;
                        if (
                            locale is null
                            && provider.GetService<IMailOutboxLocaleResolver>()
                                is { } resolver
                        )
                        {
                            locale = await resolver.ResolveAsync(entry, token);
                        }
                        return await provider
                            .GetRequiredService<IMailOutboxRenderer>()
                            .RenderAsync(
                                entry,
                                model.Model,
                                locale,
                                model.Images,
                                token
                            );
                    },
                    stoppingToken
                );
                if (!await StoreRenderingAsync(row, rendering, settings))
                {
                    return;
                }
            }
        }
        catch (MailTextHeldException text)
        {
            await PostponeAsync(row, text.Until, settings);
            return;
        }
        catch (Exception error)
            when (stoppingToken.IsCancellationRequested
                && Rejected(error) is null
            )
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
            submit = Transport(row.Sender, DatabaseIndex, services);
            resolution = await MailAttachments.ResolveAsync(
                mail,
                services.GetService<IMailAttachmentSource>(),
                attachments,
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
                if (timeout.IsCancellationRequested || TimedOut(error))
                {
                    PauseAfterTimeouts(row.Sender, settings);
                }
                else
                {
                    pauses.Answered(databaseIndex, row.Sender);
                }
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
        pauses.Answered(databaseIndex, row.Sender);
        await AcceptAsync(row, submission, rendering);
        if (previewOptions.Value.Enabled)
        {
            await MailPreviewCapture.CaptureAsync(
                open,
                renderings,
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

    // Also when a transport gave up before SubmitTimeout.
    private static bool TimedOut(Exception error) =>
        error switch
        {
            TimeoutException => true,
            OperationCanceledException canceled => canceled.InnerException
                is TimeoutException,
            MailSubmissionException { Diagnostics: { } diagnostics } =>
                diagnostics.Cause == MailTransportCause.Timeout
                    || diagnostics.SocketErrorCode == (int)SocketError.TimedOut,
            _ => false,
        };

    // A server that does not answer costs a whole SubmitTimeout for each item,
    // and the rest of the batch waits.
    private void PauseAfterTimeouts(string? sender, MailOutboxOptions settings)
    {
        int more =
            pauses.CountTimeout(databaseIndex, sender) - TimeoutsBeforePause;
        if (more < 0)
        {
            return;
        }
        double ticks = Math.Min(
            settings.BackOffBase.Ticks * Math.Pow(2, more),
            Math.Min(LongestTimeoutPause.Ticks, settings.MaxRetryAfter.Ticks)
        );
        pauses.Hold(databaseIndex, sender, Now() + (long)ticks);
        MailTelemetry.SenderPaused.Add(1);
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
    > Transport(string? sender, short? index, IServiceProvider services)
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
        return (mail, token) =>
            connected.SubmitAsync(sender, index, mail, token);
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
        await using DbContext context = await open(CancellationToken.None);
        return await context
                .Set<MailOutboxRecord>()
                .Where(item =>
                    item.Id == row.Id
                    && item.LeaseToken == token
                    && item.State == MailOutboxState.Leased
                )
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
        await using DbContext context = await open(CancellationToken.None);
        DbSet<MailOutboxRecord> set = context.Set<MailOutboxRecord>();
        return await set.Where(item =>
                    item.Id == row.Id
                    && item.LeaseToken == token
                    && item.LeaseExpiresUtcTicks > now
                    && item.State == MailOutboxState.Leased
                )
                .Where(NotSuperseded(set))
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            item => item.State,
                            MailOutboxState.Submitting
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
        await using DbContext context = await open(CancellationToken.None);
        return await SupersedeLeasedAsync(
                context.Set<MailOutboxRecord>(),
                row.Id,
                row.LeaseToken,
                Now(),
                CancellationToken.None
            ) == 1;
    }

    // Tries again when the text may be rendered, after a poll at least, without
    // spending an attempt.
    private Task PostponeAsync(
        MailOutboxRecord row,
        long until,
        MailOutboxOptions settings
    ) =>
        ReleaseAsync(row, Math.Max(until, Now() + settings.PollInterval.Ticks));

    // Returns an unattempted claim to Pending without spending an attempt. An
    // item that waits keeps its last error, so its next try is not logged again.
    private Task ReleaseAsync(MailOutboxRecord row, long due) =>
        MarkAsync(
            row,
            MailOutboxState.Leased,
            new Outcome(MailOutboxState.Pending, "Released")
            {
                Due = due,
                ReleaseAttempt = true,
                Error = Waits(row.LastError) ? row.LastError : null,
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
        )
        {
            DatabaseIndex = DatabaseIndex,
        };
        MailFailureVerdict checkedVerdict = Clamp(
            Rejection(stage, error) ?? Classify(context, services, settings),
            error,
            started
        );
        if (checkedVerdict.PauseSender is { } pause && pause > TimeSpan.Zero)
        {
            TimeSpan bounded =
                pause < settings.MaxRetryAfter ? pause : settings.MaxRetryAfter;
            pauses.Hold(databaseIndex, row.Sender, Now() + bounded.Ticks);
            MailTelemetry.SenderPaused.Add(1);
        }
        var failure = error as MailSubmissionException;
        string reason =
            checkedVerdict.Reason.Length > 128
                ? checkedVerdict.Reason[..128]
                : checkedVerdict.Reason;
        bool waits =
            checkedVerdict is
            { Decision: MailRetryDecision.Retry, SpendsAttempt: false };
        if (waits)
        {
            reason += AttemptKept;
        }
        string text = Describe(reason, error);
        // Only the first try of a wait is logged.
        bool repeated = waits && text == row.LastError;
        MailRetryDecision decision =
            checkedVerdict.Decision == MailRetryDecision.Unknown && !started
                ? MailRetryDecision.Retry
                : checkedVerdict.Decision;
        Outcome outcome = decision switch
        {
            // Before the limit: the claim has already counted this attempt.
            MailRetryDecision.Retry when waits => new Outcome(
                MailOutboxState.Pending,
                reason
            )
            {
                Due = Now() + Wait(checkedVerdict.RetryAfter, settings),
                ReleaseAttempt = true,
                LogStatus = MailDeliveryStatus.Failed,
                Logged = started && !repeated,
            },
            MailRetryDecision.Retry when row.Attempts < settings.MaxAttempts =>
                new Outcome(MailOutboxState.Pending, reason)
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
            Error = text,
        };
        await MarkAsync(
            row,
            started ? MailOutboxState.Submitting : MailOutboxState.Leased,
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
        if (repeated)
        {
            return;
        }
        logger.LogWarning(
            "Mail outbox item {ItemId} in database {DatabaseIndex} attempt {Attempt} ended {State} with {Failure} {StatusCode} after {ErrorType}.",
            row.Id,
            DatabaseIndex,
            row.Attempts,
            outcome.Target,
            failure?.Failure,
            failure?.StatusCode,
            failure?.HostErrorType ?? error.GetType().Name
        );
    }

    // A refusal by the renderer or the locale resolver is final whatever
    // classifier is registered.
    private static MailFailureVerdict? Rejection(
        MailFailureStage stage,
        Exception error
    ) =>
        stage == MailFailureStage.Render && Rejected(error) is { } rejected
            ? new(MailRetryDecision.Fail, rejected.Reason)
            : null;

    // A template engine or a blocking wait may wrap the refusal.
    private static MailOutboxRejectedException? Rejected(
        Exception? error,
        int depth = 8
    ) =>
        error switch
        {
            null => null,
            _ when depth == 0 => null,
            MailOutboxRejectedException rejected => rejected,
            AggregateException several => several
                .InnerExceptions.Select(inner => Rejected(inner, depth - 1))
                .FirstOrDefault(rejected => rejected is not null),
            _ => Rejected(error.InnerException, depth - 1),
        };

    private static MailFailureVerdict Classify(
        MailFailureContext context,
        IServiceProvider services,
        MailOutboxOptions settings
    )
    {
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
        return ValidVerdict(verdict)
            ? verdict!
            : new DefaultMailFailureClassifier(settings).Classify(context);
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
            ? new Outcome(MailOutboxState.Pending, reason)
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

    // The delay the classifier asked for, however many attempts are spent.
    private static long Wait(TimeSpan? retryAfter, MailOutboxOptions settings)
    {
        TimeSpan delay =
            retryAfter is { } after && after > TimeSpan.Zero
                ? after
                : settings.BackOffBase;
        return Math.Min(delay.Ticks, settings.MaxRetryAfter.Ticks);
    }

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
        pauses.Until(databaseIndex, sender, now);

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
            int matched = 0;
            try
            {
                await TransactAsync(
                    async context =>
                    {
                        long now = Now();
                        matched = await context
                            .Set<MailOutboxRecord>()
                            .Where(item =>
                                item.Id == row.Id
                                && item.LeaseToken == token
                                && (
                                    item.State == MailOutboxState.Submitting
                                    || item.State
                                        == MailOutboxState.UnknownOutcome
                                    || item.State == MailOutboxState.Pending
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
                if (matched > 0)
                {
                    MailTelemetry.OutboxCompleted.Add(
                        1,
                        new KeyValuePair<string, object?>(
                            "state",
                            nameof(MailOutboxState.Accepted)
                        )
                    );
                }
                return;
            }
            catch (Exception error)
                when (StoreFailure.Is(error) && attempt < MarkAttempts) { }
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
                when (StoreFailure.Is(error)
                    && (attempt < MarkAttempts || notify)
                )
            {
                if (attempt >= MarkAttempts)
                {
                    // A change of the observer can fail as late as the
                    // commit. The outcome is worth one more try without it.
                    notify = false;
                    logger.LogWarning(
                        "Mail outbox observer failed for item {ItemId}; the call is retried.",
                        row.Id
                    );
                }
            }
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
        string? completed = null;
        await TransactAsync(
            async context =>
            {
                DbSet<MailOutboxRecord> set = context.Set<MailOutboxRecord>();
                IQueryable<MailOutboxRecord> mine = set.Where(item =>
                    item.Id == row.Id
                    && item.LeaseToken == token
                    && item.State == expected
                );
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
                completed =
                    superseded ? nameof(MailOutboxState.Superseded)
                    : outcome.Complete ? outcome.Target.ToString()
                    : null;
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
                    // A change the observer added may fail only when it is
                    // saved, and that is a failure of the observer too.
                    await context.SaveChangesAsync(cancellationToken);
                }
                catch (Exception)
                {
                    observerFailed = true;
                    completed = null;
                    return false;
                }
                return true;
            },
            cancellationToken,
            observer is not null && notify
        );
        if (completed is not null)
        {
            MailTelemetry.OutboxCompleted.Add(
                1,
                new KeyValuePair<string, object?>("state", completed)
            );
        }
        return observerFailed;
    }

    private static void Apply(
        Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<MailOutboxRecord> update,
        Outcome outcome,
        long now,
        bool notifyLater
    )
    {
        update.SetProperty(item => item.State, outcome.Target);
        update.SetProperty(item => item.LastError, outcome.Error);
        update.SetProperty(item => item.NotifyPending, notifyLater);
        update.SetProperty(item => item.NotifyAttempts, notifyLater ? 1 : 0);
        if (
            outcome.Failure is not null
            || outcome.Target != MailOutboxState.Pending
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
        await using (DbContext context = await open(cancellationToken))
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
                    cancellationToken,
                    true
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException)
            {
                bool abandon =
                    row.NotifyAttempts + 1 >= settings.MaxObserverAttempts;
                await using DbContext context = await open(
                    CancellationToken.None
                );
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
    // returns false to roll back without an error. No caller continues the
    // transaction after a failed save, so the savepoint EF adds to each save is
    // skipped unless a host observer gets the context; the host's own setting
    // then stays.
    private async Task TransactAsync(
        Func<DbContext, Task<bool>> action,
        CancellationToken cancellationToken,
        bool savepoints = false
    )
    {
        await using DbContext strategyContext = await open(cancellationToken);
        await strategyContext
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using DbContext context = await open(cancellationToken);
                if (!savepoints)
                {
                    context.Database.AutoSavepointsEnabled = false;
                }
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

    // The rows one share may claim; the first Recovered ones are expired
    // leases, and Next is the first one not tried yet.
    private sealed class ClaimQueue(Guid[] ids, int recovered)
    {
        public Guid[] Ids { get; } = ids;
        public int Recovered { get; } = recovered;
        public int Next { get; set; }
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

/// <summary>A row a batch may claim, and the sender whose pause holds it.</summary>
internal readonly record struct MailOutboxCandidate(Guid Id, string? Sender);

/// <summary>
/// What one batch did: the items claimed, whether the sweep of expired
/// submissions came back full (its rows were marked, so another run makes
/// progress), and whether expired leases were left behind.
/// </summary>
internal readonly record struct MailOutboxPass(
    int Claimed,
    bool SweptFull,
    bool ExpiredLeft
);

/// <summary>
/// When the hosted loops run the sweep and the expired-lease read of one
/// database: every Interval, and again with the next batch while a backlog of
/// expired rows is left. Not thread-safe; a database runs one pass at a time.
/// </summary>
internal sealed class MailOutboxRecovery(TimeProvider clock)
{
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);

    private long _due;
    private bool _failed;

    public async Task<MailOutboxPass> DispatchAsync(
        MailOutboxWorker worker,
        CancellationToken cancellationToken
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        // A due time further away than the interval: the clock was set back.
        if (now < _due && _due - now <= Interval.Ticks)
        {
            return await worker.DispatchAsync(false, cancellationToken);
        }
        long next = now + Interval.Ticks;
        // A first failure leaves the recovery due for the next batch; while it
        // keeps failing it waits for the interval, so pending mail still goes.
        _due = _failed ? next : now;
        _failed = true;
        MailOutboxPass pass = await worker.DispatchAsync(
            true,
            cancellationToken
        );
        _failed = false;
        _due = pass.SweptFull || pass.ExpiredLeft ? now : next;
        return pass;
    }
}

/// <summary>
/// The sender pauses of one node, shared by every worker. A pause for the
/// system transport (sender null) holds every database, since all of them
/// use the same mailbox; a pause for a connection holds that database's
/// connection only.
/// </summary>
internal sealed class MailSenderPauses
{
    private const int MaximumNamed = 256;

    private readonly ConcurrentDictionary<
        (short? Index, string Sender),
        int
    > _timeouts = new();
    private readonly ConcurrentDictionary<
        (short? Index, string Sender),
        long
    > _until = new();

    public long? Until(short? index, string? sender, long now) =>
        _until.TryGetValue(Key(index, sender), out long until) && until > now
            ? until
            : null;

    // The longer pause wins.
    public void Hold(short? index, string? sender, long until) =>
        _until.AddOrUpdate(Key(index, sender), until, (_, held) =>
            Math.Max(held, until)
        );

    // The senders of one database that are paused now, for the reads to leave
    // out. A read names at most MaximumNamed connections; the rows of any
    // others are dropped after the read.
    public (bool System, string[] Connections) Held(short? index, long now)
    {
        bool system = false;
        var connections = new List<string>();
        foreach (
            KeyValuePair<(short? Index, string Sender), long> pause in _until
        )
        {
            if (pause.Value <= now)
            {
                _until.TryRemove(pause);
            }
            else if (pause.Key == Key(null, null))
            {
                system = true;
            }
            else if (
                pause.Key.Index == index
                && connections.Count < MaximumNamed
            )
            {
                connections.Add(pause.Key.Sender);
            }
        }
        return (system, [.. connections]);
    }

    // Returns how many sends in a row ran out of time.
    public int CountTimeout(short? index, string? sender) =>
        _timeouts.AddOrUpdate(Key(index, sender), 1, (_, count) => count + 1);

    // An answer of any kind starts the count again.
    public void Answered(short? index, string? sender) =>
        _timeouts.TryRemove(Key(index, sender), out _);

    private static (short? Index, string Sender) Key(
        short? index,
        string? sender
    ) => sender is null ? (null, "") : (index, sender);
}
