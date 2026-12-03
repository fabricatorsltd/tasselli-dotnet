using System.Runtime.ExceptionServices;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Notifications;

// The digest half of the dispatcher. A fan-out page creates the digest rows
// it needs in transaction A (each insert under a savepoint) and attaches its
// digest subjects in transaction B with a guarded item_count update that
// succeeds only while the digest is Pending. The send claims a due digest
// first and loads its recipient rows only then, so every attach that
// committed before the claim is seen and none can follow it.
internal sealed partial class NotificationDispatcher
{
    // Periods one item tries (its own and two later ones) before it is
    // mailed at once.
    internal const int DigestPeriods = 3;
    internal const int DigestItems = 50;
    internal const int DigestBatch = 20;

    private const string DigestSavepoint = "tasselli_digest";
    private const int StatementIds = 100;

    // Claims and sends up to DigestBatch due digests. A failure is logged and
    // the lease left to expire, so the digest is retried up to MaxAttempts.
    // Returns the digests claimed.
    internal async Task<int> SendDigestsAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        if (
            !_registry.Types.Any(type =>
                type.Allows(InboxChannel.Mail) && !type.Mandatory
            )
        )
        {
            return 0;
        }
        int claimed = 0;
        try
        {
            await using DbContext context = await _router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            );
            await using AsyncServiceScope scope = _scopes.CreateAsyncScope();
            while (claimed < DigestBatch)
            {
                DigestLease? lease = await ClaimDigestAsync(
                    context,
                    cancellationToken
                );
                if (lease is null)
                {
                    break;
                }
                claimed++;
                await SendDigestAsync(
                    scope.ServiceProvider,
                    context,
                    lease,
                    cancellationToken
                );
            }
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            NotificationTelemetry.FanOutErrors.Add(
                1,
                new KeyValuePair<string, object?>("error", error.GetType().Name)
            );
            _logger.LogError(
                "A notification digest of database {Index} failed with {ErrorType}; it is retried after its lease.",
                database.Index,
                error.GetType().Name
            );
        }
        return claimed;
    }

    // One guarded statement from Pending (or Leased with an expired lease)
    // to Leased, adding one attempt, for a digest due now.
    internal async Task<DigestLease?> ClaimDigestAsync(
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        DbSet<NotificationDigestRecord> set =
            context.Set<NotificationDigestRecord>();
        Guid[] candidates = await set.AsNoTracking()
            .Where(row =>
                row.State == NotificationDigestState.Pending
                    && row.DueUtcTicks <= now
                || row.State == NotificationDigestState.Leased
                    && row.LeaseExpiresUtcTicks <= now
            )
            .OrderBy(row => row.DueUtcTicks)
            .ThenBy(row => row.Id)
            .Select(row => row.Id)
            .Take(8)
            .ToArrayAsync(cancellationToken);
        foreach (Guid id in candidates)
        {
            var token = Guid.NewGuid();
            long until = now + _options.Lease.Ticks;
            int claimed = await set.Where(row =>
                    row.Id == id
                    && (
                        row.State == NotificationDigestState.Pending
                            && row.DueUtcTicks <= now
                        || row.State == NotificationDigestState.Leased
                            && row.LeaseExpiresUtcTicks <= now
                    )
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.State,
                                NotificationDigestState.Leased
                            )
                            .SetProperty(row => row.LeaseToken, token)
                            .SetProperty(row => row.LeaseExpiresUtcTicks, until)
                            .SetProperty(
                                row => row.Attempts,
                                row => row.Attempts + 1
                            ),
                    cancellationToken
                );
            if (claimed == 1)
            {
                return new(id, token);
            }
        }
        return null;
    }

    // Sends one claimed digest: drops items the subject read or that
    // expired, asks the product which of the rest the subject may still see,
    // then enqueues one mail and marks the digest and its recipient rows in
    // one transaction. Ports are called before that transaction opens.
    internal async Task SendDigestAsync(
        IServiceProvider services,
        DbContext context,
        DigestLease lease,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        NotificationDigestRecord? digest = await context
            .Set<NotificationDigestRecord>()
            .AsNoTracking()
            .FirstOrDefaultAsync(
                row =>
                    row.Id == lease.Id
                    && row.LeaseToken == lease.Token
                    && row.State == NotificationDigestState.Leased,
                cancellationToken
            );
        if (digest is null)
        {
            NotificationTelemetry.LeasesLost.Add(1);
            return;
        }
        if (digest.Attempts > MaxAttempts)
        {
            await FinishDigestAsync(
                context,
                lease,
                NotificationDigestState.Failed,
                "Notifications.Attempts",
                null,
                [],
                cancellationToken
            );
            return;
        }
        AuthenticationSubject? subject = digest
            is { SubjectAuthority: { } authority, SubjectUserId: { } user }
            ? new(authority, user)
            : null;
        if (
            !NotificationSubjects.IsSubject(subject)
            || NotificationSubjects.Key(subject!) != digest.SubjectKey
        )
        {
            await FinishDigestAsync(
                context,
                lease,
                NotificationDigestState.Failed,
                "Notifications.Subject",
                null,
                [],
                cancellationToken
            );
            return;
        }
        DigestItem[] items =
        [
            .. (await LoadDigestAsync(context, digest, cancellationToken))
                .Where(item =>
                    !item.Read
                    && item.ExpiresUtcTicks > now
                    && _registry.Find(item.Type) is { Mandatory: false }
                )
                .OrderByDescending(item => item.CreatedUtcTicks)
                .ThenByDescending(item => item.NotificationId),
        ];
        if (items.Length > 0)
        {
            IReadOnlySet<int> visible = await services
                .GetRequiredService<IInboxAccess>()
                .VisibleItemsAsync(
                    subject!,
                    digest.Scope,
                    [
                        .. items.Select(item =>
                            (
                                item.AudienceKind == InboxAudienceKind.Subject
                                    ? InboxAudience.ForSubject(subject!)
                                    : InboxAudience.ForGroup(item.AudienceKey),
                                new DateTimeOffset(
                                    item.CreatedUtcTicks,
                                    TimeSpan.Zero
                                )
                            )
                        ),
                    ],
                    cancellationToken
                );
            items = [.. items.Where((_, index) => visible.Contains(index))];
        }
        InboxRecipient? recipient = null;
        if (items.Length > 0)
        {
            recipient = (
                await services
                    .GetRequiredService<IInboxRecipientDirectory>()
                    .ResolveAsync(digest.Scope, [subject!], cancellationToken)
            ).FirstOrDefault(found => found.Subject == subject);
        }
        if (recipient?.Address is not { } address)
        {
            await SkipDigestAsync(context, lease, cancellationToken);
            return;
        }
        MailOutboxItem mail = await DigestMailAsync(
            context,
            digest.Id,
            address,
            recipient.Locale,
            items,
            cancellationToken
        );
        MailEnqueueResult result;
        try
        {
            result = await services
                .GetRequiredService<IMailOutbox>()
                .EnqueueAndSaveAsync(mail, cancellationToken);
        }
        catch (ArgumentException error)
        {
            _logger.LogWarning(
                "The mail outbox refused a notification digest with {ErrorType}; the digest is skipped.",
                error.GetType().Name
            );
            await SkipDigestAsync(context, lease, cancellationToken);
            return;
        }
        if (
            await FinishDigestAsync(
                context,
                lease,
                NotificationDigestState.Done,
                null,
                result.ItemId == Guid.Empty ? null : result.ItemId,
                [.. items.Select(item => item.RecipientId)],
                cancellationToken
            )
        )
        {
            NotificationTelemetry.DigestsSent.Add(1);
        }
    }

    // Transaction A of a fan-out page: the digest row of each (subject,
    // period), inserted when missing. Inserts run in ascending (subject key,
    // period key) order, so two fan-outs wait on each other's keys in the
    // same order, each under a savepoint: a concurrent insert of the same key
    // fails only that statement, which is rolled back (PostgreSQL aborts the
    // whole transaction otherwise) before the committed row is read. Returns
    // the digest id per subject key.
    internal async Task<Dictionary<string, Guid>> EnsureDigestsAsync(
        DbContext context,
        string scope,
        IReadOnlyList<(RecipientPlan Plan, DigestSlot Slot)> wanted,
        CancellationToken cancellationToken
    )
    {
        if (wanted.Count == 0)
        {
            return new(StringComparer.Ordinal);
        }
        return await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                context.ChangeTracker.Clear();
                return await EnsureDigestsOnceAsync(
                    context,
                    scope,
                    wanted,
                    cancellationToken
                );
            });
    }

    private static bool Unattached(NotificationRecipientRecord row) =>
        row.Mode == NotificationRecipientMode.Digest
        && row.DigestId == null
        && row.State == NotificationRecipientState.Pending;

    // The guarded attach: one item more on a digest that is still Pending.
    // On PostgreSQL and SQL Server the updated row stays locked until the
    // transaction commits, so a claim of it waits for the attach.
    private static async Task<bool> AttachAsync(
        DbContext context,
        Guid digestId,
        CancellationToken cancellationToken
    ) =>
        await context
            .Set<NotificationDigestRecord>()
            .Where(row =>
                row.Id == digestId
                && row.State == NotificationDigestState.Pending
            )
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(
                        row => row.ItemCount,
                        row => row.ItemCount + 1
                    ),
                cancellationToken
            ) == 1;

    private static async Task SetDigestAsync(
        DbContext context,
        NotificationRecipientRecord row,
        Guid digestId,
        CancellationToken cancellationToken
    )
    {
        Guid id = row.Id;
        await context
            .Set<NotificationRecipientRecord>()
            .Where(item =>
                item.Id == id
                && item.DigestId == null
                && item.State == NotificationRecipientState.Pending
            )
            .ExecuteUpdateAsync(
                update => update.SetProperty(item => item.DigestId, digestId),
                cancellationToken
            );
        row.DigestId = digestId;
    }

    // The digest rows for the page's digest subjects that have no recipient
    // row yet, or one an earlier attempt left without a digest.
    private async Task<Dictionary<string, Guid>> PrepareDigestsAsync(
        DbContext context,
        Lease lease,
        string scope,
        IReadOnlyList<RecipientPlan> plans,
        CancellationToken cancellationToken
    )
    {
        RecipientPlan[] digests =
        [
            .. plans.Where(plan => plan.Digest is not null),
        ];
        if (digests.Length == 0)
        {
            return new(StringComparer.Ordinal);
        }
        Dictionary<string, NotificationRecipientRecord> written = (
            await context
                .Set<NotificationRecipientRecord>()
                .AsNoTracking()
                .Where(row => row.DeliveryId == lease.Id)
                .Where(
                    EfNotificationInbox.In<NotificationRecipientRecord, string>(
                        row => row.SubjectKey,
                        [.. digests.Select(plan => plan.Key)]
                    )
                )
                .ToArrayAsync(cancellationToken)
        ).ToDictionary(row => row.SubjectKey, StringComparer.Ordinal);
        return await EnsureDigestsAsync(
            context,
            scope,
            [
                .. digests
                    .Where(plan =>
                        !written.TryGetValue(
                            plan.Key,
                            out NotificationRecipientRecord? row
                        ) || Unattached(row)
                    )
                    .Select(plan => (plan, plan.Digest!)),
            ],
            cancellationToken
        );
    }

    private async Task<Dictionary<string, Guid>> EnsureDigestsOnceAsync(
        DbContext context,
        string scope,
        IReadOnlyList<(RecipientPlan Plan, DigestSlot Slot)> wanted,
        CancellationToken cancellationToken
    )
    {
        (RecipientPlan Plan, DigestSlot Slot)[] sorted =
        [
            .. wanted
                .OrderBy(item => item.Plan.Key, StringComparer.Ordinal)
                .ThenBy(item => item.Slot.PeriodKey, StringComparer.Ordinal),
        ];
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        Dictionary<(string, string), Guid> found = (
            await context
                .Set<NotificationDigestRecord>()
                .AsNoTracking()
                .Where(row => row.Scope == scope)
                .Where(
                    EfNotificationInbox.In<NotificationDigestRecord, string>(
                        row => row.SubjectKey,
                        [.. sorted.Select(item => item.Plan.Key).Distinct()]
                    )
                )
                .Where(
                    EfNotificationInbox.In<NotificationDigestRecord, string>(
                        row => row.PeriodKey,
                        [
                            .. sorted
                                .Select(item => item.Slot.PeriodKey)
                                .Distinct(),
                        ]
                    )
                )
                .Select(row => new
                {
                    row.Id,
                    row.SubjectKey,
                    row.PeriodKey,
                })
                .ToArrayAsync(cancellationToken)
        ).ToDictionary(row => (row.SubjectKey, row.PeriodKey), row => row.Id);
        var ids = new Dictionary<string, Guid>(StringComparer.Ordinal);
        foreach ((RecipientPlan plan, DigestSlot slot) in sorted)
        {
            if (!found.TryGetValue((plan.Key, slot.PeriodKey), out Guid id))
            {
                id = await InsertDigestAsync(
                    context,
                    transaction,
                    scope,
                    plan,
                    slot,
                    cancellationToken
                );
                found[(plan.Key, slot.PeriodKey)] = id;
            }
            ids[plan.Key] = id;
        }
        await transaction.CommitAsync(cancellationToken);
        context.ChangeTracker.Clear();
        return ids;
    }

    private async Task<Guid> InsertDigestAsync(
        DbContext context,
        IDbContextTransaction transaction,
        string scope,
        RecipientPlan plan,
        DigestSlot slot,
        CancellationToken cancellationToken
    )
    {
        await transaction.CreateSavepointAsync(
            DigestSavepoint,
            cancellationToken
        );
        var row = new NotificationDigestRecord
        {
            Id = Guid.CreateVersion7(_clock.GetUtcNow()),
            SubjectKey = plan.Key,
            Scope = scope,
            PeriodKey = slot.PeriodKey,
            DueUtcTicks = slot.Due.UtcTicks,
            State = NotificationDigestState.Pending,
            SubjectAuthority = plan.Subject.Authority,
            SubjectUserId = plan.Subject.UserId,
        };
        context.Add(row);
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return row.Id;
        }
        catch (DbUpdateException inserted)
        {
            // When the transaction itself is gone, for example a deadlock
            // victim, the rollback throws; the insert error is rethrown
            // instead, so a retrying execution strategy still sees it.
            try
            {
                await transaction.RollbackToSavepointAsync(
                    DigestSavepoint,
                    cancellationToken
                );
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                ExceptionDispatchInfo.Throw(inserted);
            }
            string key = plan.Key;
            string period = slot.PeriodKey;
            Guid[] existing = await context
                .Set<NotificationDigestRecord>()
                .AsNoTracking()
                .Where(item =>
                    item.SubjectKey == key
                    && item.Scope == scope
                    && item.PeriodKey == period
                )
                .Select(item => item.Id)
                .ToArrayAsync(cancellationToken);
            if (existing.Length == 0)
            {
                ExceptionDispatchInfo.Throw(inserted);
            }
            return existing[0];
        }
        finally
        {
            context.Entry(row).State = EntityState.Detached;
        }
    }

    // After transaction B: a digest subject whose period was claimed or
    // finished moves to the next period, whose row is created as in
    // transaction A, and is attached in a follow-up transaction; after
    // DigestPeriods periods it is mailed at once. Returns the rows, or null
    // when the lease was lost.
    private async Task<Dictionary<
        string,
        NotificationRecipientRecord
    >?> RollOverAsync(
        DbContext context,
        Lease lease,
        string scope,
        IReadOnlyList<RecipientPlan> plans,
        Dictionary<string, NotificationRecipientRecord> rows,
        CancellationToken cancellationToken
    )
    {
        Dictionary<string, DigestSlot> slots = [];
        foreach (RecipientPlan plan in plans)
        {
            if (plan.Digest is { } slot)
            {
                slots[plan.Key] = slot;
            }
        }
        for (int period = 1; period < DigestPeriods; period++)
        {
            RecipientPlan[] waiting =
            [
                .. plans.Where(plan =>
                    plan.Rule is not null
                    && rows.TryGetValue(
                        plan.Key,
                        out NotificationRecipientRecord? row
                    )
                    && Unattached(row)
                ),
            ];
            if (waiting.Length == 0)
            {
                return rows;
            }
            NotificationTelemetry.DigestRollOvers.Add(waiting.Length);
            var next = new List<(RecipientPlan, DigestSlot)>();
            foreach (RecipientPlan plan in waiting)
            {
                slots[plan.Key] = plan.Rule!.Next(slots[plan.Key].Due);
                next.Add((plan, slots[plan.Key]));
            }
            Dictionary<string, Guid> digests = await EnsureDigestsAsync(
                context,
                scope,
                next,
                cancellationToken
            );
            if (
                !await InLeaseAsync(
                    context,
                    lease,
                    async () =>
                    {
                        foreach (
                            RecipientPlan plan in waiting.OrderBy(
                                plan => plan.Key,
                                StringComparer.Ordinal
                            )
                        )
                        {
                            if (
                                digests.TryGetValue(plan.Key, out Guid id)
                                && await AttachAsync(
                                    context,
                                    id,
                                    cancellationToken
                                )
                            )
                            {
                                await SetDigestAsync(
                                    context,
                                    rows[plan.Key],
                                    id,
                                    cancellationToken
                                );
                            }
                        }
                    },
                    cancellationToken
                )
            )
            {
                return null;
            }
        }
        NotificationRecipientRecord[] rest =
        [
            .. plans
                .Where(plan =>
                    rows.TryGetValue(
                        plan.Key,
                        out NotificationRecipientRecord? row
                    ) && Unattached(row)
                )
                .Select(plan => rows[plan.Key]),
        ];
        if (rest.Length == 0)
        {
            return rows;
        }
        Guid[] ids = [.. rest.Select(row => row.Id)];
        if (
            !await InLeaseAsync(
                context,
                lease,
                () =>
                    context
                        .Set<NotificationRecipientRecord>()
                        .Where(row =>
                            row.DigestId == null
                            && row.State == NotificationRecipientState.Pending
                        )
                        .Where(
                            EfNotificationInbox.In<
                                NotificationRecipientRecord,
                                Guid
                            >(row => row.Id, ids)
                        )
                        .ExecuteUpdateAsync(
                            update =>
                                update.SetProperty(
                                    row => row.Mode,
                                    NotificationRecipientMode.Immediate
                                ),
                            cancellationToken
                        ),
                cancellationToken
            )
        )
        {
            return null;
        }
        foreach (NotificationRecipientRecord row in rest)
        {
            row.Mode = NotificationRecipientMode.Immediate;
        }
        NotificationTelemetry.DigestRollOvers.Add(
            rest.Length,
            new KeyValuePair<string, object?>("result", "immediate")
        );
        return rows;
    }

    // Runs the work in a transaction that first renews the fan-out lease;
    // false, with nothing written, when the lease was lost.
    private async Task<bool> InLeaseAsync(
        DbContext context,
        Lease lease,
        Func<Task> work,
        CancellationToken cancellationToken
    ) =>
        await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                if (!await RenewAsync(context, lease, null, cancellationToken))
                {
                    await transaction.RollbackAsync(cancellationToken);
                    return false;
                }
                await work();
                await transaction.CommitAsync(cancellationToken);
                return true;
            });

    // The digest's Pending recipient rows with what the send needs of their
    // notification; a row whose notification is gone is not loaded and ends
    // Skipped.
    private static async Task<DigestItem[]> LoadDigestAsync(
        DbContext context,
        NotificationDigestRecord digest,
        CancellationToken cancellationToken
    )
    {
        Guid id = digest.Id;
        string key = digest.SubjectKey;
        IQueryable<NotificationReadRecord> reads =
            context.Set<NotificationReadRecord>();
        IQueryable<NotificationReadMarkRecord> marks =
            context.Set<NotificationReadMarkRecord>();
        return await (
            from recipient in context
                .Set<NotificationRecipientRecord>()
                .AsNoTracking()
            where
                recipient.DigestId == id
                && recipient.State == NotificationRecipientState.Pending
            join delivery in context
                .Set<NotificationDeliveryRecord>()
                .AsNoTracking()
                on recipient.DeliveryId equals delivery.Id
            join notification in context
                .Set<NotificationRecord>()
                .AsNoTracking()
                on delivery.NotificationId equals notification.Id
            select new DigestItem(
                recipient.Id,
                notification.Id,
                notification.Type,
                notification.AudienceKind,
                notification.AudienceKey,
                notification.CreatedUtcTicks,
                notification.ExpiresUtcTicks,
                reads.Any(read =>
                    read.SubjectKey == key
                    && read.NotificationId == notification.Id
                )
                    || marks.Any(mark =>
                        mark.SubjectKey == key
                        && mark.Scope == notification.Scope
                        && (
                            notification.CreatedUtcTicks
                                < mark.ReadBeforeUtcTicks
                            || notification.CreatedUtcTicks
                                == mark.ReadBeforeUtcTicks
                                && notification.Id <= mark.ReadBeforeId
                        )
                    )
            )
        ).ToArrayAsync(cancellationToken);
    }

    // The tasselli.notification-digest mail: at most DigestItems items,
    // newest first, with the count of the rest; never the parameters.
    private async Task<MailOutboxItem> DigestMailAsync(
        DbContext context,
        Guid digestId,
        string address,
        string? locale,
        DigestItem[] items,
        CancellationToken cancellationToken
    )
    {
        DigestItem[] shown = [.. items.Take(DigestItems)];
        Guid[] ids = [.. shown.Select(item => item.NotificationId)];
        ILookup<Guid, NotificationTextRecord> texts = (
            await context
                .Set<NotificationTextRecord>()
                .AsNoTracking()
                .Where(
                    EfNotificationInbox.In<NotificationTextRecord, Guid>(
                        row => row.NotificationId,
                        ids
                    )
                )
                .ToArrayAsync(cancellationToken)
        ).ToLookup(row => row.NotificationId);
        NotificationRecord[] notifications = await context
            .Set<NotificationRecord>()
            .AsNoTracking()
            .Where(
                EfNotificationInbox.In<NotificationRecord, Guid>(
                    row => row.Id,
                    ids
                )
            )
            .ToArrayAsync(cancellationToken);
        Dictionary<Guid, NotificationRecord> byId = notifications.ToDictionary(
            row => row.Id
        );
        var lines = new List<Dictionary<string, string?>>();
        foreach (DigestItem item in shown)
        {
            if (
                !byId.TryGetValue(
                    item.NotificationId,
                    out NotificationRecord? notification
                )
                || PickText(
                    texts[item.NotificationId]
                        .ToDictionary(
                            row => row.Locale,
                            StringComparer.Ordinal
                        ),
                    locale
                )
                    is not { } text
            )
            {
                continue;
            }
            lines.Add(
                new()
                {
                    ["Title"] = text.Title,
                    ["Text"] = text.Text,
                    ["Link"] = MailLink(notification.Link),
                    ["Tone"] = ToneName(notification.Tone),
                }
            );
        }
        JsonElement model = JsonSerializer.SerializeToElement(
            new
            {
                _options.ProductName,
                Count = items.Length,
                More = items.Length - shown.Length,
                Items = lines,
            }
        );
        return new MailOutboxItem(
            NotificationMailTemplates.AppId,
            NotificationMailTemplates.DigestKey,
            address,
            model
        )
        {
            Locale = _locales.Chain(locale)[0],
            DeduplicationKey = "td:" + digestId.ToString("N"),
        };
    }

    private async Task SkipDigestAsync(
        DbContext context,
        DigestLease lease,
        CancellationToken cancellationToken
    )
    {
        if (
            await FinishDigestAsync(
                context,
                lease,
                NotificationDigestState.Skipped,
                null,
                null,
                [],
                cancellationToken
            )
        )
        {
            NotificationTelemetry.DigestsSkipped.Add(1);
        }
    }

    // Ends the digest under its lease and, in the same transaction, marks
    // the sent recipient rows Done and every other Pending row of it
    // Skipped, so none stays Pending under a finished digest. The subject's
    // identity is cleared with the lease.
    private async Task<bool> FinishDigestAsync(
        DbContext context,
        DigestLease lease,
        NotificationDigestState state,
        string? error,
        Guid? mailItemId,
        IReadOnlyList<Guid> sent,
        CancellationToken cancellationToken
    )
    {
        bool finished = await context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                int ended = await context
                    .Set<NotificationDigestRecord>()
                    .Where(row =>
                        row.Id == lease.Id
                        && row.LeaseToken == lease.Token
                        && row.State == NotificationDigestState.Leased
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(row => row.State, state)
                                .SetProperty(row => row.LeaseToken, (Guid?)null)
                                .SetProperty(
                                    row => row.LeaseExpiresUtcTicks,
                                    (long?)null
                                )
                                .SetProperty(row => row.MailItemId, mailItemId)
                                .SetProperty(row => row.LastError, error)
                                .SetProperty(
                                    row => row.SubjectAuthority,
                                    (string?)null
                                )
                                .SetProperty(
                                    row => row.SubjectUserId,
                                    (Guid?)null
                                ),
                        cancellationToken
                    );
                if (ended != 1)
                {
                    await transaction.RollbackAsync(cancellationToken);
                    return false;
                }
                IQueryable<NotificationRecipientRecord> pending = context
                    .Set<NotificationRecipientRecord>()
                    .Where(row =>
                        row.DigestId == lease.Id
                        && row.State == NotificationRecipientState.Pending
                    );
                foreach (Guid[] chunk in sent.Chunk(StatementIds))
                {
                    await pending
                        .Where(
                            EfNotificationInbox.In<
                                NotificationRecipientRecord,
                                Guid
                            >(row => row.Id, chunk)
                        )
                        .ExecuteUpdateAsync(
                            update =>
                                update
                                    .SetProperty(
                                        row => row.State,
                                        NotificationRecipientState.Done
                                    )
                                    .SetProperty(
                                        row => row.MailItemId,
                                        mailItemId
                                    ),
                            cancellationToken
                        );
                }
                await pending.ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.State,
                            NotificationRecipientState.Skipped
                        ),
                    cancellationToken
                );
                await transaction.CommitAsync(cancellationToken);
                return true;
            });
        if (!finished)
        {
            NotificationTelemetry.LeasesLost.Add(1);
        }
        else if (state == NotificationDigestState.Failed)
        {
            NotificationTelemetry.DigestsFailed.Add(
                1,
                new KeyValuePair<string, object?>("error", error)
            );
            _logger.LogWarning(
                "A notification digest failed with {ErrorCode}.",
                error
            );
        }
        return finished;
    }

    internal sealed record DigestLease(Guid Id, Guid Token);

    // One Pending recipient row of a digest with its notification.
    private sealed record DigestItem(
        Guid RecipientId,
        Guid NotificationId,
        string Type,
        InboxAudienceKind AudienceKind,
        string AudienceKey,
        long CreatedUtcTicks,
        long ExpiresUtcTicks,
        bool Read
    );
}
