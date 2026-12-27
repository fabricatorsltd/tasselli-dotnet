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

    // Rows of one transaction A, so a fallback to one savepoint per row
    // stays below PostgreSQL's 64 cached subtransactions.
    internal const int DigestInserts = 50;

    private const string DigestSavepoint = "tasselli_digest";
    private const int StatementIds = 100;

    // Claims and sends up to DigestBatch due digests. A failed digest is
    // logged and its lease left to expire, so it is retried up to
    // MaxAttempts, and the batch goes on. Returns the digests claimed.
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
            // One candidate read serves the whole batch.
            var candidates = new DigestCandidates();
            while (claimed < DigestBatch)
            {
                DigestLease? lease = await ClaimDigestAsync(
                    context,
                    candidates,
                    cancellationToken
                );
                if (lease is null)
                {
                    break;
                }
                claimed++;
                try
                {
                    await SendDigestAsync(
                        scope.ServiceProvider,
                        context,
                        database.Index,
                        lease,
                        cancellationToken
                    );
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !cancellationToken.IsCancellationRequested
                    )
                {
                    context.ChangeTracker.Clear();
                    DigestError(database, error);
                }
            }
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            DigestError(database, error);
        }
        return claimed;
    }

    // One guarded statement from Pending (or Leased with an expired lease)
    // to Leased, adding one attempt, for a digest due now.
    internal Task<DigestLease?> ClaimDigestAsync(
        DbContext context,
        CancellationToken cancellationToken
    ) => ClaimDigestAsync(context, new DigestCandidates(), cancellationToken);

    // The candidates come from one read of the first call; a later call
    // takes the next one and a lost claim moves on to the one after it. A
    // read that came back short means nothing else is due, so the batch ends
    // without asking again.
    private async Task<DigestLease?> ClaimDigestAsync(
        DbContext context,
        DigestCandidates candidates,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        DbSet<NotificationDigestRecord> set =
            context.Set<NotificationDigestRecord>();
        if (candidates.Ids.Count == 0 && !candidates.Complete)
        {
            Guid[] read = await set.AsNoTracking()
                .Where(row =>
                    row.State == NotificationDigestState.Pending
                        && row.DueUtcTicks <= now
                    || row.State == NotificationDigestState.Leased
                        && row.LeaseExpiresUtcTicks <= now
                )
                .OrderBy(row => row.DueUtcTicks)
                .ThenBy(row => row.Id)
                .Select(row => row.Id)
                .Take(DigestBatch)
                .ToArrayAsync(cancellationToken);
            candidates.Complete = read.Length < DigestBatch;
            foreach (Guid id in read)
            {
                candidates.Ids.Enqueue(id);
            }
        }
        while (candidates.Ids.TryDequeue(out Guid id))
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
        short index,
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
        // A digest switched off since its items were attached, by the
        // subject or a one-click unsubscribe, is not sent.
        string key = digest.SubjectKey;
        string digestScope = digest.Scope;
        if (
            await context
                .Set<NotificationDigestSettingRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.SubjectKey == key
                    && row.Scope == digestScope
                    && !row.Enabled
                )
                .Select(row => row.Scope)
                .FirstOrDefaultAsync(cancellationToken) is
            { } off
        )
        {
            NotificationScopes.RequireOwn(off, digestScope);
            await SkipDigestAsync(context, lease, cancellationToken);
            return;
        }
        // Nor is an item whose type the subject has turned off since.
        var settings = NotificationScopes
            .AllOwn(
                await context
                    .Set<NotificationPreferenceRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        row.SubjectKey == key
                        && row.Scope == digestScope
                        && row.Channel == InboxChannel.Mail
                    )
                    .Select(row => new
                    {
                        row.Scope,
                        row.Type,
                        row.Setting,
                    })
                    .ToArrayAsync(cancellationToken),
                row => row.Scope,
                digestScope
            )
            .ToDictionary(row => row.Type, row => row.Setting);
        DigestItem[] items =
        [
            .. (await LoadDigestAsync(context, digest, cancellationToken))
                .Where(item =>
                    !item.Read
                    && item.ExpiresUtcTicks > now
                    && _registry.Find(item.Type) is { Mandatory: false } type
                    && type.Allows(InboxChannel.Mail)
                    && settings.GetValueOrDefault(
                        item.Type,
                        type.Default(InboxChannel.Mail)
                    ) != InboxSetting.Off
                )
                .OrderByDescending(item => item.CreatedUtcTicks)
                .ThenByDescending(item => item.NotificationId),
        ];
        if (items.Length > 0)
        {
            IReadOnlySet<int> visible = await services
                .GetRequiredService<IInboxAccess>()
                .VisibleDigestItemsAsync(
                    subject!,
                    digest.Scope,
                    [
                        .. items.Select(item => new InboxDigestItem(
                            item.AudienceKind == InboxAudienceKind.Subject
                                ? InboxAudience.ForSubject(subject!)
                                : InboxAudience.ForGroup(item.AudienceKey),
                            new DateTimeOffset(
                                item.CreatedUtcTicks,
                                TimeSpan.Zero
                            ),
                            item.Type,
                            item.PublisherApp,
                            item.SourceKey,
                            item.Link
                        )),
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
        (MailOutboxItem mail, Guid[] sent) = await DigestMailAsync(
            context,
            digest.Id,
            address,
            recipient.Locale,
            items,
            cancellationToken
        );
        // The one-click unsubscribe of the scope's digest (NT 9.6).
        Dictionary<string, Guid> target = await EnsureTargetsAsync(
            context,
            digest.Scope,
            NotificationUnsubscribeKind.Digest,
            "",
            [digest.SubjectKey],
            cancellationToken
        );
        mail = mail with
        {
            ListUnsubscribe = ListUnsubscribe(index, target[digest.SubjectKey]),
            Subject = subject,
        };
        // The ports may have outlasted the lease: renew it under its token,
        // so a digest another node took over is not mailed from here too.
        if (!await RenewDigestAsync(context, lease, cancellationToken))
        {
            NotificationTelemetry.LeasesLost.Add(1);
            return;
        }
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
                sent,
                cancellationToken
            )
        )
        {
            NotificationTelemetry.DigestsSent.Add(1);
        }
    }

    // Transaction A of a fan-out page: the digest row of each (subject,
    // period), inserted when missing, in transactions of at most
    // DigestInserts rows. Rows go in ascending (subject key, period key)
    // order, so two fan-outs wait on each other's keys in the same order. The
    // missing rows of a transaction are inserted together under one
    // savepoint; when a concurrent fan-out inserted one of them first, the
    // batch is rolled back to it (PostgreSQL aborts the whole transaction
    // otherwise) and the rows are inserted one by one, each under its own
    // savepoint, reading the committed row on a conflict. Returns the digest
    // id per subject key.
    internal async Task<Dictionary<string, Guid>> EnsureDigestsAsync(
        DbContext context,
        string scope,
        IReadOnlyList<(RecipientPlan Plan, DigestSlot Slot)> wanted,
        CancellationToken cancellationToken
    )
    {
        var ids = new Dictionary<string, Guid>(StringComparer.Ordinal);
        (RecipientPlan Plan, DigestSlot Slot)[] sorted =
        [
            .. wanted
                .OrderBy(item => item.Plan.Key, StringComparer.Ordinal)
                .ThenBy(item => item.Slot.PeriodKey, StringComparer.Ordinal),
        ];
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        foreach (
            (RecipientPlan Plan, DigestSlot Slot)[] chunk in sorted.Chunk(
                DigestInserts
            )
        )
        {
            Dictionary<string, Guid> written = await strategy.ExecuteAsync(
                async () =>
                {
                    context.ChangeTracker.Clear();
                    return await EnsureDigestsOnceAsync(
                        context,
                        scope,
                        chunk,
                        cancellationToken
                    );
                }
            );
            foreach ((string key, Guid id) in written)
            {
                ids[key] = id;
            }
        }
        return ids;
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
        // Only the savepoints below: EF would add one per SaveChanges.
        bool automatic = context.Database.AutoSavepointsEnabled;
        context.Database.AutoSavepointsEnabled = false;
        try
        {
            return await EnsureDigestsInAsync(
                context,
                scope,
                wanted,
                cancellationToken
            );
        }
        finally
        {
            context.Database.AutoSavepointsEnabled = automatic;
        }
    }

    private async Task<Dictionary<string, Guid>> EnsureDigestsInAsync(
        DbContext context,
        string scope,
        IReadOnlyList<(RecipientPlan Plan, DigestSlot Slot)> sorted,
        CancellationToken cancellationToken
    )
    {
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
                    row.Scope,
                })
                .ToArrayAsync(cancellationToken)
        ).Where(row => NotificationScopes.Same(row.Scope, scope)).ToDictionary(row => (row.SubjectKey, row.PeriodKey), row => row.Id);
        NotificationDigestRecord[] missing =
        [
            .. sorted
                .Where(item =>
                    !found.ContainsKey((item.Plan.Key, item.Slot.PeriodKey))
                )
                .DistinctBy(item => (item.Plan.Key, item.Slot.PeriodKey))
                .Select(item => NewDigest(scope, item.Plan, item.Slot)),
        ];
        // EF orders the rows of one table by key within a batch: ids that
        // ascend with the subject key keep the inserts in that order.
        Guid[] ordered = [.. missing.Select(row => row.Id).Order()];
        for (int index = 0; index < missing.Length; index++)
        {
            missing[index].Id = ordered[index];
        }
        if (missing.Length > 0)
        {
            await transaction.CreateSavepointAsync(
                DigestSavepoint,
                cancellationToken
            );
            context.AddRange(missing);
            bool inserted;
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                inserted = true;
            }
            catch (DbUpdateException conflict)
            {
                await RollbackToSavepointAsync(
                    transaction,
                    conflict,
                    cancellationToken
                );
                inserted = false;
            }
            finally
            {
                context.ChangeTracker.Clear();
            }
            foreach (NotificationDigestRecord row in missing)
            {
                found[(row.SubjectKey, row.PeriodKey)] = inserted
                    ? row.Id
                    : await InsertDigestAsync(
                        context,
                        transaction,
                        row,
                        cancellationToken
                    );
            }
        }
        var ids = new Dictionary<string, Guid>(StringComparer.Ordinal);
        foreach ((RecipientPlan plan, DigestSlot slot) in sorted)
        {
            ids[plan.Key] = found[(plan.Key, slot.PeriodKey)];
        }
        await transaction.CommitAsync(cancellationToken);
        context.ChangeTracker.Clear();
        return ids;
    }

    // One row under its own savepoint; on a conflict the row a concurrent
    // fan-out committed is read instead.
    private static async Task<Guid> InsertDigestAsync(
        DbContext context,
        IDbContextTransaction transaction,
        NotificationDigestRecord row,
        CancellationToken cancellationToken
    )
    {
        await transaction.CreateSavepointAsync(
            DigestSavepoint,
            cancellationToken
        );
        context.Add(row);
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return row.Id;
        }
        catch (DbUpdateException inserted)
        {
            await RollbackToSavepointAsync(
                transaction,
                inserted,
                cancellationToken
            );
            string key = row.SubjectKey;
            string scope = row.Scope;
            string period = row.PeriodKey;
            var existing = await context
                .Set<NotificationDigestRecord>()
                .AsNoTracking()
                .Where(item =>
                    item.SubjectKey == key
                    && item.Scope == scope
                    && item.PeriodKey == period
                )
                .Select(item => new { item.Id, item.Scope })
                .FirstOrDefaultAsync(cancellationToken);
            if (
                existing is null
                || !NotificationScopes.Same(existing.Scope, scope)
            )
            {
                ExceptionDispatchInfo.Throw(inserted);
            }
            return existing.Id;
        }
        finally
        {
            context.Entry(row).State = EntityState.Detached;
        }
    }

    // When the transaction itself is gone, for example a deadlock victim or
    // SQL Server with XACT_ABORT ON, the rollback throws; the insert error is
    // rethrown instead, so a retrying execution strategy still sees it and
    // the fan-out is retried after its lease.
    private static async Task RollbackToSavepointAsync(
        IDbContextTransaction transaction,
        DbUpdateException inserted,
        CancellationToken cancellationToken
    )
    {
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
    }

    private NotificationDigestRecord NewDigest(
        string scope,
        RecipientPlan plan,
        DigestSlot slot
    ) =>
        new()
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

    private void DigestError(TenantDatabase database, Exception error)
    {
        NotificationTelemetry.DigestErrors.Add(
            1,
            new KeyValuePair<string, object?>("error", error.GetType().Name)
        );
        _logger.LogError(
            "A notification digest of database {Index} failed with {ErrorType}; it is retried after its lease.",
            database.Index,
            error.GetType().Name
        );
    }

    // Extends the digest's lease while its token still holds it.
    private async Task<bool> RenewDigestAsync(
        DbContext context,
        DigestLease lease,
        CancellationToken cancellationToken
    )
    {
        long until = Now() + _options.Lease.Ticks;
        return await context
                .Set<NotificationDigestRecord>()
                .Where(row =>
                    row.Id == lease.Id
                    && row.LeaseToken == lease.Token
                    && row.State == NotificationDigestState.Leased
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            until
                        ),
                    cancellationToken
                ) == 1;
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
                notification.PublisherApp,
                notification.SourceKey,
                notification.AudienceKind,
                notification.AudienceKey,
                notification.CreatedUtcTicks,
                notification.ExpiresUtcTicks,
                notification.Link,
                notification.Tone,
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
    // newest first, with the count of the rest; never the parameters. An
    // item without a stored text is left out of the mail and of Count and
    // More. Returns the mail and the recipient rows it carries.
    private async Task<(MailOutboxItem Mail, Guid[] Sent)> DigestMailAsync(
        DbContext context,
        Guid digestId,
        string address,
        string? locale,
        DigestItem[] items,
        CancellationToken cancellationToken
    )
    {
        var lines = new List<Dictionary<string, string?>>();
        var sent = new List<Guid>();
        int read = 0;
        while (lines.Count < DigestItems && read < items.Length)
        {
            DigestItem[] chunk =
            [
                .. items.Skip(read).Take(DigestItems - lines.Count),
            ];
            read += chunk.Length;
            Guid[] ids = [.. chunk.Select(item => item.NotificationId)];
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
            foreach (DigestItem item in chunk)
            {
                if (
                    PickText(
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
                        ["Link"] = MailLink(item.Link),
                        ["Tone"] = ToneName(item.Tone),
                    }
                );
                sent.Add(item.RecipientId);
            }
        }
        int more = items.Length - read;
        sent.AddRange(items.Skip(read).Select(item => item.RecipientId));
        JsonElement model = JsonSerializer.SerializeToElement(
            new
            {
                _options.ProductName,
                Count = lines.Count + more,
                More = more,
                Items = lines,
            }
        );
        return (
            new MailOutboxItem(
                NotificationMailTemplates.AppId,
                NotificationMailTemplates.DigestKey,
                address,
                model
            )
            {
                Locale = _locales.Chain(locale)[0],
                DeduplicationKey = "td:" + digestId.ToString("N"),
                // A digest has many origins, so its mail keeps none.
                Origin = new MailTraceOrigin(null),
            },
            [.. sent]
        );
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
        // The rows are read before the transaction and then changed by key
        // only. A statement filtered on DigestId inside it would scan on SQL
        // Server and wait on the rows a fan-out's transaction B is inserting
        // while holding this digest's lock, and B attaching to this digest
        // waits on that lock: a deadlock. After the claim no row can attach,
        // so this read is complete.
        Guid[] pending = await context
            .Set<NotificationRecipientRecord>()
            .AsNoTracking()
            .Where(row =>
                row.DigestId == lease.Id
                && row.State == NotificationRecipientState.Pending
            )
            .Select(row => row.Id)
            .ToArrayAsync(cancellationToken);
        var done = new HashSet<Guid>(sent);
        Guid[] skipped = [.. pending.Where(id => !done.Contains(id))];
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
                foreach (Guid[] chunk in sent.Chunk(StatementIds))
                {
                    await Recipients(context, chunk)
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
                foreach (Guid[] chunk in skipped.Chunk(StatementIds))
                {
                    await Recipients(context, chunk)
                        .ExecuteUpdateAsync(
                            update =>
                                update.SetProperty(
                                    row => row.State,
                                    NotificationRecipientState.Skipped
                                ),
                            cancellationToken
                        );
                }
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

    // Pending recipient rows by primary key.
    private static IQueryable<NotificationRecipientRecord> Recipients(
        DbContext context,
        Guid[] ids
    ) =>
        context
            .Set<NotificationRecipientRecord>()
            .Where(row => row.State == NotificationRecipientState.Pending)
            .Where(
                EfNotificationInbox.In<NotificationRecipientRecord, Guid>(
                    row => row.Id,
                    ids
                )
            );

    internal sealed record DigestLease(Guid Id, Guid Token);

    private sealed class DigestCandidates
    {
        public Queue<Guid> Ids { get; } = new();

        public bool Complete { get; set; }
    }

    // One Pending recipient row of a digest with its notification.
    private sealed record DigestItem(
        Guid RecipientId,
        Guid NotificationId,
        string Type,
        string PublisherApp,
        string SourceKey,
        InboxAudienceKind AudienceKind,
        string AudienceKey,
        long CreatedUtcTicks,
        long ExpiresUtcTicks,
        string? Link,
        InboxTone Tone,
        bool Read
    );
}
