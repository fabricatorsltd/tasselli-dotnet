using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Auditing;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The test message, the challenge, the delivery log, redelivery and recovery.
internal sealed partial class EfWebhookSubscriptions
{
    internal const int RecoveryCap = 10_000;
    private const int RecoveryBatchSize = 500;
    private const int RecoveryAttempts = 3;

    // A subscription takes one ping per interval, a test or a challenge, so a
    // tenant cannot keep a slow endpoint busy with them.
    private static readonly TimeSpan TestInterval = TimeSpan.FromMinutes(1);

    // Test seams: the rows per recovery transaction, a hook after the read
    // of a batch's existing deliveries and one after each commit.
    internal int RecoveryBatch { get; set; } = RecoveryBatchSize;

    internal Func<Task>? RecoveryBatchRead { get; set; }

    internal Func<Task>? RecoveryBatchCommitted { get; set; }

    public Task<Guid> SendTestAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    ) => SendPingAsync(scope, id, challenge: false, cancellationToken);

    public Task<Guid> SendChallengeAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    ) => SendPingAsync(scope, id, challenge: true, cancellationToken);

    public async Task<WebhookDeliveryPage> ListDeliveriesAsync(
        string scope,
        Guid id,
        WebhookDeliveryFilter filter,
        string? after,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(filter);
        if (
            filter.Limit is < 1 or > 100
            || filter.State is { } state && !Enum.IsDefined(state)
            || filter.Type is { } type && !WebhookKeys.IsType(type)
        )
        {
            throw new WebhookException(WebhookErrors.Invalid);
        }
        (long ticks, Guid last)? cursor = ParseCursor(after);
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            long? paused = (
                await FindAsync(context, scope, id, cancellationToken)
            ).PausedUntilUtcTicks;
            IQueryable<WebhookDeliveryRecord> rows = context
                .Set<WebhookDeliveryRecord>()
                .AsNoTracking()
                .Where(row => row.SubscriptionId == id && row.Scope == scope);
            if (filter.State is { } wanted)
            {
                rows = rows.Where(row => row.State == wanted);
            }
            if (filter.Type is { } kind)
            {
                rows = rows.Where(row =>
                    context
                        .Set<WebhookMessageRecord>()
                        .Any(message =>
                            message.Id == row.MessageId
                            && message.Scope == scope
                            && message.Type == kind
                        )
                );
            }
            if (cursor is { } position)
            {
                long ticks = position.ticks;
                Guid from = position.last;
                rows = rows.Where(row =>
                    row.CreatedUtcTicks < ticks
                    || row.CreatedUtcTicks == ticks
                        && row.Id.CompareTo(from) < 0
                );
            }
            var page = await rows.OrderByDescending(row => row.CreatedUtcTicks)
                .ThenByDescending(row => row.Id)
                .Take(filter.Limit + 1)
                .Select(row => new
                {
                    Row = row,
                    Type = context
                        .Set<WebhookMessageRecord>()
                        .Where(message =>
                            message.Id == row.MessageId
                            && message.Scope == scope
                        )
                        .Select(message => message.Type)
                        .FirstOrDefault(),
                })
                .ToArrayAsync(cancellationToken);
            bool more = page.Length > filter.Limit;
            var items = page.Take(filter.Limit).ToArray();
            return new WebhookDeliveryPage(
                [
                    .. items.Select(item =>
                        Summary(item.Row, item.Type ?? "", paused)
                    ),
                ],
                more && items.Length > 0 ? FormatCursor(items[^1].Row) : null
            );
        }
    }

    public async Task<WebhookDeliveryDetail?> GetDeliveryAsync(
        string scope,
        Guid deliveryId,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, TenantDatabase database) = await OpenAsync(
            scope,
            cancellationToken
        );
        await using (context)
        {
            WebhookDeliveryRecord? row = await context
                .Set<WebhookDeliveryRecord>()
                .AsNoTracking()
                .FirstOrDefaultAsync(
                    item => item.Id == deliveryId && item.Scope == scope,
                    cancellationToken
                );
            if (row is null || !WebhookScopes.Same(row.Scope, scope))
            {
                return null;
            }
            string type = await context
                .Set<WebhookMessageRecord>()
                .AsNoTracking()
                .Where(message =>
                    message.Id == row.MessageId && message.Scope == scope
                )
                .Select(message => message.Type)
                .FirstOrDefaultAsync(cancellationToken)
                ?? "";
            long? paused = await context
                .Set<WebhookSubscriptionRecord>()
                .AsNoTracking()
                .Where(item =>
                    item.Id == row.SubscriptionId && item.Scope == scope
                )
                .Select(item => item.PausedUntilUtcTicks)
                .FirstOrDefaultAsync(cancellationToken);
            WebhookAttemptRecord[] attempts = await context
                .Set<WebhookAttemptRecord>()
                .AsNoTracking()
                .Where(item =>
                    item.DeliveryId == deliveryId && item.Scope == scope
                )
                .OrderBy(item => item.Number)
                .ToArrayAsync(cancellationToken);
            return new WebhookDeliveryDetail(
                Summary(row, type, paused),
                [
                    .. attempts.Select(item => new WebhookAttemptInfo(
                        item.Number,
                        new DateTimeOffset(item.AtUtcTicks, TimeSpan.Zero),
                        item.Class,
                        item.Status,
                        item.DurationMilliseconds,
                        Excerpt(item, database.Index)
                    )),
                ]
            );
        }
    }

    public async Task RedeliverAsync(
        string scope,
        Guid deliveryId,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            WebhookDeliveryRecord row = await context
                .Set<WebhookDeliveryRecord>()
                .AsNoTracking()
                .FirstOrDefaultAsync(
                    item => item.Id == deliveryId && item.Scope == scope,
                    cancellationToken
                )
                ?? throw new WebhookException(WebhookErrors.NotFound);
            if (!WebhookScopes.Same(row.Scope, scope))
            {
                throw new WebhookException(WebhookErrors.NotFound);
            }
            long now = Now();
            long cutoff = now - runtime.Options.Retention.Ticks;
            var message = await context
                .Set<WebhookMessageRecord>()
                .AsNoTracking()
                .Where(item => item.Id == row.MessageId && item.Scope == scope)
                .Select(item => new { item.CreatedUtcTicks, item.Type })
                .FirstOrDefaultAsync(cancellationToken);
            long? created = message?.CreatedUtcTicks;
            WebhookSubscriptionRecord? subscription = await context
                .Set<WebhookSubscriptionRecord>()
                .AsNoTracking()
                .FirstOrDefaultAsync(
                    item =>
                        item.Id == row.SubscriptionId && item.Scope == scope,
                    cancellationToken
                );
            if (
                row.Ping
                || row.State
                    is WebhookDeliveryState.Pending
                        or WebhookDeliveryState.Leased
                || created is null
                || created < cutoff
                || subscription is null
                || subscription.State != WebhookSubscriptionState.Enabled
                || created < subscription.UrlChangedUtcTicks
                // The type as recovery sees it: still selected by the
                // subscription and still visible to the scope.
                || !(
                    subscription.AllTypes
                    || TypesOf(subscription).Contains(message!.Type)
                )
                || !(await TypesCoreAsync(scope, cancellationToken)).Any(type =>
                    type.Key == message!.Type
                )
            )
            {
                throw new WebhookException(WebhookErrors.NotRedeliverable);
            }
            await WebhookStrategy.RunAsync(context, async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                int changed = await ResetAsync(
                    context,
                    row.Id,
                    scope,
                    now,
                    false,
                    null,
                    failedOnly: false,
                    cancellationToken
                );
                if (changed != 1)
                {
                    throw new WebhookException(WebhookErrors.NotRedeliverable);
                }
                await WebhookAudit.AppendAsync(
                    runtime.Ports,
                    context,
                    "webhooks.redelivered",
                    row.SubscriptionId.ToString("D"),
                    AuditAction.Annotated,
                    [],
                    system: false,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
            });
        }
    }

    public async Task<WebhookRecovery> RecoverAsync(
        string scope,
        Guid id,
        DateTimeOffset since,
        bool acrossUrlChange,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, _) = await OpenAsync(scope, cancellationToken);
        await using (context)
        {
            WebhookSubscriptionRecord subscription = await FindAsync(
                context,
                scope,
                id,
                cancellationToken
            );
            if (subscription.State != WebhookSubscriptionState.Enabled)
            {
                throw new WebhookException(WebhookErrors.Conflict);
            }
            long now = Now();
            long from = Math.Max(
                Math.Max(since.UtcTicks, subscription.CreatedUtcTicks),
                Math.Max(
                    now - runtime.Options.Retention.Ticks,
                    acrossUrlChange ? 0 : subscription.UrlChangedUtcTicks
                )
            );
            // The types the subscription selects and the scope may see.
            var wanted = new List<string>();
            foreach (
                WebhookTypeInfo declared in await TypesCoreAsync(
                    scope,
                    cancellationToken
                )
            )
            {
                if (
                    subscription.AllTypes
                    || TypesOf(subscription).Contains(declared.Key)
                )
                {
                    wanted.Add(declared.Key);
                }
            }
            string[] types = [.. wanted];
            IQueryable<WebhookMessageRecord> inRange = context
                .Set<WebhookMessageRecord>()
                .AsNoTracking()
                .Where(message =>
                    message.Scope == scope
                    && message.State == WebhookMessageState.FannedOut
                    && message.CreatedUtcTicks >= from
                    && types.Contains(message.Type)
                );
            // A message with a delivery that is Delivered, Pending or Leased
            // is left as it is; the cap counts the others, so a second call
            // goes on where the first stopped.
            IQueryable<WebhookMessageRecord> left = inRange.Where(message =>
                context
                    .Set<WebhookDeliveryRecord>()
                    .Any(delivery =>
                        delivery.MessageId == message.Id
                        && delivery.SubscriptionId == id
                        && delivery.State != WebhookDeliveryState.Failed
                    )
            );
            int skipped = await left.CountAsync(cancellationToken);
            IQueryable<WebhookMessageRecord> missing = inRange
                .Where(message =>
                    !context
                        .Set<WebhookDeliveryRecord>()
                        .Any(delivery =>
                            delivery.MessageId == message.Id
                            && delivery.SubscriptionId == id
                            && delivery.State != WebhookDeliveryState.Failed
                        )
                )
                .OrderBy(message => message.CreatedUtcTicks)
                .ThenBy(message => message.Id);
            // One page, and another one only for the rows of another scope
            // that the database compares as equal.
            var found = new List<string>();
            int seen = 0;
            while (true)
            {
                int wantedRows = RecoveryCap + 1 - found.Count;
                var page = await missing
                    .Skip(seen)
                    .Take(wantedRows)
                    .Select(message => new { message.Id, message.Scope })
                    .ToArrayAsync(cancellationToken);
                found.AddRange(
                    page.Where(message =>
                            WebhookScopes.Same(message.Scope, scope)
                        )
                        .Select(message => message.Id)
                );
                seen += page.Length;
                if (page.Length < wantedRows || found.Count > RecoveryCap)
                {
                    break;
                }
            }
            bool more = found.Count > RecoveryCap;
            string[] chosen = [.. found.Take(RecoveryCap)];
            long? accepted = acrossUrlChange
                ? subscription.UrlChangedUtcTicks
                : null;
            int inserted = 0;
            int reset = 0;
            int size = RecoveryBatch;
            int offset = 0;
            // Each batch commits with its own audit entry, so a recovery of
            // thousands of rows never holds its locks for the whole call; a
            // call that stops half way is finished by the next one. A call
            // with nothing to do still records one entry.
            do
            {
                string[] batch = [.. chosen.Skip(offset).Take(size)];
                (int added, int again, int kept) = await RecoverBatchAsync(
                    context,
                    scope,
                    id,
                    batch,
                    now,
                    acrossUrlChange,
                    accepted,
                    cancellationToken
                );
                inserted += added;
                reset += again;
                skipped += kept;
                offset += size;
                if (RecoveryBatchCommitted is { } committed)
                {
                    await committed();
                }
            } while (offset < chosen.Length);
            return new WebhookRecovery(inserted, reset, skipped, more);
        }
    }

    // A message of a reserved type and its delivery, attempted once whatever
    // the subscription's state.
    private async Task<Guid> SendPingAsync(
        string scope,
        Guid id,
        bool challenge,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, TenantDatabase database) = await OpenAsync(
            scope,
            cancellationToken
        );
        await using (context)
        {
            await FindAsync(context, scope, id, cancellationToken);
            return await WebhookStrategy.RunAsync(context, async () =>
            {
                context.ChangeTracker.Clear();
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                // The subscription row serializes concurrent calls, so only one
                // of them sees no pending ping.
                if (runtime.Options.VerifyEndpoints)
                {
                    StoredState stored = await LockStateAsync(
                        context,
                        scope,
                        id,
                        cancellationToken
                    );
                    if (challenge && stored.Verified)
                    {
                        throw new WebhookException(WebhookErrors.Conflict);
                    }
                    // Nothing but a challenge reaches an endpoint that never
                    // proved it wants the messages.
                    if (
                        !challenge
                        && !stored.Verified
                        && stored.State != WebhookSubscriptionState.Enabled
                    )
                    {
                        throw new WebhookException(WebhookErrors.NotVerified);
                    }
                }
                else
                {
                    await LockAsync(context, scope, id, cancellationToken);
                    if (challenge)
                    {
                        throw new WebhookException(WebhookErrors.Conflict);
                    }
                }
                DateTimeOffset moment = runtime.Clock.GetUtcNow();
                long now = moment.UtcTicks;
                long recent = now - TestInterval.Ticks;
                bool pending = await context
                    .Set<WebhookDeliveryRecord>()
                    .AnyAsync(
                        row =>
                            row.SubscriptionId == id
                            && row.Scope == scope
                            && row.Ping
                            && (
                                row.State == WebhookDeliveryState.Pending
                                || row.State == WebhookDeliveryState.Leased
                                || row.CreatedUtcTicks > recent
                            ),
                        cancellationToken
                    );
                if (pending)
                {
                    throw new WebhookException(WebhookErrors.TestPending);
                }
                string messageId = "msg_" + Guid.NewGuid().ToString("N");
                string type = challenge
                    ? WebhookKeys.ChallengeType
                    : WebhookKeys.PingType;
                var buffer = new ArrayBufferWriter<byte>(256);
                using (var writer = new Utf8JsonWriter(buffer))
                {
                    writer.WriteStartObject();
                    writer.WriteString("type", type);
                    writer.WriteString(
                        "timestamp",
                        moment.UtcDateTime.ToString(
                            "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                            CultureInfo.InvariantCulture
                        )
                    );
                    writer.WriteStartObject("data");
                    if (challenge)
                    {
                        WebhookChallenge.Write(
                            writer,
                            WebhookChallenge.Create()
                        );
                    }
                    else
                    {
                        writer.WriteString("subscriptionId", id.ToString("D"));
                    }
                    writer.WriteEndObject();
                    writer.WriteEndObject();
                }
                WebhookMessageRecord.Add(
                    context,
                    new()
                    {
                        Id = messageId,
                        Scope = scope,
                        Type = type,
                        SourceKey =
                            WebhookKeys.ReservedSourcePrefix
                            + (challenge ? "challenge:" : "ping:")
                            + Guid.NewGuid().ToString("N"),
                        CreatedUtcTicks = now,
                        State = WebhookMessageState.FannedOut,
                        Sealed = runtime.Payloads.Protect(
                            WebhookProtection.Message(
                                runtime.Options.ProtectionAuthority,
                                database.Index,
                                messageId,
                                scope
                            ),
                            buffer.WrittenSpan,
                            WebhookProtection.MaximumPayload(runtime.Options)
                        ),
                    }
                );
                var deliveryId = Guid.NewGuid();
                context
                    .Set<WebhookDeliveryRecord>()
                    .Add(
                        new()
                        {
                            Id = deliveryId,
                            MessageId = messageId,
                            SubscriptionId = id,
                            Scope = scope,
                            State = WebhookDeliveryState.Pending,
                            CreatedUtcTicks = now,
                            DueUtcTicks = now,
                            AgeFromUtcTicks = now,
                            Ping = true,
                        }
                    );
                await WebhookAudit.AppendAsync(
                    runtime.Ports,
                    context,
                    challenge
                        ? "webhooks.challenge-sent"
                        : "webhooks.test-sent",
                    id.ToString("D"),
                    AuditAction.Annotated,
                    [],
                    system: false,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return deliveryId;
            });
        }
    }

    // One batch in one transaction, the subscription row locked first. A
    // concurrent recovery that inserted one of the rows first fails the save
    // on the unique (message, subscription), and a lock conflict or deadlock
    // fails the lock or a reset: the batch is rolled back and run again, up
    // to RecoveryAttempts times, and finds that row as one to leave.
    private async Task<(
        int Inserted,
        int Reset,
        int Skipped
    )> RecoverBatchAsync(
        DbContext context,
        string scope,
        Guid id,
        string[] batch,
        long now,
        bool acrossUrlChange,
        long? accepted,
        CancellationToken cancellationToken
    )
    {
        for (int attempt = 1; ; attempt++)
        {
            // Each attempt runs in the execution strategy on its own, so a
            // retrying strategy runs the attempt again, never the loop.
            (int, int, int)? done = await WebhookStrategy.RunAsync(
                context,
                async () =>
                {
                    context.ChangeTracker.Clear();
                    WebhookDeliveryRecord[] existing =
                        batch.Length == 0
                            ? []
                            : await context
                                .Set<WebhookDeliveryRecord>()
                                .AsNoTracking()
                                .Where(row =>
                                    row.SubscriptionId == id
                                    && batch.Contains(row.MessageId)
                                )
                                .ToArrayAsync(cancellationToken);
                    if (RecoveryBatchRead is { } read)
                    {
                        await read();
                    }
                    await using IDbContextTransaction transaction =
                        await context.Database.BeginTransactionAsync(
                            cancellationToken
                        );
                    try
                    {
                        await LockAsync(context, scope, id, cancellationToken);
                        int inserted = 0;
                        int reset = 0;
                        int skipped = 0;
                        foreach (string messageId in batch)
                        {
                            WebhookDeliveryRecord? row =
                                existing.FirstOrDefault(item =>
                                    item.MessageId == messageId
                                );
                            if (row is null)
                            {
                                context
                                    .Set<WebhookDeliveryRecord>()
                                    .Add(
                                        new()
                                        {
                                            Id = Guid.NewGuid(),
                                            MessageId = messageId,
                                            SubscriptionId = id,
                                            Scope = scope,
                                            State =
                                                WebhookDeliveryState.Pending,
                                            CreatedUtcTicks = now,
                                            DueUtcTicks = now,
                                            AgeFromUtcTicks = now,
                                            UrlAcceptedUtcTicks = accepted,
                                        }
                                    );
                                inserted++;
                            }
                            else if (
                                row.State == WebhookDeliveryState.Failed
                                && await ResetAsync(
                                    context,
                                    row.Id,
                                    scope,
                                    now,
                                    acrossUrlChange,
                                    accepted,
                                    failedOnly: true,
                                    cancellationToken
                                ) == 1
                            )
                            {
                                reset++;
                            }
                            else
                            {
                                skipped++;
                            }
                        }
                        await WebhookAudit.AppendAsync(
                            runtime.Ports,
                            context,
                            acrossUrlChange
                                ? "webhooks.recovered-across-url-change"
                                : "webhooks.recovered",
                            id.ToString("D"),
                            AuditAction.Annotated,
                            [
                                WebhookAudit.Change("inserted", null, inserted),
                                WebhookAudit.Change("reset", null, reset),
                            ],
                            system: false,
                            cancellationToken
                        );
                        await context.SaveChangesAsync(cancellationToken);
                        await transaction.CommitAsync(cancellationToken);
                        return ((int, int, int)?)(inserted, reset, skipped);
                    }
                    catch (Exception error)
                        when (WebhookWorker.IsStoreFailure(error)
                            && attempt < RecoveryAttempts
                        )
                    {
                        // A deadlock victim's transaction is already rolled back by
                        // SQL Server; its rollback here may throw.
                        try
                        {
                            await transaction.RollbackAsync(
                                CancellationToken.None
                            );
                        }
                        catch (InvalidOperationException) { }
                        context.ChangeTracker.Clear();
                        return null;
                    }
                }
            );
            if (done is { } result)
            {
                return result;
            }
        }
    }

    // A Failed delivery, or with failedOnly false a Delivered one, waits
    // again, due now, with a new age. The state is checked in the update, so
    // recovery never sends again a row a send completed after its read.
    private static Task<int> ResetAsync(
        DbContext context,
        Guid id,
        string scope,
        long now,
        bool setAccepted,
        long? accepted,
        bool failedOnly,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<WebhookDeliveryRecord>()
            .Where(row =>
                row.Id == id
                && row.Scope == scope
                && (
                    row.State == WebhookDeliveryState.Failed
                    || !failedOnly
                        && row.State == WebhookDeliveryState.Delivered
                )
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            row => row.State,
                            WebhookDeliveryState.Pending
                        )
                        .SetProperty(
                            row => row.EndReason,
                            (WebhookDeliveryEndReason?)null
                        )
                        .SetProperty(row => row.CompletedUtcTicks, (long?)null)
                        .SetProperty(row => row.DueUtcTicks, now)
                        .SetProperty(row => row.AgeFromUtcTicks, now)
                        .SetProperty(
                            row => row.UrlAcceptedUtcTicks,
                            row =>
                                setAccepted ? accepted : row.UrlAcceptedUtcTicks
                        )
                        .SetProperty(row => row.LeaseToken, (Guid?)null)
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)null
                        ),
                cancellationToken
            );

    // The next attempt waits for the pause of the subscription, which its own
    // row does not carry.
    private static WebhookDeliverySummary Summary(
        WebhookDeliveryRecord row,
        string type,
        long? paused
    ) =>
        new(
            row.Id,
            row.MessageId,
            type,
            row.State,
            row.EndReason,
            row.Attempts,
            new DateTimeOffset(row.CreatedUtcTicks, TimeSpan.Zero),
            row.State == WebhookDeliveryState.Pending
                ? new DateTimeOffset(
                    Math.Max(row.DueUtcTicks, paused ?? 0),
                    TimeSpan.Zero
                )
                : null,
            row.LastClass,
            row.LastStatus,
            row.CompletedUtcTicks is { } done
                ? new DateTimeOffset(done, TimeSpan.Zero)
                : null
        );

    private string? Excerpt(WebhookAttemptRecord attempt, short database)
    {
        if (attempt.SealedExcerpt is not { } sealedText)
        {
            return null;
        }
        try
        {
            return Encoding.UTF8.GetString(
                runtime.Payloads.Unprotect(
                    WebhookProtection.Excerpt(
                        runtime.Options.ProtectionAuthority,
                        database,
                        attempt.DeliveryId,
                        attempt.Number
                    ),
                    sealedText,
                    1024
                )
            );
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    private static string FormatCursor(WebhookDeliveryRecord row) =>
        row.CreatedUtcTicks.ToString(CultureInfo.InvariantCulture)
        + ":"
        + row.Id.ToString("N");

    // A cursor this store did not write is a malformed request.
    private static (long Ticks, Guid Last)? ParseCursor(string? after)
    {
        if (after is null)
        {
            return null;
        }
        string[] parts = after.Split(':');
        if (
            parts.Length != 2
            || !long.TryParse(
                parts[0],
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out long ticks
            )
            || !Guid.TryParseExact(parts[1], "N", out Guid last)
        )
        {
            throw new WebhookException(WebhookErrors.Invalid);
        }
        return (ticks, last);
    }
}
