using System.Linq.Expressions;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Kernel.Common.Pagination;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

// The outbox operations over a context opener: the host's factory for one
// database, the router's OpenAsync for one tenant database.
internal sealed class MailOutboxStore(
    Func<CancellationToken, ValueTask<DbContext>> open,
    IMailOutboxWriter writer,
    IOptions<MailOutboxOptions> options,
    IBinarySecretProtector protector,
    TimeProvider clock
) : IMailOutbox
{
    public const int MaximumPageSize = 100;

    private static readonly Expression<
        Func<MailOutboxRecord, MailOutboxEntry>
    > Entry = row => new MailOutboxEntry(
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
    );

    // The entry with its trace id, for a context that maps the column.
    private static readonly Expression<
        Func<MailOutboxRecord, MailOutboxEntry>
    > TracedEntry = Expression.Lambda<Func<MailOutboxRecord, MailOutboxEntry>>(
        Expression.MemberInit(
            (NewExpression)Entry.Body,
            Expression.Bind(
                typeof(MailOutboxEntry).GetProperty(
                    nameof(MailOutboxEntry.TraceId)
                )!,
                Expression.Call(
                    typeof(EF),
                    nameof(EF.Property),
                    [typeof(string)],
                    Entry.Parameters[0],
                    Expression.Constant(QueuedTraceId.Column)
                )
            )
        ),
        Entry.Parameters
    );

    // A host's own writer keeps one transaction per item, each marked before
    // the next: it may ignore the deduplication key.
    internal bool Batches => writer is EfMailOutboxWriter;

    public async Task<MailEnqueueResult> EnqueueAndSaveAsync(
        MailOutboxItem item,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(item);
        await using DbContext strategyContext = await open(cancellationToken);
        try
        {
            return await strategyContext
                .Database.CreateExecutionStrategy()
                .ExecuteAsync(async () =>
                {
                    await using DbContext context = await open(
                        cancellationToken
                    );
                    if (writer is EfMailOutboxWriter)
                    {
                        // A failed save ends the transaction; nothing resumes
                        // it. A host's own writer may save and go on.
                        context.Database.AutoSavepointsEnabled = false;
                    }
                    await using IDbContextTransaction transaction =
                        await context.Database.BeginTransactionAsync(
                            cancellationToken
                        );
                    MailOutboxEnqueueResult result = await writer.EnqueueAsync(
                        item,
                        context,
                        cancellationToken
                    );
                    await context.SaveChangesAsync(cancellationToken);
                    await transaction.CommitAsync(cancellationToken);
                    return new MailEnqueueResult(
                        result.ItemId,
                        result.MessageId,
                        result.Duplicate
                    );
                });
        }
        catch (DbUpdateException) when (item.DeduplicationKey is not null)
        {
            // A concurrent enqueue wrote the marker first.
            await using DbContext check = await open(cancellationToken);
            MailOutboxEnqueueResult again = await writer.EnqueueAsync(
                item,
                check,
                cancellationToken
            );
            if (again.Duplicate)
            {
                return new(again.ItemId, again.MessageId, true);
            }
            throw;
        }
    }

    // The items of one chunk in one transaction, only when Batches: the markers
    // are read once and the rows are saved together. An entry is null for an
    // item the outbox refuses with an ArgumentException, which leaves nothing
    // tracked and costs only that item. Any other failure (a concurrent enqueue
    // of a marker, for one) fails the whole chunk and the caller falls back to
    // the per-item path, which settles each key itself.
    internal async Task<
        IReadOnlyList<MailEnqueueResult?>
    > EnqueueManyAndSaveAsync(
        IReadOnlyList<MailOutboxItem> items,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(items);
        await using DbContext strategyContext = await open(cancellationToken);
        return await strategyContext
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using DbContext context = await open(cancellationToken);
                // A failed save ends the transaction; nothing resumes it.
                context.Database.AutoSavepointsEnabled = false;
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                var batching = (EfMailOutboxWriter)writer;
                EfMailOutboxWriter.Batch batch = await batching.BeginBatchAsync(
                    items,
                    context,
                    cancellationToken
                );
                var results = new MailEnqueueResult?[items.Count];
                for (int index = 0; index < items.Count; index++)
                {
                    try
                    {
                        MailOutboxEnqueueResult added =
                            await batching.EnqueueCoreAsync(
                                items[index],
                                context,
                                batch,
                                cancellationToken
                            );
                        results[index] = new MailEnqueueResult(
                            added.ItemId,
                            added.MessageId,
                            added.Duplicate
                        );
                    }
                    catch (ArgumentException) { }
                }
                await context.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return (IReadOnlyList<MailEnqueueResult?>)results;
            });
    }

    public async Task<bool> CancelAsync(
        Guid id,
        CancellationToken cancellationToken = default
    )
    {
        long ticks = clock.GetUtcNow().UtcTicks;
        await using DbContext context = await open(cancellationToken);
        return await context
                .Set<MailOutboxRecord>()
                .Where(row =>
                    row.Id == id && row.State == MailOutboxState.Pending
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.State,
                                MailOutboxState.Cancelled
                            )
                            .SetProperty(row => row.Payload, (byte[]?)null)
                            .SetProperty(
                                row => row.RenderedPayload,
                                (byte[]?)null
                            )
                            .SetProperty(row => row.CompletedUtcTicks, ticks),
                    cancellationToken
                ) == 1;
    }

    public async Task<MailRequeueResult> RequeueUnknownAsync(
        Guid id,
        CancellationToken cancellationToken = default
    )
    {
        long ticks = clock.GetUtcNow().UtcTicks;
        await using DbContext context = await open(cancellationToken);
        DbSet<MailOutboxRecord> set = context.Set<MailOutboxRecord>();
        // The lease token stays, so a late completion of the earlier attempt
        // still marks the item Accepted.
        int changed = await set.Where(row =>
                row.Id == id
                && row.State == MailOutboxState.UnknownOutcome
                && row.Payload != null
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.State, MailOutboxState.Pending)
                        .SetProperty(row => row.Attempts, 0)
                        .SetProperty(row => row.DueUtcTicks, ticks)
                        .SetProperty(row => row.NotifyPending, false)
                        .SetProperty(row => row.CompletedUtcTicks, (long?)null),
                cancellationToken
            );
        if (changed == 1)
        {
            return MailRequeueResult.Requeued;
        }
        var row = await set.AsNoTracking()
            .Where(row => row.Id == id)
            .Select(row => new { row.State, Purged = row.Payload == null })
            .FirstOrDefaultAsync(cancellationToken);
        return row is null ? MailRequeueResult.NotFound
            : row.State != MailOutboxState.UnknownOutcome
                ? MailRequeueResult.WrongState
            : MailRequeueResult.PayloadPurged;
    }

    public async Task<bool> AbandonUnknownAsync(
        Guid id,
        CancellationToken cancellationToken = default
    )
    {
        long ticks = clock.GetUtcNow().UtcTicks;
        await using DbContext context = await open(cancellationToken);
        return await context
                .Set<MailOutboxRecord>()
                .Where(row =>
                    row.Id == id && row.State == MailOutboxState.UnknownOutcome
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                row => row.State,
                                MailOutboxState.Failed
                            )
                            .SetProperty(row => row.Payload, (byte[]?)null)
                            .SetProperty(
                                row => row.RenderedPayload,
                                (byte[]?)null
                            )
                            .SetProperty(row => row.NotifyPending, false)
                            .SetProperty(row => row.CompletedUtcTicks, ticks),
                    cancellationToken
                ) == 1;
    }

    public async Task<OffsetPage<MailOutboxEntry>> QueryAsync(
        MailOutboxFilter filter,
        OffsetPaginationRequest page,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentNullException.ThrowIfNull(page);
        if (page.Limit > MaximumPageSize)
        {
            throw new ArgumentException(
                "Outbox pages hold at most 100 rows.",
                nameof(page)
            );
        }
        await using DbContext context = await open(cancellationToken);
        IQueryable<MailOutboxRecord> rows = context
            .Set<MailOutboxRecord>()
            .AsNoTracking();
        if (filter.State is { } state)
        {
            rows = rows.Where(row => row.State == state);
        }
        if (filter.AppId is { } appId)
        {
            rows = rows.Where(row => row.AppId == appId);
        }
        if (filter.TemplateKey is { } key)
        {
            rows = rows.Where(row => row.TemplateKey == key);
        }
        if (filter.Recipient is { } recipient)
        {
            rows = rows.Where(row => row.Recipient == recipient);
        }
        if (filter.CorrelationKey is { } correlation)
        {
            rows = rows.Where(row => row.CorrelationKey == correlation);
        }
        if (filter.From is { } from)
        {
            long ticks = from.UtcTicks;
            rows = rows.Where(row => row.CreatedUtcTicks >= ticks);
        }
        if (filter.To is { } to)
        {
            long ticks = to.UtcTicks;
            rows = rows.Where(row => row.CreatedUtcTicks < ticks);
        }
        if (filter.TraceId is { } traceId)
        {
            QueuedTraceId.Require<MailOutboxRecord>(
                context,
                nameof(MailModelBuilderExtensions.ApplyTasselliMailTraceId)
            );
            rows = rows.Where(row =>
                EF.Property<string?>(row, QueuedTraceId.Column) == traceId
            );
        }
        MailOutboxEntry[] window = await rows.OrderByDescending(row =>
                row.CreatedUtcTicks
            )
            .ThenByDescending(row => row.Id)
            .Skip(page.Offset)
            .Take(page.WindowSize)
            .Select(
                QueuedTraceId.IsMapped<MailOutboxRecord>(context)
                    ? TracedEntry
                    : Entry
            )
            .ToArrayAsync(cancellationToken);
        return OffsetPage<MailOutboxEntry>.FromWindow(page, window);
    }

    public async Task<MailKeyRingProbe> ProbeKeyRingAsync(
        int sampleSize,
        CancellationToken cancellationToken = default
    )
    {
        if (sampleSize is < 1 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(sampleSize));
        }
        MailOutboxOptions settings = options.Value;
        await using DbContext context = await open(cancellationToken);
        var rows = await context
            .Set<MailOutboxRecord>()
            .AsNoTracking()
            .Where(row => row.Payload != null)
            .OrderByDescending(row => row.CreatedUtcTicks)
            .Take(sampleSize)
            .Select(row => new
            {
                row.Id,
                row.Payload,
                row.Recipient,
                row.FromAddress,
                row.Sender,
            })
            .ToArrayAsync(cancellationToken);
        int failed = 0;
        foreach (var row in rows)
        {
            try
            {
                MailOutboxEnvelope.ReadModel(
                    row.Id,
                    protector.Unprotect(
                        MailOutboxEnvelope.ModelScope(settings),
                        row.Payload!,
                        settings.MaximumPayloadBytes
                    ),
                    row.Recipient,
                    row.FromAddress,
                    row.Sender
                );
            }
            catch (Exception error)
                when (error is CryptographicException or ArgumentException)
            {
                failed++;
            }
        }
        return new(rows.Length, failed);
    }
}
