using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>The context-free outbox operations over the host's DbContext factory.</summary>
public sealed class EfMailOutbox<TContext>(
    IDbContextFactory<TContext> factory,
    IMailOutboxWriter writer,
    IOptions<MailOutboxOptions> options,
    IBinarySecretProtector protector,
    TimeProvider clock
) : IMailOutbox
    where TContext : DbContext
{
    public const int MaximumPageSize = 100;

    public async Task<MailEnqueueResult> EnqueueAndSaveAsync(
        MailOutboxItem item,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(item);
        await using TContext strategyContext =
            await factory.CreateDbContextAsync(cancellationToken);
        try
        {
            return await strategyContext
                .Database.CreateExecutionStrategy()
                .ExecuteAsync(async () =>
                {
                    await using TContext context =
                        await factory.CreateDbContextAsync(cancellationToken);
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
            await using TContext check = await factory.CreateDbContextAsync(
                cancellationToken
            );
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

    public async Task<bool> CancelAsync(
        Guid id,
        CancellationToken cancellationToken = default
    )
    {
        long ticks = clock.GetUtcNow().UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
                .Set<MailOutboxRecord>()
                .Where(row => row.Id == id)
                .Where(OutboxStates.IsPending)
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        DbSet<MailOutboxRecord> set = context.Set<MailOutboxRecord>();
        MailOutboxState queued = await QueuedStateAsync(
            set,
            id,
            cancellationToken
        );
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
                        .SetProperty(row => row.State, queued)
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<MailOutboxRecord> rows = context
            .Set<MailOutboxRecord>()
            .AsNoTracking();
        if (filter.State is { } state)
        {
            rows = rows.Where(OutboxStates.Is(state));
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
        MailOutboxEntry[] window = await rows.OrderByDescending(row =>
                row.CreatedUtcTicks
            )
            .ThenByDescending(row => row.Id)
            .Skip(page.Offset)
            .Take(page.WindowSize)
            .Select(row => new MailOutboxEntry(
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
            ))
            .ToArrayAsync(cancellationToken);
        return OffsetPage<MailOutboxEntry>.FromWindow(
            page,
            [
                .. window.Select(entry =>
                    entry with
                    {
                        State = OutboxStates.Public(entry.State),
                    }
                ),
            ]
        );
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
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

    // A row whose payload is version 2 goes back to the stored value a 0.34.0
    // node does not act on. A payload that cannot be read is treated the same
    // way: only a 0.35.0 dispatcher claims it, and it then fails the item.
    private async Task<MailOutboxState> QueuedStateAsync(
        DbSet<MailOutboxRecord> set,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        byte[]? payload = await set.AsNoTracking()
            .Where(row =>
                row.Id == id
                && row.State == MailOutboxState.UnknownOutcome
                && row.Payload != null
            )
            .Select(row => row.Payload)
            .FirstOrDefaultAsync(cancellationToken);
        if (payload is null)
        {
            return OutboxStates.Pending;
        }
        MailOutboxOptions settings = options.Value;
        try
        {
            return MailOutboxEnvelope.HasAttachmentVersion(
                protector.Unprotect(
                    MailOutboxEnvelope.ModelScope(settings),
                    payload,
                    settings.MaximumPayloadBytes
                )
            )
                ? OutboxStates.PendingWithAttachments
                : OutboxStates.Pending;
        }
        catch (Exception error)
            when (error is CryptographicException or ArgumentException)
        {
            return OutboxStates.PendingWithAttachments;
        }
    }
}
