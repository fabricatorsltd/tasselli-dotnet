using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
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
    TimeProvider clock,
    [FromKeyedServices(MailOutboxRegistration.ProtectorKey)]
        IBinarySecretProtector? outboxProtector = null
) : IMailOutbox, IBatchMailOutbox
    where TContext : DbContext
{
    public const int MaximumPageSize = MailOutboxStore.MaximumPageSize;

    private readonly MailOutboxStore _store = new(
        async cancellationToken =>
            await factory.CreateDbContextAsync(cancellationToken),
        writer,
        options,
        outboxProtector ?? protector,
        clock
    );

    bool IBatchMailOutbox.Batches => _store.Batches;

    public Task<MailEnqueueResult> EnqueueAndSaveAsync(
        MailOutboxItem item,
        CancellationToken cancellationToken = default
    ) => _store.EnqueueAndSaveAsync(item, cancellationToken);

    Task<
        IReadOnlyList<MailEnqueueResult?>
    > IBatchMailOutbox.EnqueueManyAndSaveAsync(
        IReadOnlyList<MailOutboxItem> items,
        CancellationToken cancellationToken
    ) => _store.EnqueueManyAndSaveAsync(items, cancellationToken);

    public Task<bool> CancelAsync(
        Guid id,
        CancellationToken cancellationToken = default
    ) => _store.CancelAsync(id, cancellationToken);

    public Task<MailRequeueResult> RequeueUnknownAsync(
        Guid id,
        CancellationToken cancellationToken = default
    ) => _store.RequeueUnknownAsync(id, cancellationToken);

    public Task<bool> AbandonUnknownAsync(
        Guid id,
        CancellationToken cancellationToken = default
    ) => _store.AbandonUnknownAsync(id, cancellationToken);

    public Task<OffsetPage<MailOutboxEntry>> QueryAsync(
        MailOutboxFilter filter,
        OffsetPaginationRequest page,
        CancellationToken cancellationToken = default
    ) => _store.QueryAsync(filter, page, cancellationToken);

    public Task<MailKeyRingProbe> ProbeKeyRingAsync(
        int sampleSize,
        CancellationToken cancellationToken = default
    ) => _store.ProbeKeyRingAsync(sampleSize, cancellationToken);
}

/// <summary>
/// What the notification fan-out uses when the registered outbox is the EF
/// one: a chunk of items in one transaction. Batches is false when the host
/// registered its own IMailOutboxWriter. An entry is null for an item the
/// outbox refused, and a throw means the caller enqueues the items one by one.
/// </summary>
internal interface IBatchMailOutbox
{
    bool Batches { get; }

    Task<IReadOnlyList<MailEnqueueResult?>> EnqueueManyAndSaveAsync(
        IReadOnlyList<MailOutboxItem> items,
        CancellationToken cancellationToken
    );
}
