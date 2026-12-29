using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Tenancy;

namespace Tasselli.Auditing.EntityFrameworkCore;

public static class AuditEntryReaderRegistration
{
    /// <summary>
    /// Registers IAuditEntryReader over the audit tables. Where partitions
    /// name databases (any router but the built-in single database one, or
    /// that one with AuditPartitionOptions.PrefixedPartitionsOnly) a partition
    /// is read from the database its s{Index}. prefix names through the
    /// registered ITenantDatabaseRouter, opened as the application principal;
    /// an unprefixed partition or an unknown index is not found. Otherwise the
    /// IDbContextFactory of TContext answers, and a company partition of
    /// another index than 0 is not found.
    /// </summary>
    public static IServiceCollection AddTasselliAuditEntryReader<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        AuditTrailRegistration.AddPartitionOptions(services);
        services.TryAddSingleton<IAuditEntryReader>(
            provider => new EfAuditEntryReader(
                (partition, cancellationToken) =>
                    OpenAsync<TContext>(provider, partition, cancellationToken)
            )
        );
        return services;
    }

    // The one rule of the writer and export (AuditEntryWriter.IsMultiDatabase).
    private static async ValueTask<DbContext?> OpenAsync<TContext>(
        IServiceProvider provider,
        string partition,
        CancellationToken cancellationToken
    )
        where TContext : DbContext
    {
        bool company = AuditPartitions.TryParse(
            partition,
            out AuditCompanyPartition parsed
        );
        ITenantDatabaseRouter? router =
            provider.GetService<ITenantDatabaseRouter>();
        if (
            router is not null
            && AuditEntryWriter.IsMultiDatabase(
                router,
                provider.GetRequiredService<IOptions<AuditPartitionOptions>>()
            )
        )
        {
            return
                company
                && await router.ForIndexAsync(parsed.Index, cancellationToken)
                    is { } database
                ? await router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    cancellationToken
                )
                : null;
        }
        if (company && parsed.Index != (router?.AccountDatabase.Index ?? 0))
        {
            return null;
        }
        IDbContextFactory<TContext> factory = provider.GetService<
            IDbContextFactory<TContext>
        >() ?? new MissingAuditContextFactory<TContext>();
        return await factory.CreateDbContextAsync(cancellationToken);
    }
}

// Every query is scoped to Records:{partition}; keyset WHERE and ORDER BY
// both run in SQL, so the provider's own Guid ordering applies to both.
internal sealed class EfAuditEntryReader(
    Func<string, CancellationToken, ValueTask<DbContext?>> open
) : IAuditEntryReader
{
    public async Task<AuditEntryPage?> ListAsync(
        AuditEntryQuery query,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(query);
        if (!query.IsValid())
        {
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        (long Key, Guid Id)? after = query.Cursor is null
            ? null
            : AuditEntryCursor.Read(query);
        await using DbContext? context = await open(
            query.Partition,
            cancellationToken
        );
        if (context is null)
        {
            return null;
        }
        string chainId = AuditChains.ChainId(
            AuditStream.Records,
            query.Partition
        );
        IQueryable<AuditEntryRecord> entries = Filter(
            context.Set<AuditEntryRecord>().AsNoTracking(),
            chainId,
            query
        );
        List<(AuditEntryRecord Entry, long? Sequence)> window;
        if (query.Order == AuditEntryOrder.Sequence)
        {
            IQueryable<AuditSealRecord> seals = context
                .Set<AuditSealRecord>()
                .AsNoTracking()
                .Where(seal => seal.ChainId == chainId);
            if (after is { Key: var sequence })
            {
                seals = seals.Where(seal => seal.Sequence < sequence);
            }
            window =
            [
                .. (
                    await seals
                        .Join(
                            entries,
                            seal => seal.EntryId,
                            entry => entry.Id,
                            (seal, entry) => new { entry, seal.Sequence }
                        )
                        .OrderByDescending(row => row.Sequence)
                        .Take(query.Limit + 1)
                        .ToListAsync(cancellationToken)
                ).Select(row => (row.entry, (long?)row.Sequence)),
            ];
        }
        else
        {
            if (after is { } cursor)
            {
                (long ticks, Guid id) = cursor;
                entries = entries.Where(entry =>
                    entry.RecordedUtcTicks < ticks
                    || entry.RecordedUtcTicks == ticks
                        && entry.Id.CompareTo(id) < 0
                );
            }
            List<AuditEntryRecord> rows = await entries
                .OrderByDescending(entry => entry.RecordedUtcTicks)
                .ThenByDescending(entry => entry.Id)
                .Take(query.Limit + 1)
                .ToListAsync(cancellationToken);
            Dictionary<Guid, long> sequences = await SequencesAsync(
                context,
                chainId,
                [.. rows.Take(query.Limit).Select(row => row.Id)],
                cancellationToken
            );
            window =
            [
                .. rows.Select(row =>
                    (
                        row,
                        sequences.TryGetValue(row.Id, out long sequence)
                            ? sequence
                            : (long?)null
                    )
                ),
            ];
        }
        string? next = null;
        if (window.Count > query.Limit)
        {
            (AuditEntryRecord last, long? position) = window[query.Limit - 1];
            next = AuditEntryCursor.Write(
                query,
                query.Order == AuditEntryOrder.Sequence
                    ? position!.Value
                    : last.RecordedUtcTicks,
                last.Id
            );
        }
        return new AuditEntryPage(
            [
                .. window
                    .Take(query.Limit)
                    .Select(item => View(item.Entry, item.Sequence)),
            ],
            next
        );
    }

    public async Task<AuditEntryView?> GetAsync(
        string partition,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        if (!AuditChains.IsValidPartition(partition))
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
        await using DbContext? context = await open(
            partition,
            cancellationToken
        );
        if (context is null)
        {
            return null;
        }
        string chainId = AuditChains.ChainId(AuditStream.Records, partition);
        AuditEntryRecord? entry = await context
            .Set<AuditEntryRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(
                row => row.ChainId == chainId && row.Id == id,
                cancellationToken
            );
        if (entry is null)
        {
            return null;
        }
        Dictionary<Guid, long> sequences = await SequencesAsync(
            context,
            chainId,
            [id],
            cancellationToken
        );
        return View(
            entry,
            sequences.TryGetValue(id, out long sequence) ? sequence : null
        );
    }

    private static IQueryable<AuditEntryRecord> Filter(
        IQueryable<AuditEntryRecord> entries,
        string chainId,
        AuditEntryQuery query
    )
    {
        entries = entries.Where(entry => entry.ChainId == chainId);
        if (query.EntityType is { } type)
        {
            // An app filter: EF translates StartsWith with the provider's
            // own escaping of LIKE wildcards in the prefix.
            entries = query.IsPrefix
                ? entries.Where(entry => entry.EntityType.StartsWith(type))
                : entries.Where(entry => entry.EntityType == type);
        }
        if (query.EntityKey is { } key)
        {
            entries = entries.Where(entry => entry.EntityKey == key);
        }
        if (query.Action is { } action)
        {
            entries = entries.Where(entry => entry.Action == action);
        }
        if (query.ReasonCode is { } code)
        {
            entries = entries.Where(entry => entry.ReasonCode == code);
        }
        if (query.FromUtc is { } from)
        {
            long ticks = from.UtcTicks;
            entries = entries.Where(entry => entry.RecordedUtcTicks >= ticks);
        }
        if (query.ToUtc is { } to)
        {
            long ticks = to.UtcTicks;
            entries = entries.Where(entry => entry.RecordedUtcTicks < ticks);
        }
        return entries;
    }

    private static async Task<Dictionary<Guid, long>> SequencesAsync(
        DbContext context,
        string chainId,
        Guid[] ids,
        CancellationToken cancellationToken
    ) =>
        ids.Length == 0
            ? []
            : await context
                .Set<AuditSealRecord>()
                .AsNoTracking()
                .Where(seal =>
                    seal.ChainId == chainId && ids.Contains(seal.EntryId)
                )
                .ToDictionaryAsync(
                    seal => seal.EntryId,
                    seal => seal.Sequence,
                    cancellationToken
                );

    private static AuditEntryView View(
        AuditEntryRecord entry,
        long? sequence
    ) =>
        new(
            entry.Id,
            new DateTimeOffset(entry.RecordedUtcTicks, TimeSpan.Zero),
            entry.Action,
            entry.EntityType,
            entry.EntityKey,
            new AuditActor(entry.PerformedByKey, entry.ActorKind)
            {
                OnBehalfOfKey = entry.OnBehalfOfKey,
                DisplayName = entry.DisplayName,
            },
            entry.PayloadVersion,
            entry.Payload
        )
        {
            Reason = entry.ReasonCode is { } code
                ? new AuditReason(code, entry.ReasonText)
                : null,
            Authority = entry.Authority,
            CorrelationId = entry.CorrelationId,
            TargetEntryId = entry.TargetEntryId,
            Sequence = sequence,
        };
}
