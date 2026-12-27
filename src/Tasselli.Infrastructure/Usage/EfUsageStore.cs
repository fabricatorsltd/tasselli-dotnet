using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Usage;
using Tasselli.Infrastructure.Persistence;

namespace Tasselli.Infrastructure.Usage;

/// <summary>
/// One aggregate row per subject, scope and item; the table holds no title,
/// no free text and no tenant, company or app in clear.
/// </summary>
public sealed class UsageEntryRecord
{
    /// <summary>The account key of the subject, UsageKeys.SubjectKey.</summary>
    public string SubjectKey { get; set; } = string.Empty;

    /// <summary>UsageKeys.ScopeKey.</summary>
    public string ScopeKey { get; set; } = string.Empty;

    /// <summary>UsageKeys.TenantKey.</summary>
    public string TenantKey { get; set; } = string.Empty;

    /// <summary>0 Page, 1 Action, 2 Record.</summary>
    public UsageKind Kind { get; set; }

    /// <summary>The opaque item id.</summary>
    public string ItemId { get; set; } = string.Empty;

    /// <summary>
    /// The lowercase hex SHA-256 of the item id's UTF-8 bytes. The key and
    /// every lookup use it instead of ItemId, so ids that differ only in case
    /// are two items on every database, whatever the column collation.
    /// </summary>
    public string ItemKey { get; set; } = string.Empty;

    /// <summary>The decayed score at CountedUtcTicks.</summary>
    public double Score { get; set; }

    /// <summary>log2(score) + counted time / half-life, in days.</summary>
    public double Rank { get; set; }

    /// <summary>The half-life the rank was computed with, in seconds.</summary>
    public int RankHalfLifeSeconds { get; set; }

    public long CountedUtcTicks { get; set; }

    public long LastUsedUtcTicks { get; set; }
}

/// <summary>The subject's opt-out flag, kept apart so that deleting the usage rows never deletes it.</summary>
public sealed class UsageOptOutRecord
{
    public string SubjectKey { get; set; } = string.Empty;

    public long OptedOutUtcTicks { get; set; }
}

/// <summary>
/// Maps usage_entries: the primary key (SubjectKey, ScopeKey, Kind, ItemKey)
/// and unfiltered indexes for most used, recent, the sweep, tenant removal,
/// item removal and the rank rebuild. The host applies it and generates its
/// own migration.
/// </summary>
public sealed class UsageEntryConfiguration(string? schema = null)
    : IEntityTypeConfiguration<UsageEntryRecord>
{
    public void Configure(EntityTypeBuilder<UsageEntryRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("usage_entries", schema);
        builder.HasKey(row => new
        {
            row.SubjectKey,
            row.ScopeKey,
            row.Kind,
            row.ItemKey,
        });
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(UsageKeys.HashLength)
            .IsUnicode(false);
        builder
            .Property(row => row.ScopeKey)
            .HasMaxLength(UsageKeys.HashLength)
            .IsUnicode(false);
        builder
            .Property(row => row.TenantKey)
            .HasMaxLength(UsageKeys.HashLength)
            .IsUnicode(false);
        builder
            .Property(row => row.ItemId)
            .HasMaxLength(UsageKeys.MaximumIdLength)
            .IsUnicode(false);
        builder
            .Property(row => row.ItemKey)
            .HasMaxLength(UsageKeys.HashLength)
            .IsUnicode(false);
        builder.HasIndex(row => new
        {
            row.SubjectKey,
            row.ScopeKey,
            row.Rank,
        });
        builder.HasIndex(row => new
        {
            row.SubjectKey,
            row.ScopeKey,
            row.LastUsedUtcTicks,
        });
        builder.HasIndex(row => row.LastUsedUtcTicks);
        builder.HasIndex(row => row.TenantKey);
        builder.HasIndex(row => new
        {
            row.TenantKey,
            row.Kind,
            row.ItemKey,
        });
        builder.HasIndex(row => row.RankHalfLifeSeconds);
    }
}

/// <summary>Maps usage_opt_outs: the subject key is the primary key.</summary>
public sealed class UsageOptOutConfiguration(string? schema = null)
    : IEntityTypeConfiguration<UsageOptOutRecord>
{
    public void Configure(EntityTypeBuilder<UsageOptOutRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.ToTable("usage_opt_outs", schema);
        builder.HasKey(row => row.SubjectKey);
        builder
            .Property(row => row.SubjectKey)
            .HasMaxLength(UsageKeys.HashLength)
            .IsUnicode(false);
    }
}

/// <summary>
/// The usage store over EF Core. It opens a context per operation from
/// IDbContextFactory, so it never joins the caller's transaction; each
/// statement runs on its own, and a concurrent insert of the same key is
/// resolved by the caller reading the row again.
/// </summary>
public sealed class EfUsageStore<TContext>(IDbContextFactory<TContext> factory)
    : IUsageStore
    where TContext : DbContext
{
    internal const int SubjectBatch = 500;
    private const int CapDeletes = 32;

    public async Task<IReadOnlyList<UsageRow>> ReadAsync(
        string subjectKey,
        string scopeKey,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(keys);
        List<string> ids =
        [
            .. keys.Select(key => key.Id)
                .Distinct(StringComparer.Ordinal)
                .Select(UsageItemKeys.Of),
        ];
        if (ids.Count == 0)
        {
            return [];
        }
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            // One IN over the ids; rows of the same id under another kind
            // are dropped in memory.
            List<UsageEntryRecord> rows = await Scope(
                    context,
                    subjectKey,
                    scopeKey
                )
                .AsNoTracking()
                .Where(row => ids.Contains(row.ItemKey))
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            HashSet<UsageKey> wanted = [.. keys];
            return
            [
                .. rows.Where(row => wanted.Contains(new(row.Kind, row.ItemId)))
                    .Select(Row),
            ];
        }
    }

    public async Task<bool> UpdateAsync(
        string subjectKey,
        string scopeKey,
        UsageKey key,
        long expectedCountedUtcTicks,
        UsageCount? count,
        long lastUsedUtcTicks,
        CancellationToken cancellationToken = default
    )
    {
        string itemKey = UsageItemKeys.Of(key.Id);
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            IQueryable<UsageEntryRecord> row = Scope(
                    context,
                    subjectKey,
                    scopeKey
                )
                .Where(entry =>
                    entry.Kind == key.Kind
                    && entry.ItemKey == itemKey
                    && entry.CountedUtcTicks == expectedCountedUtcTicks
                );
            int updated;
            if (count is null)
            {
                updated = await row.ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                entry => entry.LastUsedUtcTicks,
                                lastUsedUtcTicks
                            ),
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            else
            {
                double score = count.Score;
                double rank = count.Rank;
                int seconds = count.RankHalfLifeSeconds;
                long counted = count.CountedUtcTicks;
                updated = await row.ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(entry => entry.Score, score)
                                .SetProperty(entry => entry.Rank, rank)
                                .SetProperty(
                                    entry => entry.RankHalfLifeSeconds,
                                    seconds
                                )
                                .SetProperty(
                                    entry => entry.CountedUtcTicks,
                                    counted
                                )
                                .SetProperty(
                                    entry => entry.LastUsedUtcTicks,
                                    lastUsedUtcTicks
                                ),
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            return updated > 0;
        }
    }

    public async Task<bool> InsertAsync(
        string subjectKey,
        string scopeKey,
        string tenantKey,
        UsageRow row,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(row);
        string itemKey = UsageItemKeys.Of(row.ItemId);
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            context
                .Set<UsageEntryRecord>()
                .Add(
                    new UsageEntryRecord
                    {
                        SubjectKey = subjectKey,
                        ScopeKey = scopeKey,
                        TenantKey = tenantKey,
                        Kind = row.Kind,
                        ItemId = row.ItemId,
                        ItemKey = itemKey,
                        Score = row.Score,
                        Rank = row.Rank,
                        RankHalfLifeSeconds = row.RankHalfLifeSeconds,
                        CountedUtcTicks = row.CountedUtcTicks,
                        LastUsedUtcTicks = row.LastUsedUtcTicks,
                    }
                );
            try
            {
                await context
                    .SaveChangesAsync(cancellationToken)
                    .ConfigureAwait(false);
                return true;
            }
            catch (DbUpdateException)
                when (!cancellationToken.IsCancellationRequested)
            {
                // Possibly a duplicate: a row means a concurrent write won.
                context.ChangeTracker.Clear();
                if (
                    await Scope(context, subjectKey, scopeKey)
                        .AnyAsync(
                            entry =>
                                entry.Kind == row.Kind
                                && entry.ItemKey == itemKey,
                            cancellationToken
                        )
                        .ConfigureAwait(false)
                )
                {
                    return false;
                }
                throw;
            }
        }
    }

    public async Task<int> TrimAsync(
        string subjectKey,
        string scopeKey,
        int maximumEntries,
        CancellationToken cancellationToken = default
    )
    {
        // Every insert trims after its own commit, so the last of several
        // concurrent inserts sees the rows of all of them and removes what is
        // still too much, in statements of at most CapDeletes rows. It stops
        // when one removes nothing: a concurrent trim took the same rows.
        int deleted = 0;
        while (true)
        {
            int removed = await TrimOnceAsync(
                    subjectKey,
                    scopeKey,
                    maximumEntries,
                    cancellationToken
                )
                .ConfigureAwait(false);
            deleted += removed;
            if (removed == 0)
            {
                return deleted;
            }
        }
    }

    private async Task<int> TrimOnceAsync(
        string subjectKey,
        string scopeKey,
        int maximumEntries,
        CancellationToken cancellationToken
    )
    {
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            try
            {
                IQueryable<UsageEntryRecord> mine = Scope(
                    context,
                    subjectKey,
                    scopeKey
                );
                int count = await mine.CountAsync(cancellationToken)
                    .ConfigureAwait(false);
                int excess = Math.Min(count - maximumEntries, CapDeletes);
                if (excess <= 0)
                {
                    return 0;
                }
                // The lowest rows in the eviction order: rank, last use, kind and
                // the hex item key, which every collation orders alike. They are
                // only candidates: the delete keeps any of them with fewer than
                // maximumEntries rows above it at the time of the statement, so
                // concurrent trims delete from the same tail and never go below
                // the cap.
                List<string> candidates = await mine.OrderBy(row => row.Rank)
                    .ThenBy(row => row.LastUsedUtcTicks)
                    .ThenBy(row => row.Kind)
                    .ThenBy(row => row.ItemKey)
                    .Select(row => row.ItemKey)
                    .Take(excess)
                    .ToListAsync(cancellationToken)
                    .ConfigureAwait(false);
                IQueryable<UsageEntryRecord> all =
                    context.Set<UsageEntryRecord>();
                return await mine.Where(row =>
                        candidates.Contains(row.ItemKey)
                        && all.Count(above =>
                            above.SubjectKey == subjectKey
                            && above.ScopeKey == scopeKey
                            && (
                                above.Rank > row.Rank
                                || above.Rank == row.Rank
                                    && (
                                        above.LastUsedUtcTicks
                                            > row.LastUsedUtcTicks
                                        || above.LastUsedUtcTicks
                                            == row.LastUsedUtcTicks
                                            && (
                                                above.Kind > row.Kind
                                                || above.Kind == row.Kind
                                                    && above.ItemKey.CompareTo(
                                                        row.ItemKey
                                                    ) > 0
                                            )
                                    )
                            )
                        ) >= maximumEntries
                    )
                    .ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception error)
                when (!cancellationToken.IsCancellationRequested
                    && (
                        StoreFailure.Is(error)
                        || error is RetryLimitExceededException
                    )
                )
            {
                // Two trims of one scope can deadlock on SQL Server. The use
                // is stored by now, and the next insert trims again.
                return 0;
            }
        }
    }

    public async Task<IReadOnlyList<UsageRow>> ListAsync(
        string subjectKey,
        string scopeKey,
        UsageKind? kind,
        UsageOrder order,
        int skip,
        int take,
        CancellationToken cancellationToken = default
    )
    {
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            IQueryable<UsageEntryRecord> rows = Scope(
                    context,
                    subjectKey,
                    scopeKey
                )
                .AsNoTracking();
            if (kind is { } only)
            {
                rows = rows.Where(row => row.Kind == only);
            }
            IOrderedQueryable<UsageEntryRecord> ordered =
                order == UsageOrder.Rank
                    ? rows.OrderByDescending(row => row.Rank)
                    : rows.OrderByDescending(row => row.LastUsedUtcTicks)
                        .ThenByDescending(row => row.Rank);
            List<UsageEntryRecord> page = await ordered
                .ThenBy(row => row.Kind)
                .ThenBy(row => row.ItemKey)
                .Skip(skip)
                .Take(take)
                .ToListAsync(cancellationToken)
                .ConfigureAwait(false);
            return [.. page.Select(Row)];
        }
    }

    public async Task RemoveAsync(
        string subjectKey,
        string scopeKey,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(keys);
        if (keys.Count == 0)
        {
            return;
        }
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            await DeleteKeysAsync(
                    Scope(context, subjectKey, scopeKey),
                    keys,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
    }

    public async Task RemoveScopeAsync(
        string subjectKey,
        string scopeKey,
        CancellationToken cancellationToken = default
    )
    {
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            await Scope(context, subjectKey, scopeKey)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }
    }

    public async Task<int> RemoveSubjectAsync(
        string subjectKey,
        CancellationToken cancellationToken = default
    )
    {
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            return await context
                .Set<UsageEntryRecord>()
                .Where(row => row.SubjectKey == subjectKey)
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }
    }

    public async Task<int> RemoveTenantAsync(
        string tenant,
        CancellationToken cancellationToken = default
    )
    {
        string tenantKey = UsageKeys.TenantKey(tenant);
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            // A cursor over the subject keys, which are lowercase hex and so
            // ordered alike by every collation: each subject is visited once,
            // so the walk ends even while writes for the tenant go on, and
            // every row present at the start is deleted.
            int removed = 0;
            string after = "";
            while (true)
            {
                string from = after;
                List<string> subjects = await context
                    .Set<UsageEntryRecord>()
                    .Where(row =>
                        row.TenantKey == tenantKey
                        && row.SubjectKey.CompareTo(from) > 0
                    )
                    .Select(row => row.SubjectKey)
                    .Distinct()
                    .OrderBy(subject => subject)
                    .Take(SubjectBatch)
                    .ToListAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (subjects.Count == 0)
                {
                    return removed;
                }
                after = subjects[^1];
                removed += await context
                    .Set<UsageEntryRecord>()
                    .Where(row =>
                        row.TenantKey == tenantKey
                        && subjects.Contains(row.SubjectKey)
                    )
                    .ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
        }
    }

    public async Task<int> RemoveItemAsync(
        string tenant,
        UsageKind kind,
        string itemId,
        CancellationToken cancellationToken = default
    )
    {
        string tenantKey = UsageKeys.TenantKey(tenant);
        string itemKey = UsageItemKeys.Of(itemId);
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            return await context
                .Set<UsageEntryRecord>()
                .Where(row =>
                    row.TenantKey == tenantKey
                    && row.Kind == kind
                    && row.ItemKey == itemKey
                )
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }
    }

    public async Task<bool> GetOptOutAsync(
        string subjectKey,
        CancellationToken cancellationToken = default
    )
    {
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            return await context
                .Set<UsageOptOutRecord>()
                .AnyAsync(
                    row => row.SubjectKey == subjectKey,
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
    }

    public async Task SetOptOutAsync(
        string subjectKey,
        bool optedOut,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            DbSet<UsageOptOutRecord> flags = context.Set<UsageOptOutRecord>();
            if (!optedOut)
            {
                await flags
                    .Where(row => row.SubjectKey == subjectKey)
                    .ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false);
                return;
            }
            if (
                await flags
                    .AnyAsync(
                        row => row.SubjectKey == subjectKey,
                        cancellationToken
                    )
                    .ConfigureAwait(false)
            )
            {
                return;
            }
            flags.Add(
                new UsageOptOutRecord
                {
                    SubjectKey = subjectKey,
                    OptedOutUtcTicks = now.UtcTicks,
                }
            );
            try
            {
                await context
                    .SaveChangesAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (DbUpdateException)
                when (!cancellationToken.IsCancellationRequested)
            {
                // A concurrent opt-out inserted the row first.
                context.ChangeTracker.Clear();
                if (
                    !await flags
                        .AnyAsync(
                            row => row.SubjectKey == subjectKey,
                            cancellationToken
                        )
                        .ConfigureAwait(false)
                )
                {
                    throw;
                }
            }
        }
    }

    public async Task<UsageSweepResult> SweepAsync(
        DateTimeOffset cutoff,
        int maximumBatches,
        CancellationToken cancellationToken = default
    )
    {
        long before = cutoff.UtcTicks;
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            IQueryable<UsageEntryRecord> rows = context.Set<UsageEntryRecord>();
            int expired = 0;
            for (int batch = 0; batch < maximumBatches; batch++)
            {
                List<string> subjects = await rows.Where(row =>
                        row.LastUsedUtcTicks <= before
                    )
                    .Select(row => row.SubjectKey)
                    .Distinct()
                    .OrderBy(subject => subject)
                    .Take(SubjectBatch)
                    .ToListAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (subjects.Count == 0)
                {
                    break;
                }
                expired += await rows.Where(row =>
                        subjects.Contains(row.SubjectKey)
                        && row.LastUsedUtcTicks <= before
                    )
                    .ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            // A write that read "not opted out" just before the flag was
            // inserted can commit after the opt-out's own delete.
            IQueryable<UsageOptOutRecord> flags =
                context.Set<UsageOptOutRecord>();
            int optedOut = 0;
            for (int batch = 0; batch < maximumBatches; batch++)
            {
                List<string> subjects = await rows.Where(row =>
                        flags.Any(flag => flag.SubjectKey == row.SubjectKey)
                    )
                    .Select(row => row.SubjectKey)
                    .Distinct()
                    .OrderBy(subject => subject)
                    .Take(SubjectBatch)
                    .ToListAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (subjects.Count == 0)
                {
                    break;
                }
                optedOut += await rows.Where(row =>
                        subjects.Contains(row.SubjectKey)
                        && flags.Any(flag => flag.SubjectKey == row.SubjectKey)
                    )
                    .ExecuteDeleteAsync(cancellationToken)
                    .ConfigureAwait(false);
            }
            return new UsageSweepResult(expired, optedOut);
        }
    }

    public async Task<int> RebuildRanksAsync(
        int halfLifeSeconds,
        int maximumBatches,
        CancellationToken cancellationToken = default
    )
    {
        double epoch = UsageFrecency.EpochTicks;
        double perDay = TimeSpan.TicksPerDay;
        double inverseNew = 1.0 / UsageFrecency.HalfLifeDays(halfLifeSeconds);
        double secondsPerDay = 86_400;
        TContext context = await factory
            .CreateDbContextAsync(cancellationToken)
            .ConfigureAwait(false);
        await using (context.ConfigureAwait(false))
        {
            IQueryable<UsageEntryRecord> rows = context.Set<UsageEntryRecord>();
            int updated = 0;
            for (int batch = 0; batch < maximumBatches; batch++)
            {
                // Two ranges, since PostgreSQL cannot use an index for <>.
                List<string> subjects = await rows.Where(row =>
                        row.RankHalfLifeSeconds < halfLifeSeconds
                        || row.RankHalfLifeSeconds > halfLifeSeconds
                    )
                    .Select(row => row.SubjectKey)
                    .Distinct()
                    .OrderBy(subject => subject)
                    .Take(SubjectBatch)
                    .ToListAsync(cancellationToken)
                    .ConfigureAwait(false);
                if (subjects.Count == 0)
                {
                    break;
                }
                // The casts to double come before the divisions, or SQL
                // Server divides integers.
                updated += await rows.Where(row =>
                        subjects.Contains(row.SubjectKey)
                        && (
                            row.RankHalfLifeSeconds < halfLifeSeconds
                            || row.RankHalfLifeSeconds > halfLifeSeconds
                        )
                    )
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(
                                    row => row.Rank,
                                    row =>
                                        row.Rank
                                        + ((double)row.CountedUtcTicks - epoch)
                                            / perDay
                                            * (
                                                inverseNew
                                                - secondsPerDay
                                                    / (double)
                                                        row.RankHalfLifeSeconds
                                            )
                                )
                                .SetProperty(
                                    row => row.RankHalfLifeSeconds,
                                    halfLifeSeconds
                                ),
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            return updated;
        }
    }

    private static IQueryable<UsageEntryRecord> Scope(
        TContext context,
        string subjectKey,
        string scopeKey
    ) =>
        context
            .Set<UsageEntryRecord>()
            .Where(row =>
                row.SubjectKey == subjectKey && row.ScopeKey == scopeKey
            );

    // Deletes the rows of the scope query for the keys, one statement per
    // kind, with at most 32 ids each.
    private static async Task<int> DeleteKeysAsync(
        IQueryable<UsageEntryRecord> scope,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken
    )
    {
        int removed = 0;
        foreach (
            IGrouping<UsageKind, UsageKey> kind in keys.GroupBy(key => key.Kind)
        )
        {
            UsageKind only = kind.Key;
            List<string> ids =
            [
                .. kind.Select(key => key.Id)
                    .Distinct(StringComparer.Ordinal)
                    .Select(UsageItemKeys.Of),
            ];
            removed += await scope
                .Where(row => row.Kind == only && ids.Contains(row.ItemKey))
                .ExecuteDeleteAsync(cancellationToken)
                .ConfigureAwait(false);
        }
        return removed;
    }

    private static UsageRow Row(UsageEntryRecord row) =>
        new(
            row.Kind,
            row.ItemId,
            row.Score,
            row.Rank,
            row.RankHalfLifeSeconds,
            row.CountedUtcTicks,
            row.LastUsedUtcTicks
        );
}

/// <summary>Registers the EF usage store.</summary>
public static class UsageStoreRegistration
{
    /// <summary>
    /// Registers the EF usage store over IDbContextFactory of TContext. The
    /// start fails unless the factory is registered (AddDbContextFactory) and
    /// UsageEntryConfiguration and UsageOptOutConfiguration are applied to the
    /// context. Usage lives in the database of the registered context: a host
    /// with a database per tenant registers its account-level context, so
    /// opt-out and erasure, which are per person across every tenant, are one
    /// statement that cannot miss a tenant. Also registers the usage stage of
    /// the subject erasure (AddTasselliUsageErasure).
    /// </summary>
    public static IServiceCollection AddTasselliUsageStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        var state = UsageStoreState.For(services);
        state.Context ??= typeof(TContext);
        services
            .AddOptions<UsageOptions>()
            .Validate<IServiceProvider>(
                (_, provider) => Mapped<TContext>(provider),
                "AddTasselliUsageStore needs AddDbContextFactory for the context and UsageEntryConfiguration and UsageOptOutConfiguration applied to it."
            )
            .ValidateOnStart();
        services.TryAddScoped<IUsageStore>(
            provider => new EfUsageStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>()
            )
        );
        // The rows are personal data, so the erasure stage comes with the
        // store, over the context the store uses.
        if (state.Context == typeof(TContext))
        {
            services.AddTasselliUsageErasure<TContext>();
        }
        return services;
    }

    private static bool Mapped<TContext>(IServiceProvider provider)
        where TContext : DbContext
    {
        IDbContextFactory<TContext>? factory = provider.GetService<
            IDbContextFactory<TContext>
        >();
        if (factory is null)
        {
            return false;
        }
        using TContext context = factory.CreateDbContext();
        return context.Model.FindEntityType(typeof(UsageEntryRecord))
                is not null
            && context.Model.FindEntityType(typeof(UsageOptOutRecord))
                is not null;
    }
}

// The key column of an item id: lowercase hex, so equality and order are the
// same under a case-insensitive collation, a binary one and ordinal .NET
// comparison.
internal static class UsageItemKeys
{
    public static string Of(string itemId) =>
        Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(itemId))
        );
}

// Which context AddTasselliUsageStore registered, for the erasure check.
internal sealed class UsageStoreState
{
    public Type? Context { get; set; }

    public static UsageStoreState For(IServiceCollection services)
    {
        if (
            services
                .FirstOrDefault(item =>
                    item.ServiceType == typeof(UsageStoreState)
                )
                ?.ImplementationInstance
            is UsageStoreState existing
        )
        {
            return existing;
        }
        UsageStoreState state = new();
        services.AddSingleton(state);
        return state;
    }
}
