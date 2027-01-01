using System.Collections.Immutable;
using System.Globalization;
using System.Runtime.ExceptionServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed class ActionLimitRecord
{
    public string KeyHash { get; set; } = "";
    public string Name { get; set; } = "";
    public long WindowTicks { get; set; }
    public string Events { get; set; } = "";
    public long ExpiresUtcTicks { get; set; }
}

/// <summary>
/// Trusted host configuration. PartitionKey is a secret of at least 32 random
/// bytes that keys the HMAC-SHA256 row digest; rotating it restarts every limit.
/// </summary>
public sealed class ActionLimiterOptions
{
    public const int MinimumKeyBytes = 32;

    public ImmutableArray<byte> PartitionKey { get; set; } = [];

    public bool IsValid() =>
        !PartitionKey.IsDefault && PartitionKey.Length >= MinimumKeyBytes;

    public override string ToString() => "[action limiter options]";
}

public sealed class ActionLimitConfiguration(string? schema = null)
    : IEntityTypeConfiguration<ActionLimitRecord>
{
    public void Configure(EntityTypeBuilder<ActionLimitRecord> builder)
    {
        builder.ToTable("action_limits", schema);
        builder.HasKey(row => row.KeyHash);
        builder.Property(row => row.KeyHash).HasMaxLength(64);
        builder.Property(row => row.Name).IsRequired().HasMaxLength(64);
        builder
            .Property(row => row.Events)
            .IsRequired()
            .HasMaxLength(ActionLimits.MaximumPerWindow * 20);
        builder.HasIndex(row => row.ExpiresUtcTicks);
    }
}

/// <summary>
/// Sliding-window limits stored in the caller's DbContext and transaction.
/// Rows are locked in ordinal key-digest order, so concurrent calls with the
/// same keys in any order cannot deadlock each other.
/// </summary>
public sealed class EfActionLimiter<TContext>(
    TContext context,
    ActionLimiterOptions options
) : IActionLimiter, IExpiredRowPurge
    where TContext : DbContext
{
    private const string Savepoint = "tasselli_action_limit";

    private readonly byte[] _key =
        options?.IsValid() == true
            ? [.. options.PartitionKey]
            : throw new OptionsValidationException(
                nameof(ActionLimiterOptions),
                typeof(ActionLimiterOptions),
                ["The action limit partition key needs at least 32 bytes."]
            );

    // The keys one purge query reads at most.
    internal int PurgeBatchSize { get; init; } = 500;

    public async Task<Result> TryAcquireAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ActionLimits.Validate(keys);
        IDbContextTransaction transaction = context.Database.CurrentTransaction
            ?? throw new InvalidOperationException(
                "Acquire action limits inside the caller's transaction."
            );
        if (context.ChangeTracker.HasChanges())
        {
            // The insert below saves through this context; it must not flush
            // the caller's pending changes.
            throw new InvalidOperationException(
                "Acquire action limits before making other changes on the context."
            );
        }
        long ticks = now.UtcTicks;
        (ActionLimitKey Key, string Hash)[] ordered =
        [
            .. keys.Select(key => (key, KeyHash(key)))
                .OrderBy(item => item.Item2, StringComparer.Ordinal),
        ];
        Dictionary<string, string> stored = await LockAsync(
            transaction,
            ordered,
            cancellationToken
        );
        long[][] live = new long[ordered.Length][];
        long wait = 0;
        ActionLimitKey? denied = null;
        for (int i = 0; i < ordered.Length; i++)
        {
            (ActionLimitKey key, string hash) = ordered[i];
            long start = ticks - key.Window.Ticks;
            live[i] =
            [
                .. Parse(stored[hash]).Where(value => value > start).Order(),
            ];
            if (live[i].Length >= key.Max)
            {
                long retry = live[i][^key.Max] + key.Window.Ticks - ticks;
                if (denied is null || retry > wait)
                {
                    wait = retry;
                    denied = key;
                }
            }
        }
        if (denied is not null)
        {
            return Result.Failure(
                new RetryAfterError(
                    ActionLimits.ErrorCode,
                    "Too many attempts for '" + denied.Name + "'.",
                    Seconds(wait)
                )
            );
        }
        var writes = new List<(string, string, long)>(ordered.Length);
        for (int i = 0; i < ordered.Length; i++)
        {
            (ActionLimitKey key, string hash) = ordered[i];
            long[] next = [.. live[i], ticks];
            string value = string.Join(
                ',',
                next.Select(item => item.ToString(CultureInfo.InvariantCulture))
            );
            long expires = next.Max() + key.Window.Ticks;
            writes.Add((hash, value, expires));
        }
        await WriteAsync(writes, cancellationToken);
        return Result.Success();
    }

    /// <summary>
    /// Deletes rows whose every acquisition is outside its window. Call it
    /// outside a transaction, which would hold the lock of every deleted row.
    /// </summary>
    public async Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        long ticks = now.UtcTicks;
        IQueryable<ActionLimitRecord> purgeable = context
            .Set<ActionLimitRecord>()
            .Where(row => row.ExpiresUtcTicks <= ticks);
        int total = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string[] keys = await purgeable
                .OrderBy(row => row.ExpiresUtcTicks)
                .ThenBy(row => row.KeyHash)
                .Select(row => row.KeyHash)
                .Take(PurgeBatchSize)
                .ToArrayAsync(cancellationToken);
            if (keys.Length == 0)
            {
                return total;
            }
            // One row per statement, by primary key: a delete of the whole
            // batch may start from the expiry index and then wait on a row an
            // acquisition holds while that acquisition waits on the index, a
            // deadlock on SQL Server. Digest order, as acquisitions lock.
            // WindowTicks, always positive, is not in the expiry index, so
            // that index never serves the delete as cheaply as the key.
            Array.Sort(keys, StringComparer.Ordinal);
            foreach (string key in keys)
            {
                // The expiry again: a row renewed since the read stays.
                total += await purgeable
                    .Where(row => row.KeyHash == key && row.WindowTicks > 0)
                    .ExecuteDeleteAsync(cancellationToken);
            }
            if (keys.Length < PurgeBatchSize)
            {
                return total;
            }
        }
    }

    Task<int> IExpiredRowPurge.PurgeExpiredAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => PurgeAsync(now, cancellationToken);

    // Removes one acquisition recorded at acquiredAt from each key, in the
    // caller's transaction. A key without that acquisition is left as is.
    internal async Task ReleaseAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset acquiredAt,
        CancellationToken cancellationToken
    )
    {
        ActionLimits.Validate(keys);
        _ = context.Database.CurrentTransaction
            ?? throw new InvalidOperationException(
                "Release action limits inside the caller's transaction."
            );
        if (context.ChangeTracker.HasChanges())
        {
            throw new InvalidOperationException(
                "Release action limits before making other changes on the context."
            );
        }
        long ticks = acquiredAt.UtcTicks;
        List<(ActionLimitKey Key, string Hash)> locked = [];
        foreach (
            (ActionLimitKey key, string hash) in keys.Select(key =>
                    (key, KeyHash(key))
                )
                .OrderBy(item => item.Item2, StringComparer.Ordinal)
        )
        {
            if (await ClaimAsync(hash, cancellationToken) == 1)
            {
                locked.Add((key, hash));
            }
        }
        if (locked.Count == 0)
        {
            return;
        }
        Dictionary<string, string> stored = await ReadAsync(
            [.. locked.Select(item => item.Hash)],
            cancellationToken
        );
        var writes = new List<(string, string, long)>(locked.Count);
        foreach ((ActionLimitKey key, string hash) in locked)
        {
            List<long> events = [.. Parse(stored[hash])];
            if (!events.Remove(ticks))
            {
                continue;
            }
            string value = string.Join(
                ',',
                events.Select(item =>
                    item.ToString(CultureInfo.InvariantCulture)
                )
            );
            long expires =
                events.Count == 0 ? ticks : events.Max() + key.Window.Ticks;
            writes.Add((hash, value, expires));
        }
        await WriteAsync(writes, cancellationToken);
    }

    // Every row locked one by one in digest order, then read in one query;
    // a row this call inserted holds no events and is not read.
    private async Task<Dictionary<string, string>> LockAsync(
        IDbContextTransaction transaction,
        (ActionLimitKey Key, string Hash)[] ordered,
        CancellationToken cancellationToken
    )
    {
        var inserted = new Dictionary<string, string>(StringComparer.Ordinal);
        List<string> existing = [];
        foreach ((ActionLimitKey key, string hash) in ordered)
        {
            if (await LockAsync(transaction, key, hash, cancellationToken))
            {
                existing.Add(hash);
            }
            else
            {
                inserted[hash] = "";
            }
        }
        if (existing.Count == 0)
        {
            return inserted;
        }
        Dictionary<string, string> stored = await ReadAsync(
            existing,
            cancellationToken
        );
        foreach ((string hash, string events) in inserted)
        {
            stored[hash] = events;
        }
        return stored;
    }

    // True when an existing row is locked, false when this call inserted
    // it: the insert holds the row until the transaction ends. A concurrent
    // insert or a purge between the steps costs one more attempt.
    private async Task<bool> LockAsync(
        IDbContextTransaction transaction,
        ActionLimitKey key,
        string hash,
        CancellationToken cancellationToken
    )
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            if (await ClaimAsync(hash, cancellationToken) == 1)
            {
                return true;
            }
            if (await InsertAsync(transaction, key, hash, cancellationToken))
            {
                return false;
            }
        }
        throw new InvalidOperationException("Action limit row is unavailable.");
    }

    private Task<int> ClaimAsync(
        string hash,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<ActionLimitRecord>()
            .Where(row => row.KeyHash == hash)
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(
                        row => row.WindowTicks,
                        row => row.WindowTicks
                    ),
                cancellationToken
            );

    // The rows are locked, so they are all there. One parameter per hash
    // whatever collection mode the host chose: a primary key seek, never a
    // scan that waits on rows other acquisitions hold.
    private async Task<Dictionary<string, string>> ReadAsync(
        List<string> hashes,
        CancellationToken cancellationToken
    )
    {
        Dictionary<string, string> stored = await context
            .Set<ActionLimitRecord>()
            .AsNoTracking()
            .Where(row => EF.MultipleParameters(hashes).Contains(row.KeyHash))
            .Select(row => new { row.KeyHash, row.Events })
            .ToDictionaryAsync(
                row => row.KeyHash,
                row => row.Events,
                StringComparer.Ordinal,
                cancellationToken
            );
        return stored.Count == hashes.Count
            ? stored
            : throw new InvalidOperationException(
                "Action limit row is unavailable."
            );
    }

    // One SaveChanges for every row, one batch where the provider batches.
    // The rows are already locked, so the statement order takes no new lock.
    // A row the caller's context tracks is written by its own statement.
    private async Task WriteAsync(
        List<(string Hash, string Events, long Expires)> writes,
        CancellationToken cancellationToken
    )
    {
        if (writes.Count == 0)
        {
            return;
        }
        if (context.ChangeTracker.Entries<ActionLimitRecord>().Any())
        {
            foreach ((string hash, string value, long expires) in writes)
            {
                await context
                    .Set<ActionLimitRecord>()
                    .Where(row => row.KeyHash == hash)
                    .ExecuteUpdateAsync(
                        update =>
                            update
                                .SetProperty(row => row.Events, value)
                                .SetProperty(
                                    row => row.ExpiresUtcTicks,
                                    expires
                                ),
                        cancellationToken
                    );
            }
            return;
        }
        List<ActionLimitRecord> rows = [];
        bool automatic = context.Database.AutoSavepointsEnabled;
        context.Database.AutoSavepointsEnabled = false;
        try
        {
            foreach ((string hash, string value, long expires) in writes)
            {
                var row = new ActionLimitRecord
                {
                    KeyHash = hash,
                    Events = value,
                    ExpiresUtcTicks = expires,
                };
                rows.Add(row);
                EntityEntry<ActionLimitRecord> entry = context.Attach(row);
                entry.Property(item => item.Events).IsModified = true;
                entry.Property(item => item.ExpiresUtcTicks).IsModified = true;
            }
            await context.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            context.Database.AutoSavepointsEnabled = automatic;
            foreach (ActionLimitRecord row in rows)
            {
                context.Entry(row).State = EntityState.Detached;
            }
        }
    }

    private async Task<bool> InsertAsync(
        IDbContextTransaction transaction,
        ActionLimitKey key,
        string hash,
        CancellationToken cancellationToken
    )
    {
        // A failed INSERT aborts a PostgreSQL transaction unless it runs in a
        // savepoint; rolling back to it keeps the caller's transaction usable.
        // EF's own savepoint around SaveChanges would only repeat this one.
        await transaction.CreateSavepointAsync(Savepoint, cancellationToken);
        var row = new ActionLimitRecord
        {
            KeyHash = hash,
            Name = key.Name,
            WindowTicks = key.Window.Ticks,
        };
        context.Add(row);
        bool automatic = context.Database.AutoSavepointsEnabled;
        context.Database.AutoSavepointsEnabled = false;
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (DbUpdateException inserted)
        {
            // When the transaction itself is gone, for example a deadlock
            // victim, the rollback throws; the insert error is rethrown
            // instead, so a retrying execution strategy still sees it.
            try
            {
                await transaction.RollbackToSavepointAsync(
                    Savepoint,
                    cancellationToken
                );
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                ExceptionDispatchInfo.Throw(inserted);
            }
            return false;
        }
        finally
        {
            context.Database.AutoSavepointsEnabled = automatic;
            context.Entry(row).State = EntityState.Detached;
        }
    }

    private string KeyHash(ActionLimitKey key) =>
        ActionLimitDigest.KeyHash(
            _key,
            key.Name,
            key.Window.Ticks,
            key.Partition
        );

    private static IEnumerable<long> Parse(string events) =>
        events.Length == 0
            ? []
            : events
                .Split(',')
                .Select(value =>
                    long.Parse(value, CultureInfo.InvariantCulture)
                );

    private static int Seconds(long ticks) =>
        (int)
            Math.Min(
                int.MaxValue,
                (ticks + TimeSpan.TicksPerSecond - 1) / TimeSpan.TicksPerSecond
            );
}

public static class ActionLimiterRegistration
{
    /// <summary>Uses the scoped TContext, so acquisitions join its current transaction.</summary>
    public static IServiceCollection AddTasselliActionLimiter<TContext>(
        this IServiceCollection services,
        Action<ActionLimiterOptions> configure
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services
            .AddOptions<ActionLimiterOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "The action limit partition key needs at least 32 bytes."
            )
            .ValidateOnStart();
        services.TryAddScoped(provider => new EfActionLimiter<TContext>(
            provider.GetRequiredService<TContext>(),
            provider.GetRequiredService<IOptions<ActionLimiterOptions>>().Value
        ));
        services.TryAddScoped<IActionLimiter>(provider =>
            provider.GetRequiredService<EfActionLimiter<TContext>>()
        );
        return services;
    }

    /// <summary>
    /// Registers ICommittedActionLimiter on the IDbContextFactory of
    /// TContext. AddTasselliActionLimiter gives it the partition key; start
    /// fails without it.
    /// </summary>
    public static IServiceCollection AddTasselliCommittedActionLimiter<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<ActionLimiterOptions>()
            .Validate(
                options => options.IsValid(),
                "AddTasselliCommittedActionLimiter needs the partition key of AddTasselliActionLimiter."
            )
            .ValidateOnStart();
        services.TryAddScoped<ICommittedActionLimiter>(
            provider => new EfAuthenticationAttemptLimiter<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                provider
                    .GetRequiredService<IOptions<ActionLimiterOptions>>()
                    .Value
            )
        );
        return services;
    }
}
