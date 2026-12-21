using System.Collections.Immutable;
using System.Globalization;
using System.Runtime.ExceptionServices;
using Microsoft.EntityFrameworkCore;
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
) : IActionLimiter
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
        long[][] live = new long[ordered.Length][];
        long wait = 0;
        ActionLimitKey? denied = null;
        for (int i = 0; i < ordered.Length; i++)
        {
            (ActionLimitKey key, string hash) = ordered[i];
            string events = await LockAsync(
                transaction,
                key,
                hash,
                cancellationToken
            );
            long start = ticks - key.Window.Ticks;
            live[i] = [.. Parse(events).Where(value => value > start).Order()];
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
        for (int i = 0; i < ordered.Length; i++)
        {
            (ActionLimitKey key, string hash) = ordered[i];
            long[] next = [.. live[i], ticks];
            string value = string.Join(
                ',',
                next.Select(item => item.ToString(CultureInfo.InvariantCulture))
            );
            long expires = next.Max() + key.Window.Ticks;
            await context
                .Set<ActionLimitRecord>()
                .Where(row => row.KeyHash == hash)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.Events, value)
                            .SetProperty(row => row.ExpiresUtcTicks, expires),
                    cancellationToken
                );
        }
        return Result.Success();
    }

    /// <summary>Deletes rows whose every acquisition is outside its window.</summary>
    public Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        long ticks = now.UtcTicks;
        return context
            .Set<ActionLimitRecord>()
            .Where(row => row.ExpiresUtcTicks <= ticks)
            .ExecuteDeleteAsync(cancellationToken);
    }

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
        long ticks = acquiredAt.UtcTicks;
        foreach (
            (ActionLimitKey key, string hash) in keys.Select(key =>
                    (key, KeyHash(key))
                )
                .OrderBy(item => item.Item2, StringComparer.Ordinal)
        )
        {
            int claimed = await context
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
            if (claimed == 0)
            {
                continue;
            }
            List<long> events =
            [
                .. Parse(
                    await context
                        .Set<ActionLimitRecord>()
                        .AsNoTracking()
                        .Where(row => row.KeyHash == hash)
                        .Select(row => row.Events)
                        .SingleAsync(cancellationToken)
                ),
            ];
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
            await context
                .Set<ActionLimitRecord>()
                .Where(row => row.KeyHash == hash)
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.Events, value)
                            .SetProperty(row => row.ExpiresUtcTicks, expires),
                    cancellationToken
                );
        }
    }

    private async Task<string> LockAsync(
        IDbContextTransaction transaction,
        ActionLimitKey key,
        string hash,
        CancellationToken cancellationToken
    )
    {
        // Lock, or insert and lock again. A concurrent insert or a purge between
        // the steps costs one more attempt.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            int claimed = await context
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
            if (claimed == 1)
            {
                return await context
                    .Set<ActionLimitRecord>()
                    .AsNoTracking()
                    .Where(row => row.KeyHash == hash)
                    .Select(row => row.Events)
                    .SingleAsync(cancellationToken);
            }
            await InsertAsync(transaction, key, hash, cancellationToken);
        }
        throw new InvalidOperationException("Action limit row is unavailable.");
    }

    private async Task InsertAsync(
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
}
