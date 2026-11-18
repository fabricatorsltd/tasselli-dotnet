using System.Globalization;
using Fabricators.Application.Security.ActionLimits;
using Fabricators.Kernel.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Authentication.EntityFrameworkCore;

public sealed class ActionLimitRecord
{
    public string KeyHash { get; set; } = "";
    public string Name { get; set; } = "";
    public long WindowTicks { get; set; }
    public string Events { get; set; } = "";
    public long ExpiresUtcTicks { get; set; }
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
public sealed class EfActionLimiter<TContext>(TContext context) : IActionLimiter
    where TContext : DbContext
{
    public async Task<Result> TryAcquireAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    )
    {
        ActionLimits.Validate(keys);
        if (context.Database.CurrentTransaction is null)
        {
            throw new InvalidOperationException(
                "Acquire action limits inside the caller's transaction."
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
            string events = await LockAsync(key, hash, cancellationToken);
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

    private async Task<string> LockAsync(
        ActionLimitKey key,
        string hash,
        CancellationToken cancellationToken
    )
    {
        // A purge may delete the row between the insert and the lock.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            await context.Database.ExecuteSqlRawAsync(
                InsertSql(),
                [hash, key.Name, key.Window.Ticks, "", 0L],
                cancellationToken
            );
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
        }
        throw new InvalidOperationException("Action limit row is unavailable.");
    }

    private string InsertSql()
    {
        IEntityType entity = context.Model.FindEntityType(
            typeof(ActionLimitRecord)
        )
            ?? throw new InvalidOperationException(
                "Apply ActionLimitConfiguration to the context model."
            );
        string table = entity.GetTableName()!;
        string? schema = entity.GetSchema();
        var store = StoreObjectIdentifier.Table(table, schema);
        ISqlGenerationHelper sql = context.GetService<ISqlGenerationHelper>();
        string Column(string property) =>
            sql.DelimitIdentifier(
                entity.FindProperty(property)!.GetColumnName(store)!
            );
        return "INSERT INTO "
            + sql.DelimitIdentifier(table, schema)
            + " ("
            + string.Join(
                ", ",
                Column(nameof(ActionLimitRecord.KeyHash)),
                Column(nameof(ActionLimitRecord.Name)),
                Column(nameof(ActionLimitRecord.WindowTicks)),
                Column(nameof(ActionLimitRecord.Events)),
                Column(nameof(ActionLimitRecord.ExpiresUtcTicks))
            )
            + ") VALUES ({0}, {1}, {2}, {3}, {4}) ON CONFLICT DO NOTHING";
    }

    private static string KeyHash(ActionLimitKey key) =>
        AuthenticationRules.Hash(
            string.Join(
                '\0',
                "action-limit",
                key.Name,
                key.Window.Ticks.ToString(CultureInfo.InvariantCulture),
                key.Partition
            )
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
    public static IServiceCollection AddActionLimiter<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<IActionLimiter>(
            provider => new EfActionLimiter<TContext>(
                provider.GetRequiredService<TContext>()
            )
        );
        return services;
    }
}
