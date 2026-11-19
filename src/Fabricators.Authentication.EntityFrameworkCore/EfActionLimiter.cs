using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Security.ActionLimits;
using Fabricators.Kernel.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication.EntityFrameworkCore;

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

    private string KeyHash(ActionLimitKey key) =>
        Convert.ToHexStringLower(
            HMACSHA256.HashData(
                _key,
                Encoding.UTF8.GetBytes(
                    string.Join(
                        '\0',
                        "action-limit",
                        key.Name,
                        key.Window.Ticks.ToString(CultureInfo.InvariantCulture),
                        key.Partition
                    )
                )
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
        services.TryAddScoped<IActionLimiter>(
            provider => new EfActionLimiter<TContext>(
                provider.GetRequiredService<TContext>(),
                provider
                    .GetRequiredService<IOptions<ActionLimiterOptions>>()
                    .Value
            )
        );
        return services;
    }
}
