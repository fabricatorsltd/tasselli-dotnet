using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Tasselli.Webhooks.EntityFrameworkCore;

/// <summary>Maps the inbound webhook receipts table, apart from the outbound tables.</summary>
public static class WebhookReceiptModelBuilderExtensions
{
    /// <summary>
    /// Maps webhook_receipts in the database the receipt store's context opens. No filter, check
    /// constraint, SQL default or foreign key; generate the migration with EF tooling. ApplyTasselliWebhooks
    /// does not map it.
    /// </summary>
    /// <param name="modelBuilder">The model builder of the context.</param>
    /// <param name="schema">The schema, or null for the default one.</param>
    /// <returns>The model builder.</returns>
    public static ModelBuilder ApplyTasselliWebhookReceipts(
        this ModelBuilder modelBuilder,
        string? schema = null
    )
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        return modelBuilder.ApplyConfiguration(
            new WebhookReceiptConfiguration(schema)
        );
    }
}

/// <summary>Registers the EF receipt store of inbound webhooks.</summary>
public static class WebhookReceiptRegistration
{
    /// <summary>
    /// Registers the receipt store on the host's IDbContextFactory of TContext, whose model applies
    /// ApplyTasselliWebhookReceipts, and a hosted purge that deletes expired receipts every hour. It does not
    /// use the tenant router: receipts belong to the receiver. Start fails without the context factory. A store
    /// registered before stays.
    /// </summary>
    /// <typeparam name="TContext">The context type.</typeparam>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliWebhookReceipts<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<EfWebhookReceiptStore<TContext>>();
        services.TryAddSingleton<IWebhookReceiptStore>(provider =>
            provider.GetRequiredService<EfWebhookReceiptStore<TContext>>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IHostedService,
                WebhookReceiptPurge<TContext>
            >()
        );
        return services;
    }
}

internal enum WebhookReceiptState
{
    Processing = 0,
    Processed = 1,
}

internal sealed class WebhookReceiptRecord
{
    // The lowercase hex SHA-256 of receiver, partition and id: the primary
    // key, so ids and partitions that differ only in case stay apart under
    // any collation, and the key stays under SQL Server's 900-byte limit.
    public string KeyHash { get; set; } = "";
    public string Receiver { get; set; } = "";
    public string Partition { get; set; } = "";
    public string ReceiptId { get; set; } = "";
    public WebhookReceiptState State { get; set; }
    public Guid LeaseToken { get; set; }
    public long LeaseExpiresUtcTicks { get; set; }
    public long CreatedUtcTicks { get; set; }

    // The window end of a processed receipt; for one being processed, a day
    // after its lease ends. The purge deletes rows past it.
    public long ExpiresUtcTicks { get; set; }

    public override string ToString() => "[webhook receipt record]";
}

internal sealed class WebhookReceiptConfiguration(string? schema = null)
    : IEntityTypeConfiguration<WebhookReceiptRecord>
{
    public const string Table = "webhook_receipts";

    public void Configure(EntityTypeBuilder<WebhookReceiptRecord> builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        WebhookColumns.Table(builder, schema, Table);
        builder.HasKey(row => row.KeyHash);
        builder
            .Property(row => row.KeyHash)
            .ValueGeneratedNever()
            .HasMaxLength(WebhookReceiptKeys.HashLength)
            .IsUnicode(false);
        builder
            .Property(row => row.Receiver)
            .IsRequired()
            .HasMaxLength(64)
            .IsUnicode(false);
        builder
            .Property(row => row.Partition)
            .IsRequired()
            .HasMaxLength(200)
            .IsUnicode(false);
        builder
            .Property(row => row.ReceiptId)
            .IsRequired()
            .HasMaxLength(256)
            .IsUnicode(false);
        builder.HasIndex(row => row.ExpiresUtcTicks);
    }
}

internal static class WebhookReceiptKeys
{
    public const int HashLength = 64;

    // Each part with its length first, so no two keys share a hash input.
    public static string Hash(WebhookReceiptKey key)
    {
        string text =
            key.Receiver.Length
            + ":"
            + key.Receiver
            + key.Partition.Length
            + ":"
            + key.Partition
            + key.Id.Length
            + ":"
            + key.Id;
        return Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(text))
        );
    }
}

// The receipt store on the host's context factory. The insert race is decided
// by the primary key; reclaim, complete and release are conditional
// statements keyed by the key hash and the lease token.
internal sealed class EfWebhookReceiptStore<TContext>(
    IDbContextFactory<TContext> factory,
    TimeProvider clock
) : IWebhookReceiptStore
    where TContext : DbContext
{
    internal static readonly TimeSpan StaleLease = TimeSpan.FromDays(1);

    private const int ClaimAttempts = 4;

    public async Task<WebhookReceiptClaim> ClaimAsync(
        WebhookReceiptKey key,
        TimeSpan lease,
        CancellationToken cancellationToken
    )
    {
        string hash = Check(key);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(
            lease,
            TimeSpan.Zero
        );
        for (int attempt = 0; attempt < ClaimAttempts; attempt++)
        {
            long now = clock.GetUtcNow().UtcTicks;
            var token = Guid.NewGuid();
            long leaseEnd = now + lease.Ticks;
            WebhookReceiptRecord? row;
            await using (
                TContext context = await factory.CreateDbContextAsync(
                    cancellationToken
                )
            )
            {
                row = await context
                    .Set<WebhookReceiptRecord>()
                    .AsNoTracking()
                    .SingleOrDefaultAsync(
                        item => item.KeyHash == hash,
                        cancellationToken
                    );
            }
            if (row is null)
            {
                if (
                    await InsertAsync(
                        key,
                        hash,
                        token,
                        now,
                        leaseEnd,
                        cancellationToken
                    )
                )
                {
                    return WebhookReceiptClaim.Claimed(token);
                }
                continue;
            }
            if (
                row.State == WebhookReceiptState.Processed
                && row.ExpiresUtcTicks > now
            )
            {
                return WebhookReceiptClaim.Processed;
            }
            if (
                row.State == WebhookReceiptState.Processing
                && row.LeaseExpiresUtcTicks > now
            )
            {
                return WebhookReceiptClaim.InProgress;
            }
            // An ended lease or an ended window: reclaimed by a statement that
            // repeats what the read found, so one of two racing claims wins.
            Guid previous = row.LeaseToken;
            WebhookReceiptState state = row.State;
            await using (
                TContext context = await factory.CreateDbContextAsync(
                    cancellationToken
                )
            )
            {
                IQueryable<WebhookReceiptRecord> found = context
                    .Set<WebhookReceiptRecord>()
                    .Where(item =>
                        item.KeyHash == hash
                        && item.LeaseToken == previous
                        && item.State == state
                    );
                found =
                    state == WebhookReceiptState.Processing
                        ? found.Where(item => item.LeaseExpiresUtcTicks <= now)
                        : found.Where(item => item.ExpiresUtcTicks <= now);
                int changed = await found.ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(
                                item => item.State,
                                WebhookReceiptState.Processing
                            )
                            .SetProperty(item => item.LeaseToken, token)
                            .SetProperty(
                                item => item.LeaseExpiresUtcTicks,
                                leaseEnd
                            )
                            .SetProperty(
                                item => item.ExpiresUtcTicks,
                                leaseEnd + StaleLease.Ticks
                            )
                            .SetProperty(item => item.CreatedUtcTicks, now),
                    cancellationToken
                );
                if (changed == 1)
                {
                    return WebhookReceiptClaim.Claimed(token);
                }
            }
        }
        throw new InvalidOperationException(
            "The webhook receipt changed under every claim attempt."
        );
    }

    public async Task CompleteAsync(
        WebhookReceiptKey key,
        Guid leaseToken,
        DateTimeOffset expires,
        CancellationToken cancellationToken
    )
    {
        string hash = Check(key);
        long until = expires.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await context
            .Set<WebhookReceiptRecord>()
            .Where(item =>
                item.KeyHash == hash
                && item.LeaseToken == leaseToken
                && item.State == WebhookReceiptState.Processing
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            item => item.State,
                            WebhookReceiptState.Processed
                        )
                        .SetProperty(item => item.ExpiresUtcTicks, until),
                cancellationToken
            );
    }

    public async Task ReleaseAsync(
        WebhookReceiptKey key,
        Guid leaseToken,
        CancellationToken cancellationToken
    )
    {
        string hash = Check(key);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await context
            .Set<WebhookReceiptRecord>()
            .Where(item =>
                item.KeyHash == hash
                && item.LeaseToken == leaseToken
                && item.State == WebhookReceiptState.Processing
            )
            .ExecuteDeleteAsync(cancellationToken);
    }

    // Deletes up to pages of 1,000 receipts past their expiry; answers the
    // number deleted.
    internal async Task<int> PurgeAsync(
        int pages,
        CancellationToken cancellationToken
    )
    {
        const int Page = 1000;
        int deleted = 0;
        for (int page = 0; page < pages; page++)
        {
            long now = clock.GetUtcNow().UtcTicks;
            await using TContext context = await factory.CreateDbContextAsync(
                cancellationToken
            );
            string[] hashes = await context
                .Set<WebhookReceiptRecord>()
                .AsNoTracking()
                .Where(item => item.ExpiresUtcTicks <= now)
                .OrderBy(item => item.ExpiresUtcTicks)
                .Select(item => item.KeyHash)
                .Take(Page)
                .ToArrayAsync(cancellationToken);
            if (hashes.Length == 0)
            {
                break;
            }
            // The expiry is repeated, so a receipt reclaimed in between stays.
            deleted += await context
                .Set<WebhookReceiptRecord>()
                .Where(item =>
                    hashes.Contains(item.KeyHash) && item.ExpiresUtcTicks <= now
                )
                .ExecuteDeleteAsync(cancellationToken);
            if (hashes.Length < Page)
            {
                break;
            }
        }
        return deleted;
    }

    private static string Check(WebhookReceiptKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!key.IsValid())
        {
            throw new ArgumentException(
                "Invalid webhook receipt key.",
                nameof(key)
            );
        }
        return WebhookReceiptKeys.Hash(key);
    }

    // False when another request inserted the same key first.
    private async Task<bool> InsertAsync(
        WebhookReceiptKey key,
        string hash,
        Guid token,
        long now,
        long leaseEnd,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context
            .Set<WebhookReceiptRecord>()
            .Add(
                new WebhookReceiptRecord
                {
                    KeyHash = hash,
                    Receiver = key.Receiver,
                    Partition = key.Partition,
                    ReceiptId = key.Id,
                    State = WebhookReceiptState.Processing,
                    LeaseToken = token,
                    LeaseExpiresUtcTicks = leaseEnd,
                    CreatedUtcTicks = now,
                    ExpiresUtcTicks = leaseEnd + StaleLease.Ticks,
                }
            );
        try
        {
            await context.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (DbUpdateException)
        {
            // The primary key decided the race; the caller reads again.
            return false;
        }
    }
}

// Deletes expired receipts every hour: processed ones past their window, and
// ones being processed whose lease ended more than a day ago. A pass that
// fails is logged and the next one runs.
internal sealed class WebhookReceiptPurge<TContext>(
    EfWebhookReceiptStore<TContext> store,
    TimeProvider clock,
    ILogger<WebhookReceiptPurge<TContext>> logger
) : BackgroundService
    where TContext : DbContext
{
    internal static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    private const int Pages = 100;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield();
        using var timer = new PeriodicTimer(Interval, clock);
        do
        {
            try
            {
                await store.PurgeAsync(Pages, stoppingToken);
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !stoppingToken.IsCancellationRequested
                )
            {
                logger.LogError(
                    "The webhook receipt purge failed with {ErrorType}.",
                    error.GetType().Name
                );
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }
}
