using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>One fixed-provider OIDC login intent, between the begin POST and the callback.</summary>
public sealed class OidcLoginIntentRecord
{
    public string Id { get; set; } = "";
    public string ProviderId { get; set; } = "";
    public string BrowserBindingHash { get; set; } = "";

    /// <summary>The subject key of a reauthentication context, for the subject erasure; null otherwise.</summary>
    public string? AccountKey { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long ExpiresUtcTicks { get; set; }
    public long? ConsumedUtcTicks { get; set; }

    // The product context as JSON, written once at create.
    public string Context { get; set; } = "";
}

/// <summary>One runtime provider login intent, bound to the exact provider configuration.</summary>
public sealed class ExternalLoginIntentRecord
{
    public string Id { get; set; } = "";
    public string TenantId { get; set; } = "";
    public string ProviderId { get; set; } = "";
    public string DriverId { get; set; } = "";
    public string ClientNamespace { get; set; } = "";
    public string Revision { get; set; } = "";
    public string Fingerprint { get; set; } = "";
    public string BrowserBindingHash { get; set; } = "";

    /// <summary>The subject key of a reauthentication context, for the subject erasure; null otherwise.</summary>
    public string? AccountKey { get; set; }
    public long CreatedUtcTicks { get; set; }
    public long ExpiresUtcTicks { get; set; }
    public long? ConsumedUtcTicks { get; set; }

    // The product context as JSON, written once at create.
    public string Context { get; set; } = "";
}

public sealed class OidcLoginIntentConfiguration(string? schema = null)
    : IEntityTypeConfiguration<OidcLoginIntentRecord>
{
    public void Configure(EntityTypeBuilder<OidcLoginIntentRecord> builder)
    {
        builder.ToTable("authentication_oidc_login_intents", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever().HasMaxLength(64);
        builder.Property(row => row.ProviderId).IsRequired().HasMaxLength(64);
        builder
            .Property(row => row.BrowserBindingHash)
            .IsRequired()
            .HasMaxLength(128);
        builder.Property(row => row.AccountKey).HasMaxLength(64);
        builder.Property(row => row.Context).IsRequired().HasMaxLength(4000);
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder.HasIndex(row => row.AccountKey);
    }
}

public sealed class ExternalLoginIntentConfiguration(string? schema = null)
    : IEntityTypeConfiguration<ExternalLoginIntentRecord>
{
    public void Configure(EntityTypeBuilder<ExternalLoginIntentRecord> builder)
    {
        builder.ToTable("authentication_external_login_intents", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever().HasMaxLength(64);
        builder.Property(row => row.TenantId).IsRequired().HasMaxLength(128);
        builder.Property(row => row.ProviderId).IsRequired().HasMaxLength(64);
        builder.Property(row => row.DriverId).IsRequired().HasMaxLength(64);
        builder
            .Property(row => row.ClientNamespace)
            .IsRequired()
            .HasMaxLength(128);
        builder.Property(row => row.Revision).IsRequired().HasMaxLength(128);
        builder.Property(row => row.Fingerprint).IsRequired().HasMaxLength(128);
        builder
            .Property(row => row.BrowserBindingHash)
            .IsRequired()
            .HasMaxLength(128);
        builder.Property(row => row.AccountKey).HasMaxLength(64);
        builder.Property(row => row.Context).IsRequired().HasMaxLength(4000);
        builder.HasIndex(row => row.ExpiresUtcTicks);
        builder.HasIndex(row => row.AccountKey);
    }
}

/// <summary>
/// IOidcLoginIntentStore on authentication_oidc_login_intents. The row is
/// read by id and matched in memory with ordinal comparisons, so a
/// case-insensitive collation never widens the match and a mismatch consumes
/// nothing; the consumption is one conditional UPDATE on the unconsumed,
/// unexpired row, so concurrent callers have one winner on SQLite, PostgreSQL
/// and SQL Server alike. A consumed or expired intent never returns again.
/// </summary>
public sealed class EfOidcLoginIntentStore<TContext>(
    IDbContextFactory<TContext> factory
) : IOidcLoginIntentStore, IExpiredRowPurge
    where TContext : DbContext
{
    /// <summary>Rows each purge statement deletes at most, 1 to 1000; 500 by default.</summary>
    public int PurgeBatchSize
    {
        get;
        init => field = LoginIntentRows.BatchSize(value);
    } = 500;

    public async Task CreateAsync(
        OidcLoginIntent intent,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(intent);
        LoginIntentRows.Check(
            intent.Id,
            intent.BrowserBindingHash,
            intent.Context,
            intent.CreatedAt,
            intent.ExpiresAt
        );
        LoginIntentRows.Check(intent.ProviderId, 64);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Add(
            new OidcLoginIntentRecord
            {
                Id = intent.Id,
                ProviderId = intent.ProviderId,
                BrowserBindingHash = intent.BrowserBindingHash,
                AccountKey = LoginIntentRows.AccountKey(intent.Context),
                CreatedUtcTicks = intent.CreatedAt.UtcTicks,
                ExpiresUtcTicks = intent.ExpiresAt.UtcTicks,
                Context = LoginIntentRows.Write(intent.Context),
            }
        );
        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task<OidcLoginIntent?> TryConsumeAsync(
        string intentId,
        string providerId,
        string browserBindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (
            !LoginIntentRows.Valid(intentId, 64)
            || providerId is null
            || browserBindingHash is null
        )
        {
            return null;
        }
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        DbSet<OidcLoginIntentRecord> rows =
            context.Set<OidcLoginIntentRecord>();
        OidcLoginIntentRecord? row = await rows.AsNoTracking()
            .SingleOrDefaultAsync(
                value => value.Id == intentId,
                cancellationToken
            );
        if (
            row is null
            || !LoginIntentRows.Same(row.Id, intentId)
            || !LoginIntentRows.Same(row.ProviderId, providerId)
            || !LoginIntentRows.Same(row.BrowserBindingHash, browserBindingHash)
            || row.ConsumedUtcTicks is not null
            || row.CreatedUtcTicks > ticks
            || row.ExpiresUtcTicks <= ticks
        )
        {
            return null;
        }
        string id = row.Id;
        int changed = await rows.Where(value =>
                value.Id == id
                && value.ConsumedUtcTicks == null
                && value.ExpiresUtcTicks > ticks
            )
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(value => value.ConsumedUtcTicks, ticks),
                cancellationToken
            );
        return changed != 1
            ? null
            : new(
                row.Id,
                row.ProviderId,
                row.BrowserBindingHash,
                LoginIntentRows.Read(row.Context),
                LoginIntentRows.Instant(row.CreatedUtcTicks),
                LoginIntentRows.Instant(row.ExpiresUtcTicks)
            );
    }

    /// <summary>Deletes intents that expired before expiredBefore, consumed or not, in batches of PurgeBatchSize; cancellation stops between batches.</summary>
    public async Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    )
    {
        long ticks = expiredBefore.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<OidcLoginIntentRecord> purgeable = context
            .Set<OidcLoginIntentRecord>()
            .Where(row => row.ExpiresUtcTicks < ticks);
        int total = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string[] ids = await purgeable
                .OrderBy(row => row.ExpiresUtcTicks)
                .ThenBy(row => row.Id)
                .Select(row => row.Id)
                .Take(PurgeBatchSize)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0)
            {
                return total;
            }
            total += await purgeable
                .Where(row => ids.Contains(row.Id))
                .ExecuteDeleteAsync(cancellationToken);
            if (ids.Length < PurgeBatchSize)
            {
                return total;
            }
        }
    }

    Task<int> IExpiredRowPurge.PurgeExpiredAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => PurgeAsync(now, cancellationToken);

    public override string ToString() => "[OIDC login intent store]";
}

/// <summary>
/// IExternalLoginIntentStore on authentication_external_login_intents: the
/// same one-winner consumption as EfOidcLoginIntentStore, matching the
/// complete provider binding (tenant, provider, driver, client namespace,
/// revision and fingerprint) and the browser binding before it consumes.
/// </summary>
public sealed class EfExternalLoginIntentStore<TContext>(
    IDbContextFactory<TContext> factory
) : IExternalLoginIntentStore, IExpiredRowPurge
    where TContext : DbContext
{
    /// <summary>Rows each purge statement deletes at most, 1 to 1000; 500 by default.</summary>
    public int PurgeBatchSize
    {
        get;
        init => field = LoginIntentRows.BatchSize(value);
    } = 500;

    public async Task CreateAsync(
        ExternalLoginIntent intent,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(intent);
        ArgumentNullException.ThrowIfNull(intent.Provider);
        ArgumentNullException.ThrowIfNull(intent.Provider.Key);
        LoginIntentRows.Check(
            intent.Id,
            intent.BrowserBindingHash,
            intent.Context,
            intent.CreatedAt,
            intent.ExpiresAt
        );
        ExternalProviderBinding provider = intent.Provider;
        if (
            provider.Key.TenantId is null
            || provider.Key.TenantId.Length > 128
            || provider.Key.TenantId.Any(char.IsControl)
        )
        {
            throw new ArgumentException(
                "Invalid login intent.",
                nameof(intent)
            );
        }
        LoginIntentRows.Check(provider.Key.ProviderId, 64);
        LoginIntentRows.Check(provider.DriverId, 64);
        LoginIntentRows.Check(provider.ClientNamespace, 128);
        LoginIntentRows.Check(provider.Revision, 128);
        LoginIntentRows.Check(provider.Fingerprint, 128);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Add(
            new ExternalLoginIntentRecord
            {
                Id = intent.Id,
                TenantId = provider.Key.TenantId,
                ProviderId = provider.Key.ProviderId,
                DriverId = provider.DriverId,
                ClientNamespace = provider.ClientNamespace,
                Revision = provider.Revision,
                Fingerprint = provider.Fingerprint,
                BrowserBindingHash = intent.BrowserBindingHash,
                AccountKey = LoginIntentRows.AccountKey(intent.Context),
                CreatedUtcTicks = intent.CreatedAt.UtcTicks,
                ExpiresUtcTicks = intent.ExpiresAt.UtcTicks,
                Context = LoginIntentRows.Write(intent.Context),
            }
        );
        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task<ExternalLoginIntent?> TryConsumeAsync(
        string intentId,
        ExternalProviderBinding provider,
        string browserBindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (
            !LoginIntentRows.Valid(intentId, 64)
            || provider?.Key is null
            || browserBindingHash is null
        )
        {
            return null;
        }
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        DbSet<ExternalLoginIntentRecord> rows =
            context.Set<ExternalLoginIntentRecord>();
        ExternalLoginIntentRecord? row = await rows.AsNoTracking()
            .SingleOrDefaultAsync(
                value => value.Id == intentId,
                cancellationToken
            );
        if (
            row is null
            || !LoginIntentRows.Same(row.Id, intentId)
            || !LoginIntentRows.Same(row.TenantId, provider.Key.TenantId)
            || !LoginIntentRows.Same(row.ProviderId, provider.Key.ProviderId)
            || !LoginIntentRows.Same(row.DriverId, provider.DriverId)
            || !LoginIntentRows.Same(
                row.ClientNamespace,
                provider.ClientNamespace
            )
            || !LoginIntentRows.Same(row.Revision, provider.Revision)
            || !LoginIntentRows.Same(row.Fingerprint, provider.Fingerprint)
            || !LoginIntentRows.Same(row.BrowserBindingHash, browserBindingHash)
            || row.ConsumedUtcTicks is not null
            || row.CreatedUtcTicks > ticks
            || row.ExpiresUtcTicks <= ticks
        )
        {
            return null;
        }
        string id = row.Id;
        int changed = await rows.Where(value =>
                value.Id == id
                && value.ConsumedUtcTicks == null
                && value.ExpiresUtcTicks > ticks
            )
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(value => value.ConsumedUtcTicks, ticks),
                cancellationToken
            );
        return changed != 1
            ? null
            : new(
                row.Id,
                new(
                    new(row.TenantId, row.ProviderId),
                    row.DriverId,
                    row.ClientNamespace,
                    row.Revision,
                    row.Fingerprint
                ),
                row.BrowserBindingHash,
                LoginIntentRows.Read(row.Context),
                LoginIntentRows.Instant(row.CreatedUtcTicks),
                LoginIntentRows.Instant(row.ExpiresUtcTicks)
            );
    }

    /// <summary>Deletes intents that expired before expiredBefore, consumed or not, in batches of PurgeBatchSize; cancellation stops between batches.</summary>
    public async Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    )
    {
        long ticks = expiredBefore.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<ExternalLoginIntentRecord> purgeable = context
            .Set<ExternalLoginIntentRecord>()
            .Where(row => row.ExpiresUtcTicks < ticks);
        int total = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string[] ids = await purgeable
                .OrderBy(row => row.ExpiresUtcTicks)
                .ThenBy(row => row.Id)
                .Select(row => row.Id)
                .Take(PurgeBatchSize)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0)
            {
                return total;
            }
            total += await purgeable
                .Where(row => ids.Contains(row.Id))
                .ExecuteDeleteAsync(cancellationToken);
            if (ids.Length < PurgeBatchSize)
            {
                return total;
            }
        }
    }

    Task<int> IExpiredRowPurge.PurgeExpiredAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => PurgeAsync(now, cancellationToken);

    public override string ToString() => "[external login intent store]";
}

public static class LoginIntentStoreRegistration
{
    /// <summary>
    /// EfOidcLoginIntentStore as IOidcLoginIntentStore on TContext, which must
    /// apply OidcLoginIntentConfiguration. AddTasselliIdentityCleanup deletes
    /// expired rows; without it, call PurgeAsync on a schedule.
    /// </summary>
    public static IServiceCollection AddTasselliOidcLoginIntentStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<IOidcLoginIntentStore>(
            provider => new EfOidcLoginIntentStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>()
            )
        );
        services.AddOidcLoginIntentRecovery<TContext>();
        return services;
    }

    /// <summary>
    /// EfExternalLoginIntentStore as IExternalLoginIntentStore on TContext,
    /// which must apply ExternalLoginIntentConfiguration.
    /// AddTasselliIdentityCleanup deletes expired rows; without it, call
    /// PurgeAsync on a schedule.
    /// </summary>
    public static IServiceCollection AddTasselliExternalLoginIntentStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<IExternalLoginIntentStore>(
            provider => new EfExternalLoginIntentStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>()
            )
        );
        services.AddExternalLoginIntentRecovery<TContext>();
        return services;
    }
}

internal static class LoginIntentRows
{
    public static int BatchSize(int value) =>
        value is >= 1 and <= 1000
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value));

    public static bool Valid(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);

    public static void Check(string? value, int maximum)
    {
        if (!Valid(value, maximum))
        {
            throw new ArgumentException("Invalid login intent.");
        }
    }

    public static void Check(
        string id,
        string browserBindingHash,
        OidcLoginContext context,
        DateTimeOffset createdAt,
        DateTimeOffset expiresAt
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        Check(id, 64);
        Check(browserBindingHash, 128);
        if (expiresAt <= createdAt)
        {
            throw new ArgumentException("Invalid login intent.");
        }
    }

    public static bool Same(string stored, string given) =>
        string.Equals(stored, given, StringComparison.Ordinal);

    public static string? AccountKey(OidcLoginContext context) =>
        context.Reauthentication?.Subject is { } subject
            ? AuthenticationRules.SubjectKey(subject)
            : null;

    public static string Write(OidcLoginContext context)
    {
        string json = JsonSerializer.Serialize(context);
        return json.Length <= 4000
            ? json
            : throw new ArgumentException(
                "The login intent context is too large."
            );
    }

    public static OidcLoginContext Read(string json) =>
        JsonSerializer.Deserialize<OidcLoginContext>(json)
        ?? throw new InvalidOperationException(
            "Login intent state is invalid."
        );

    public static DateTimeOffset Instant(long ticks) =>
        new(ticks, TimeSpan.Zero);
}
