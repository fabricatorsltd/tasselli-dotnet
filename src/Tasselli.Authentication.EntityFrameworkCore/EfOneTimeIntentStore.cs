using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

public sealed class OneTimeIntentRecord
{
    public Guid Id { get; set; }
    public string Purpose { get; set; } = "";
    public string Authority { get; set; } = "";

    /// <summary>The lowercase "D" text of the subject's user id.</summary>
    public string UserId { get; set; } = "";
    public long CredentialVersion { get; set; }
    public string TokenHash { get; set; } = "";
    public long CreatedUtcTicks { get; set; }
    public long ExpiresUtcTicks { get; set; }
    public long? ConsumedUtcTicks { get; set; }
    public long? FinishedUtcTicks { get; set; }

    /// <summary>Email login links only; cleared at consumption.</summary>
    public string? Login { get; set; }
}

public sealed class OneTimeIntentConfiguration(string? schema = null)
    : IEntityTypeConfiguration<OneTimeIntentRecord>
{
    public void Configure(EntityTypeBuilder<OneTimeIntentRecord> builder)
    {
        builder.ToTable("one_time_intents", schema);
        builder.HasKey(row => row.Id);
        builder.Property(row => row.Id).ValueGeneratedNever();
        builder.Property(row => row.Purpose).IsRequired().HasMaxLength(64);
        builder.Property(row => row.Authority).IsRequired().HasMaxLength(128);
        builder.Property(row => row.UserId).IsRequired().HasMaxLength(256);
        builder.Property(row => row.TokenHash).IsRequired().HasMaxLength(64);
        builder.Property(row => row.Login).HasMaxLength(256);
        builder.HasIndex(row => row.ExpiresUtcTicks);
        // RevokeForSubjectAsync deletes by subject.
        builder.HasIndex(row => new { row.Authority, row.UserId });
    }
}

public sealed class EfOneTimeIntentStore<TContext>(
    IDbContextFactory<TContext> factory
) : IOneTimeIntentStore
    where TContext : DbContext
{
    public async Task AddAsync(
        OneTimeIntent intent,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(intent);
        if (
            intent.TokenHash.Length != 64
            || intent.ExpiresAt <= intent.CreatedAt
            || intent.ConsumedAt is not null
            || intent.FinishedAt is not null
            || intent.Login is { Length: 0 or > 256 }
        )
        {
            throw new ArgumentException("Invalid one-time intent.");
        }
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Add(
            new OneTimeIntentRecord
            {
                Id = intent.Id,
                Purpose = intent.Purpose,
                Authority = intent.Subject.Authority,
                UserId = AuthenticationRules.UserId(intent.Subject.UserId),
                CredentialVersion = intent.CredentialVersion,
                TokenHash = intent.TokenHash,
                CreatedUtcTicks = intent.CreatedAt.UtcTicks,
                ExpiresUtcTicks = intent.ExpiresAt.UtcTicks,
                Login = intent.Login,
            }
        );
        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task<OneTimeIntent?> FindAsync(
        Guid id,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        OneTimeIntentRecord? row = await context
            .Set<OneTimeIntentRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(value => value.Id == id, cancellationToken);
        // A row written before 0.29 may hold a user id that is not the
        // lowercase "D" text RevokeForSubjectAsync matches; it reads as gone,
        // so no intent survives a revocation that cannot see it.
        return
            row is null
            || !AuthenticationRules.IsCanonicalUserIdText(row.UserId)
            ? null
            : new(
                row.Id,
                row.Purpose,
                new AuthenticationSubject(
                    row.Authority,
                    Guid.ParseExact(row.UserId, "D")
                ),
                row.CredentialVersion,
                row.TokenHash,
                Utc(row.CreatedUtcTicks),
                Utc(row.ExpiresUtcTicks)
            )
            {
                ConsumedAt = row.ConsumedUtcTicks is { } consumed
                    ? Utc(consumed)
                    : null,
                FinishedAt = row.FinishedUtcTicks is { } finished
                    ? Utc(finished)
                    : null,
                Login = row.Login,
            };
    }

    public async Task<bool> TryConsumeAsync(
        Guid id,
        string tokenHash,
        string purpose,
        long credentialVersion,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        int changed = await context
            .Set<OneTimeIntentRecord>()
            .Where(row =>
                row.Id == id
                && row.TokenHash == tokenHash
                && row.Purpose == purpose
                && row.CredentialVersion == credentialVersion
                && row.ConsumedUtcTicks == null
                && row.ExpiresUtcTicks > ticks
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.ConsumedUtcTicks, ticks)
                        .SetProperty(row => row.Login, (string?)null),
                cancellationToken
            );
        return changed == 1;
    }

    public async Task<bool> TryFinishAsync(
        Guid id,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        int changed = await context
            .Set<OneTimeIntentRecord>()
            .Where(row =>
                row.Id == id
                && row.ConsumedUtcTicks != null
                && row.FinishedUtcTicks == null
            )
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(row => row.FinishedUtcTicks, ticks),
                cancellationToken
            );
        return changed == 1;
    }

    public async Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    )
    {
        long ticks = expiredBefore.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
            .Set<OneTimeIntentRecord>()
            .Where(row => row.ExpiresUtcTicks < ticks)
            .ExecuteDeleteAsync(cancellationToken);
    }

    public async Task<int> RevokeForSubjectAsync(
        AuthenticationSubject subject,
        string? purpose,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        string authority = subject.Authority;
        string userId = AuthenticationRules.UserId(subject.UserId);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<OneTimeIntentRecord> rows = context
            .Set<OneTimeIntentRecord>()
            .Where(row =>
                row.Authority == authority
                && row.UserId == userId
                && row.ConsumedUtcTicks == null
            );
        if (purpose is not null)
        {
            string family = purpose + ".";
            rows = rows.Where(row =>
                row.Purpose == purpose || row.Purpose.StartsWith(family)
            );
        }
        return await rows.ExecuteDeleteAsync(cancellationToken);
    }

    public async Task<bool> TryRevokeAsync(
        Guid id,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        int deleted = await context
            .Set<OneTimeIntentRecord>()
            .Where(row => row.Id == id && row.ConsumedUtcTicks == null)
            .ExecuteDeleteAsync(cancellationToken);
        return deleted == 1;
    }

    private static DateTimeOffset Utc(long ticks) => new(ticks, TimeSpan.Zero);
}

public static class OneTimeIntentStoreRegistration
{
    public static IServiceCollection AddTasselliOneTimeIntentStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<
            IOneTimeIntentStore,
            EfOneTimeIntentStore<TContext>
        >();
        return services;
    }
}
