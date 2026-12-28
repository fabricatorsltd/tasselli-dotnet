using System.Data;
using System.Data.Common;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Storage;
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

    /// <summary>The login or the address a link was requested for; cleared at consumption.</summary>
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
    private const string Savepoint = "tasselli_one_time_intent";
    private const int ReplaceAttempts = 3;

    // The keys one purge query reads at most.
    internal int PurgeBatchSize { get; init; } = 500;

    public async Task AddAsync(
        OneTimeIntent intent,
        CancellationToken cancellationToken
    )
    {
        OneTimeIntentRecord row = Record(intent);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Add(row);
        await context.SaveChangesAsync(cancellationToken);
    }

    public async Task ReplaceForSubjectAsync(
        OneTimeIntent intent,
        string purpose,
        CancellationToken cancellationToken
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(purpose);
        Record(intent);
        if (
            intent.Purpose != purpose
            && !intent.Purpose.StartsWith(
                purpose + ".",
                StringComparison.Ordinal
            )
        )
        {
            throw new ArgumentException("Invalid one-time intent.");
        }
        await using TContext strategy = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IExecutionStrategy execution =
            strategy.Database.CreateExecutionStrategy();
        // Without a retrying strategy a deadlock victim, which SQL Server
        // picks when a revocation of the same subject scans into this
        // transaction, is retried here: the replacement is idempotent, a
        // retry after a lost commit deletes the intent it added before.
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                await execution.ExecuteAsync(async () =>
                {
                    await using TContext context =
                        await factory.CreateDbContextAsync(cancellationToken);
                    // Read committed whatever the server default, so a stricter
                    // PostgreSQL default cannot fail the replacement on a
                    // serialization conflict.
                    await using IDbContextTransaction transaction =
                        await context.Database.BeginTransactionAsync(
                            IsolationLevel.ReadCommitted,
                            cancellationToken
                        );
                    Guid slot = await LockAsync(
                        context,
                        transaction,
                        intent,
                        purpose,
                        cancellationToken
                    );
                    string pointer = await context
                        .Set<OneTimeIntentRecord>()
                        .AsNoTracking()
                        .Where(row => row.Id == slot)
                        .Select(row => row.TokenHash)
                        .SingleAsync(cancellationToken);
                    if (
                        Guid.TryParseExact(
                            pointer[..32],
                            "N",
                            out Guid previous
                        )
                    )
                    {
                        await context
                            .Set<OneTimeIntentRecord>()
                            .Where(row =>
                                row.Id == previous
                                && row.ConsumedUtcTicks == null
                            )
                            .ExecuteDeleteAsync(cancellationToken);
                    }
                    context.Add(Record(intent));
                    await context.SaveChangesAsync(cancellationToken);
                    string next = intent.Id.ToString("N") + new string('-', 32);
                    await context
                        .Set<OneTimeIntentRecord>()
                        .Where(row => row.Id == slot)
                        .ExecuteUpdateAsync(
                            update =>
                                update.SetProperty(row => row.TokenHash, next),
                            cancellationToken
                        );
                    await transaction.CommitAsync(cancellationToken);
                });
                return;
            }
            catch (Exception error)
                when (!execution.RetriesOnFailure
                    && attempt < ReplaceAttempts
                    && IsDatabaseFailure(error)
                    && !cancellationToken.IsCancellationRequested
                ) { }
        }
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
        IQueryable<OneTimeIntentRecord> purgeable = context
            .Set<OneTimeIntentRecord>()
            .Where(row => row.ExpiresUtcTicks < ticks);
        int total = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Guid[] keys = await purgeable
                .OrderBy(row => row.ExpiresUtcTicks)
                .ThenBy(row => row.Id)
                .Select(row => row.Id)
                .Take(PurgeBatchSize)
                .ToArrayAsync(cancellationToken);
            if (keys.Length == 0)
            {
                return total;
            }
            // One row per statement, by primary key. A replacement renews an
            // expired slot row and then deletes the intent it points to: a
            // delete of the whole batch may hold that intent and wait on the
            // slot, or start from the expiry index and wait on a row whose
            // replacement waits on the index, a deadlock.
            // CreatedUtcTicks, never negative, is not in the expiry index, so
            // that index never serves the delete as cheaply as the key.
            foreach (Guid key in keys)
            {
                // The expiry again: a row renewed since the read stays.
                total += await purgeable
                    .Where(row => row.Id == key && row.CreatedUtcTicks >= 0)
                    .ExecuteDeleteAsync(cancellationToken);
            }
            if (keys.Length < PurgeBatchSize)
            {
                return total;
            }
        }
    }

    public async Task<int> RevokeForSubjectAsync(
        AuthenticationSubject subject,
        string? purpose,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await Outstanding(
                context,
                subject.Authority,
                AuthenticationRules.UserId(subject.UserId),
                purpose
            )
            .ExecuteDeleteAsync(cancellationToken);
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

    // A provider error, possibly wrapped by EF or by a non-retrying strategy
    // that recognized it as transient.
    private static bool IsDatabaseFailure(Exception? error)
    {
        for (; error is not null; error = error.InnerException)
        {
            if (error is DbException)
            {
                return true;
            }
        }
        return false;
    }

    private static OneTimeIntentRecord Record(OneTimeIntent intent)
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
        return new OneTimeIntentRecord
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
        };
    }

    // The subject's unconsumed intents of purpose and its family, or of every
    // purpose when purpose is null.
    private static IQueryable<OneTimeIntentRecord> Outstanding(
        TContext context,
        string authority,
        string userId,
        string? purpose
    )
    {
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
        return rows;
    }

    // Replacements for one subject and purpose queue on a slot row: locked
    // by an update of its primary key, or inserted and locked again. Every
    // statement of a replacement is a primary-key seek or an insert, so
    // replacements of different subjects never wait for each other, whatever
    // plan a subject query would get. The slot points to the intent the last
    // replacement added: its token hash is that id followed by dashes, or
    // only dashes, which no secret hashes to. It is stored consumed and
    // finished, so revocation, redemption and FinishAsync never touch it; it
    // expires with the intent it points to, for PurgeAsync, and the subject
    // erasure deletes it with the subject's other rows.
    private static async Task<Guid> LockAsync(
        TContext context,
        IDbContextTransaction transaction,
        OneTimeIntent intent,
        string purpose,
        CancellationToken cancellationToken
    )
    {
        string userId = AuthenticationRules.UserId(intent.Subject.UserId);
        Guid id = new(
            SHA256.HashData(
                Encoding.UTF8.GetBytes(
                    "one-time-intent-slot\0"
                        + intent.Subject.Authority
                        + "\0"
                        + userId
                        + "\0"
                        + purpose
                )
            )[..16]
        );
        long expires = intent.ExpiresAt.UtcTicks;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            int claimed = await context
                .Set<OneTimeIntentRecord>()
                .Where(row => row.Id == id)
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(row => row.ExpiresUtcTicks, expires),
                    cancellationToken
                );
            if (claimed == 1)
            {
                return id;
            }
            // A failed INSERT aborts a PostgreSQL transaction unless it runs
            // in a savepoint.
            await transaction.CreateSavepointAsync(
                Savepoint,
                cancellationToken
            );
            var row = new OneTimeIntentRecord
            {
                Id = id,
                Purpose = purpose,
                Authority = intent.Subject.Authority,
                UserId = userId,
                TokenHash = new string('-', 64),
                CreatedUtcTicks = intent.CreatedAt.UtcTicks,
                ExpiresUtcTicks = expires,
                ConsumedUtcTicks = intent.CreatedAt.UtcTicks,
                FinishedUtcTicks = intent.CreatedAt.UtcTicks,
            };
            context.Add(row);
            try
            {
                await context.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException inserted)
            {
                // A concurrent insert of the slot: roll back to the
                // savepoint and lock it. When the transaction itself is gone,
                // for example a deadlock victim, the rollback throws; the
                // insert error is rethrown instead, so a retrying execution
                // strategy still sees a transient failure.
                try
                {
                    await transaction.RollbackToSavepointAsync(
                        Savepoint,
                        cancellationToken
                    );
                }
                catch (Exception)
                    when (!cancellationToken.IsCancellationRequested)
                {
                    ExceptionDispatchInfo.Throw(inserted);
                }
            }
            finally
            {
                context.Entry(row).State = EntityState.Detached;
            }
        }
        throw new InvalidOperationException(
            "One-time intent slot row is unavailable."
        );
    }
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
        services.AddOneTimeIntentRecovery<TContext>();
        return services;
    }
}
