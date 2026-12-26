using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>
/// ILoginContinuationStore on authentication_login_continuations. The
/// immutable fields are one protected payload written at create; every later
/// change is one conditional UPDATE, so concurrent callers have one winner on
/// SQLite, PostgreSQL and SQL Server alike.
/// </summary>
public sealed class EfLoginContinuationStore<TContext>(
    IDbContextFactory<TContext> factory,
    IAuthenticationStateProtector protector
) : ILoginContinuationStore, ILoginContinuationShortcuts
    where TContext : DbContext
{
    /// <summary>Rows each purge statement deletes at most, 1 to 1000; 500 by default.</summary>
    public int PurgeBatchSize
    {
        get;
        init =>
            field = value is >= 1 and <= 1000
                ? value
                : throw new ArgumentOutOfRangeException(nameof(PurgeBatchSize));
    } = 500;

    internal EfStrongAuthenticationStore<TContext>? Accounts { get; init; }

    public Task CreateAsync(
        LoginContinuation continuation,
        CancellationToken cancellationToken
    ) => CreateAsync(continuation, false, cancellationToken);

    Task ILoginContinuationShortcuts.CreateAsync(
        LoginContinuation continuation,
        bool accountExists,
        CancellationToken cancellationToken
    ) => CreateAsync(continuation, accountExists, cancellationToken);

    public async Task<LoginContinuation?> FindAsync(
        Guid id,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        LoginContinuationRecord? row = await context
            .Set<LoginContinuationRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(value => value.Id == id, cancellationToken);
        if (row is null)
        {
            return null;
        }
        Payload payload = JsonSerializer.Deserialize<Payload>(
            protector.Unprotect(Purpose(row.Id), row.ProtectedPayload)
        ) ?? throw InvalidState();
        if (AuthenticationRules.SubjectKey(payload.Subject) != row.AccountKey)
        {
            throw InvalidState();
        }
        return new(
            row.Id,
            row.TokenHash,
            payload.Subject,
            payload.ApplicationId,
            row.BindingHash,
            payload.PrimaryMethod,
            payload.VerifiedAt,
            payload.Epoch,
            payload.Methods,
            Instant(row.CreatedUtcTicks),
            Instant(row.ExpiresUtcTicks)
        )
        {
            Version = row.Version,
            Attempts = row.Attempts,
            ChallengeId = row.ChallengeId,
            ReserveRequestHash = row.ReserveRequestHash,
            ReservedAt = row.ReserveUtcTicks is { } reserved
                ? Instant(reserved)
                : null,
            Persistent = payload.Persistent,
            ProductContext = payload.ProductContext,
            ExternalIdentity = payload.ExternalIdentity,
            EmailLinkLogin = payload.EmailLinkLogin,
            Resolution = payload.Resolution,
            Deferred = payload.Deferred,
            Access = payload.Access,
            ConsumedAt = row.ConsumedUtcTicks is { } consumed
                ? Instant(consumed)
                : null,
            ReceiptRequestHash = row.ReceiptRequestHash,
            ReceiptProof = row.ProtectedReceipt is null
                ? null
                : protector.Unprotect(Purpose(row.Id), row.ProtectedReceipt),
            ReceiptUntil = row.ReceiptUntilUtcTicks is { } until
                ? Instant(until)
                : null,
        };
    }

    public async Task<LoginContinuation?> TryReserveAttemptAsync(
        Guid id,
        long version,
        string challengeId,
        string? requestHash,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    ) =>
        await TryReserveAsync(
            id,
            version,
            challengeId,
            requestHash,
            now,
            maximumAttempts,
            cancellationToken
        )
            ? await FindAsync(id, cancellationToken)
            : null;

    Task<bool> ILoginContinuationShortcuts.TryReserveAsync(
        Guid id,
        long version,
        string challengeId,
        string? requestHash,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    ) =>
        TryReserveAsync(
            id,
            version,
            challengeId,
            requestHash,
            now,
            maximumAttempts,
            cancellationToken
        );

    public async Task<bool> TryReleaseRequestAsync(
        Guid id,
        long version,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
                .Set<LoginContinuationRecord>()
                .Where(row =>
                    row.Id == id
                    && row.Version == version
                    && row.ConsumedUtcTicks == null
                )
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.ReserveRequestHash,
                            (string?)null
                        ),
                    cancellationToken
                ) == 1;
    }

    public async Task<bool> TryConsumeAsync(
        Guid id,
        string challengeId,
        string receiptRequestHash,
        string receiptProof,
        DateTimeOffset receiptUntil,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        AuthenticationRules.Text(challengeId, 128);
        AuthenticationRules.Text(receiptProof, 128);
        if (receiptRequestHash is not { Length: 64 })
        {
            throw new ArgumentException(
                "Invalid request digest.",
                nameof(receiptRequestHash)
            );
        }
        string receipt = protector.Protect(Purpose(id), receiptProof);
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        return await context
                .Set<LoginContinuationRecord>()
                .Where(row =>
                    row.Id == id
                    && row.ChallengeId == challengeId
                    && row.ConsumedUtcTicks == null
                    && row.ExpiresUtcTicks > ticks
                )
                .ExecuteUpdateAsync(
                    update =>
                        update
                            .SetProperty(row => row.ConsumedUtcTicks, ticks)
                            .SetProperty(
                                row => row.ReceiptRequestHash,
                                receiptRequestHash
                            )
                            .SetProperty(row => row.ProtectedReceipt, receipt)
                            .SetProperty(
                                row => row.ReceiptUntilUtcTicks,
                                receiptUntil.UtcTicks
                            )
                            .SetProperty(
                                row => row.Version,
                                row => row.Version + 1
                            ),
                    cancellationToken
                ) == 1;
    }

    public async Task DiscardAsync(
        Guid id,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await context
            .Set<LoginContinuationRecord>()
            .Where(row => row.Id == id && row.ConsumedUtcTicks == null)
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(row => row.ConsumedUtcTicks, ticks)
                        .SetProperty(
                            row => row.Version,
                            row => row.Version + 1
                        ),
                cancellationToken
            );
    }

    /// <summary>Deletes in batches of PurgeBatchSize, oldest expiry first, each batch its own statement; cancellation stops between batches and keeps the batches already deleted.</summary>
    public async Task<int> PurgeAsync(
        DateTimeOffset expiredBefore,
        CancellationToken cancellationToken
    )
    {
        long ticks = expiredBefore.UtcTicks;
        int batchSize = PurgeBatchSize;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IQueryable<LoginContinuationRecord> purgeable = context
            .Set<LoginContinuationRecord>()
            .Where(row =>
                row.ExpiresUtcTicks < ticks
                && (
                    row.ReceiptUntilUtcTicks == null
                    || row.ReceiptUntilUtcTicks < ticks
                )
            );
        int total = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Guid[] ids = await purgeable
                .OrderBy(row => row.ExpiresUtcTicks)
                .ThenBy(row => row.Id)
                .Select(row => row.Id)
                .Take(batchSize)
                .ToArrayAsync(cancellationToken);
            if (ids.Length == 0)
            {
                return total;
            }
            total += await purgeable
                .Where(row => ids.Contains(row.Id))
                .ExecuteDeleteAsync(cancellationToken);
            if (ids.Length < batchSize)
            {
                return total;
            }
        }
    }

    private async Task CreateAsync(
        LoginContinuation continuation,
        bool accountExists,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(continuation);
        if (
            continuation.Id == Guid.Empty
            || continuation.TokenHash.Length != 64
            || continuation.BindingHash.Length != 64
            || continuation.ConsumedAt is not null
            || continuation.Attempts != 0
            || continuation.ExpiresAt <= continuation.CreatedAt
        )
        {
            throw new ArgumentException(
                "Invalid login continuation.",
                nameof(continuation)
            );
        }
        string key = AuthenticationRules.SubjectKey(continuation.Subject);
        // An account the caller read through the registered store, which is
        // this one, is there; an insert that still misses it (an erasure
        // meanwhile) takes the checked path below.
        if (accountExists && Accounts is not null)
        {
            try
            {
                await InsertAsync(continuation, key, cancellationToken);
                return;
            }
            catch (DbUpdateException)
            {
                // The foreign key turns an erased account into this. A
                // duplicate id fails again on the checked insert below.
            }
        }
        // The row needs its account row; OIDC-only and email-link-only hosts
        // may have none yet. A competing insert makes the commit return
        // false, and the row exists either way.
        // The registered store, when it is this one, so the initialization
        // event gets its access context and chain rows like any other.
        EfStrongAuthenticationStore<TContext> accounts = Accounts
            ?? new(factory, protector);
        if (
            await accounts.ReadAsync(continuation.Subject, cancellationToken)
            is null
        )
        {
            await accounts.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(continuation.Subject),
                    -1,
                    null,
                    continuation.CreatedAt,
                    1,
                    "Authentication.SubjectInitialized"
                ),
                cancellationToken
            );
        }
        await InsertAsync(continuation, key, cancellationToken);
    }

    private async Task InsertAsync(
        LoginContinuation continuation,
        string key,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Add(
            new LoginContinuationRecord
            {
                Id = continuation.Id,
                TokenHash = continuation.TokenHash,
                AccountKey = key,
                BindingHash = continuation.BindingHash,
                Version = 0,
                CreatedUtcTicks = continuation.CreatedAt.UtcTicks,
                ExpiresUtcTicks = continuation.ExpiresAt.UtcTicks,
                Attempts = 0,
                ProtectedPayload = Protect(
                    continuation.Id,
                    new Payload(
                        continuation.Subject,
                        continuation.ApplicationId,
                        continuation.PrimaryMethod,
                        continuation.VerifiedAt,
                        continuation.Epoch,
                        continuation.Methods,
                        continuation.Persistent,
                        continuation.ProductContext,
                        continuation.ExternalIdentity,
                        continuation.EmailLinkLogin,
                        continuation.Resolution,
                        continuation.Deferred,
                        continuation.Access
                    )
                ),
            }
        );
        await context.SaveChangesAsync(cancellationToken);
    }

    private async Task<bool> TryReserveAsync(
        Guid id,
        long version,
        string challengeId,
        string? requestHash,
        DateTimeOffset now,
        int maximumAttempts,
        CancellationToken cancellationToken
    )
    {
        AuthenticationRules.Text(challengeId, 128);
        if (requestHash is { Length: not 64 })
        {
            throw new ArgumentException(
                "Invalid request digest.",
                nameof(requestHash)
            );
        }
        long ticks = now.UtcTicks;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        int changed = await context
            .Set<LoginContinuationRecord>()
            .Where(row =>
                row.Id == id
                && row.Version == version
                && row.ConsumedUtcTicks == null
                && row.ExpiresUtcTicks > ticks
                && row.Attempts < maximumAttempts
            )
            .ExecuteUpdateAsync(
                update =>
                    update
                        .SetProperty(
                            row => row.Attempts,
                            row => row.Attempts + 1
                        )
                        .SetProperty(row => row.ChallengeId, challengeId)
                        .SetProperty(row => row.ReserveRequestHash, requestHash)
                        .SetProperty(row => row.ReserveUtcTicks, ticks)
                        .SetProperty(
                            row => row.Version,
                            row => row.Version + 1
                        ),
                cancellationToken
            );
        return changed == 1;
    }

    private string Protect(Guid id, Payload payload)
    {
        string json = JsonSerializer.Serialize(payload);
        if (json.Length > 8192)
        {
            throw new ArgumentException(
                "The login continuation is too large.",
                nameof(payload)
            );
        }
        return protector.Protect(Purpose(id), json);
    }

    private static string Purpose(Guid id) =>
        "login-continuation:" + id.ToString("N");

    private static DateTimeOffset Instant(long ticks) =>
        new(ticks, TimeSpan.Zero);

    private static InvalidOperationException InvalidState() =>
        new("Login continuation state is invalid.");

    // The immutable part, written once at create.
    private sealed record Payload(
        AuthenticationSubject Subject,
        string ApplicationId,
        LoginMethods PrimaryMethod,
        DateTimeOffset VerifiedAt,
        LoginEpoch Epoch,
        StrongAuthenticationMethods Methods,
        bool Persistent,
        JsonElement? ProductContext,
        OidcExternalIdentity? ExternalIdentity,
        string? EmailLinkLogin,
        AccountResolution? Resolution,
        bool Deferred,
        LoginAccessState? Access = null
    );
}

public static class LoginContinuationStoreRegistration
{
    /// <summary>
    /// The login continuation store on TContext, which must apply
    /// LoginContinuationConfiguration (and the account configuration it
    /// references). Requires an IAuthenticationStateProtector. Resolved only
    /// by the Tasselli login flow.
    /// </summary>
    public static IServiceCollection AddTasselliLoginContinuationStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<ILoginContinuationStore>(
            provider => new EfLoginContinuationStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                provider.GetRequiredService<IAuthenticationStateProtector>()
            )
            {
                Accounts =
                    provider.GetService<IStrongAuthenticationStore>()
                    as EfStrongAuthenticationStore<TContext>,
            }
        );
        services.AddLoginContinuationRecovery<TContext>();
        return services;
    }

    /// <summary>The same store with PurgeBatchSize set to purgeBatchSize, 1 to 1000.</summary>
    public static IServiceCollection AddTasselliLoginContinuationStore<TContext>(
        this IServiceCollection services,
        int purgeBatchSize
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        if (purgeBatchSize is < 1 or > 1000)
        {
            throw new ArgumentOutOfRangeException(nameof(purgeBatchSize));
        }
        services.TryAddScoped<ILoginContinuationStore>(
            provider => new EfLoginContinuationStore<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                provider.GetRequiredService<IAuthenticationStateProtector>()
            )
            {
                PurgeBatchSize = purgeBatchSize,
                Accounts =
                    provider.GetService<IStrongAuthenticationStore>()
                    as EfStrongAuthenticationStore<TContext>,
            }
        );
        services.AddLoginContinuationRecovery<TContext>();
        return services;
    }
}
