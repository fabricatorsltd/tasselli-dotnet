using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Passwords;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication.EntityFrameworkCore;

/// <summary>
/// Action limits in their own context and transaction, committed before the
/// caller continues, so an attempt counts even when the caller later fails.
/// A transient failure retries the whole acquisition; a retry after a lost
/// commit can count one attempt twice, never zero times. A release removes
/// one acquisition per key, recorded at the given instant.
/// </summary>
public sealed class EfAuthenticationAttemptLimiter<TContext>(
    IDbContextFactory<TContext> factory,
    ActionLimiterOptions options
) : IAuthenticationAttemptLimiter, ICommittedActionLimiter, IParallelRelease
    where TContext : DbContext
{
    // Set by the acquisition a release gives back.
    private bool _parallel;

    // Each release has its own context and connection. SQLite allows one
    // writer, so there a second one only waits for the first.
    bool IParallelRelease.ReleasesInParallel => _parallel;

    public async Task<Result> TryAcquireAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ActionLimits.Validate(keys);
        await using TContext strategy = await factory.CreateDbContextAsync(
            cancellationToken
        );
        _parallel =
            strategy.Database.ProviderName
            != "Microsoft.EntityFrameworkCore.Sqlite";
        return await strategy
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using TContext context =
                    await factory.CreateDbContextAsync(cancellationToken);
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                Result result = await new EfActionLimiter<TContext>(
                    context,
                    options
                ).TryAcquireAsync(keys, now, cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return result;
            });
    }

    public async Task ReleaseAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset acquiredAt,
        CancellationToken cancellationToken
    )
    {
        ActionLimits.Validate(keys);
        await using TContext strategy = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await strategy
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using TContext context =
                    await factory.CreateDbContextAsync(cancellationToken);
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                await new EfActionLimiter<TContext>(
                    context,
                    options
                ).ReleaseAsync(keys, acquiredAt, cancellationToken);
                await transaction.CommitAsync(cancellationToken);
            });
    }
}
