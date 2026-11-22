using Fabricators.Application.Security.ActionLimits;
using Fabricators.Application.Security.Passwords;
using Fabricators.Kernel.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Fabricators.Authentication.EntityFrameworkCore;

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
) : IAuthenticationAttemptLimiter
    where TContext : DbContext
{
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
