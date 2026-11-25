using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Erasure;
using Tasselli.Infrastructure.Security.Persistence;

namespace Tasselli.Infrastructure.Security;

/// <summary>Registers the legacy token session stage of the subject erasure.</summary>
public static class LegacySessionErasureRegistration
{
    /// <summary>
    /// Deletes the RefreshSessions rows and then the UserSessionCounters row
    /// of SubjectErasureRequest.LegacyTokenUserId over TContext, in one
    /// transaction. These rows carry the product's user id without an
    /// authority, so the request must name it.
    /// </summary>
    public static IServiceCollection AddTasselliLegacySessionErasure<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureStore,
                EfLegacySessionErasure<TContext>
            >()
        );
        return services;
    }
}

// The legacy stage (design 3.5): sessions first, the counter after them
// (its foreign key is Restrict). Skipped when the request names no legacy
// user id or the context does not map the tables.
internal sealed class EfLegacySessionErasure<TContext>(
    IDbContextFactory<TContext> factory
) : ISubjectErasureStore
    where TContext : DbContext
{
    private const string Name = "tasselli.legacy-sessions";

    string ISubjectErasureStore.Name => Name;

    public SubjectErasureStage Stage => SubjectErasureStage.Legacy;

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        await using TContext strategyContext =
            await factory.CreateDbContextAsync(cancellationToken);
        bool mapped =
            strategyContext.Model.FindEntityType(typeof(RefreshSessionRecord))
                is not null
            && strategyContext.Model.FindEntityType(typeof(UserSessionCounter))
                is not null;
        if (!mapped || scope.LegacyTokenUserId is not { } userId)
        {
            SubjectErasureOutcome outcome = mapped
                ? SubjectErasureOutcome.Done
                : SubjectErasureOutcome.Skipped;
            return
            [
                new(Name, "RefreshSessions", outcome),
                new(Name, "UserSessionCounters", outcome),
            ];
        }
        (int sessions, int counters) = scope.Probe
            ? (0, 0)
            : await strategyContext
                .Database.CreateExecutionStrategy()
                .ExecuteAsync(async () =>
                {
                    await using TContext context =
                        await factory.CreateDbContextAsync(cancellationToken);
                    await using IDbContextTransaction transaction =
                        await context.Database.BeginTransactionAsync(
                            cancellationToken
                        );
                    int deleted = await context
                        .Set<RefreshSessionRecord>()
                        .Where(row => row.UserId == userId)
                        .ExecuteDeleteAsync(cancellationToken);
                    int counter = await context
                        .Set<UserSessionCounter>()
                        .Where(row => row.UserId == userId)
                        .ExecuteDeleteAsync(cancellationToken);
                    await transaction.CommitAsync(cancellationToken);
                    return (deleted, counter);
                });
        return
        [
            new(Name, "RefreshSessions", SubjectErasureOutcome.Done)
            {
                Deleted = sessions,
            },
            new(Name, "UserSessionCounters", SubjectErasureOutcome.Done)
            {
                Deleted = counters,
            },
        ];
    }

    public override string ToString() => "[legacy session erasure]";
}
