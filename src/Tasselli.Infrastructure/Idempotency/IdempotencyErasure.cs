using System.Collections.Immutable;
using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.Erasure;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Idempotency;

// Deletes the keyed requests of the person in every database, with their
// responses. The stage runs again after the identity stage: a request that
// was running during the first pass is found by the second, and its late
// complete changes nothing. A probe runs the lookup, writes nothing and
// reports zeros.
internal sealed class IdempotencyErasure(
    ITenantDatabaseRouter router,
    EfIdempotencyStore store,
    ILogger<IdempotencyErasure> logger
) : ISubjectErasureStore
{
    internal const string Name = "tasselli.idempotency";

    string ISubjectErasureStore.Name => Name;

    public SubjectErasureStage Stage => SubjectErasureStage.Notifications;

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(scope);
        ImmutableArray<SubjectErasureStoreReport>.Builder reports =
            ImmutableArray.CreateBuilder<SubjectErasureStoreReport>();
        await foreach (
            TenantDatabase database in router.AllAsync(cancellationToken)
        )
        {
            string name =
                IdempotencyConfiguration.Table
                + ":"
                + database.Index.ToString(CultureInfo.InvariantCulture);
            try
            {
                int deleted = await router.RunAsync(
                    database,
                    (item, token) => DatabaseAsync(item, scope, token),
                    cancellationToken
                );
                reports.Add(
                    new(Name, name, SubjectErasureOutcome.Done)
                    {
                        Deleted = deleted,
                        MatchedBySubjectKey = deleted,
                    }
                );
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                logger.LogError(
                    "The erasure of idempotency records in database {Index} failed with {ErrorType}; rerun the erasure with the same ErasureId.",
                    database.Index,
                    error.GetType().Name
                );
                reports.Add(
                    new(Name, name, SubjectErasureOutcome.Failed)
                    {
                        ErrorCode = SubjectErasureErrors.ParticipantFailed,
                    }
                );
            }
        }
        return reports.ToImmutable();
    }

    public override string ToString() => "[idempotency erasure]";

    private async ValueTask<int> DatabaseAsync(
        TenantDatabase database,
        SubjectErasureScope scope,
        CancellationToken cancellationToken
    )
    {
        string key = scope.AccountKey;
        await using DbContext context = await store.OpenAsync(
            database,
            cancellationToken
        );
        IQueryable<IdempotencyRecord> rows = context
            .Set<IdempotencyRecord>()
            .Where(row => row.SubjectKey == key);
        if (scope.Probe)
        {
            _ = await rows.AnyAsync(cancellationToken);
            return 0;
        }
        return await rows.ExecuteDeleteAsync(cancellationToken);
    }
}
