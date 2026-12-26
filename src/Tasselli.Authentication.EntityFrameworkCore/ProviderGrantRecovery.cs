using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;

namespace Tasselli.Authentication.EntityFrameworkCore;

// In production the grants stay, because a deleted one would remain valid at
// the provider with no owner: the pruner revokes those that no account owns,
// and the report counts them. A copy deletes every grant without a call to the
// provider, then the key rows, so that a grant never stays without its key.
internal sealed class ProviderGrantRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open
)
    : StoreRecovery<ProviderGrantRecord>(
        "tasselli.provider-grants",
        RecoveryStage.Outgoing,
        open
    )
{
    // The states of ProviderGrantRecord.
    public const int KeyRow = 2;
    private const int Active = 0;
    private const int Pending = 1;

    public override async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await OpenAsync(cancellationToken);
        IQueryable<ProviderGrantRecord> rows =
            database.Set<ProviderGrantRecord>();
        if (context.Request.Purpose == RecoveryPurpose.Copy)
        {
            long deleted = await DeleteAsync(
                context,
                rows.Where(row => row.State != KeyRow),
                cancellationToken
            );
            await DeleteAsync(
                context,
                rows.Where(row => row.State == KeyRow),
                cancellationToken
            );
            return RecoveryWork.Result(context, ("deleted", deleted));
        }
        return RecoveryWork.Result(
            context,
            (
                "unbound",
                await rows.LongCountAsync(
                    row => row.State == Active && row.SubjectKey == null,
                    cancellationToken
                )
            ),
            (
                "waiting for revocation",
                await rows.LongCountAsync(
                    row => row.State == Pending,
                    cancellationToken
                )
            )
        );
    }

    private static Task<long> DeleteAsync(
        RecoveryContext context,
        IQueryable<ProviderGrantRecord> rows,
        CancellationToken cancellationToken
    ) =>
        RecoveryWork.PagesAsync(
            context,
            token => rows.LongCountAsync(token),
            (size, token) =>
                rows.OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                rows.Where(row => ids.Contains(row.Id))
                    .ExecuteDeleteAsync(token),
            cancellationToken
        );
}
