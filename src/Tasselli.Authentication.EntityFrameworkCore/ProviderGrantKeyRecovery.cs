using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Authentication.EntityFrameworkCore;

internal sealed class ProviderGrantKeyRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    Func<ISecretProtector> secrets
) : KeyRecovery<ProviderGrantRecord>("tasselli.provider-grants.keys", open)
{
    // As the store reads them: a grant whose authority has no readable key row
    // cannot be used, whatever its own payload. A store with key rows alone
    // answers for those. The protector is called directly, because the store
    // would wrap its key again.
    protected override async IAsyncEnumerable<bool> ReadAsync(
        DbContext database,
        [System.Runtime.CompilerServices.EnumeratorCancellation]
            CancellationToken cancellationToken
    )
    {
        ISecretProtector protector = secrets();
        IQueryable<ProviderGrantRecord> rows = database
            .Set<ProviderGrantRecord>()
            .AsNoTracking();
        Dictionary<string, bool> authorities = new(StringComparer.Ordinal);
        await foreach (
            ProviderGrantRecord row in rows.Where(row =>
                    row.State == ProviderGrantRecovery.KeyRow
                )
                .AsAsyncEnumerable()
                .WithCancellation(cancellationToken)
        )
        {
            authorities[row.Authority] = CanRead(protector, row);
        }
        bool any = false;
        await foreach (
            ProviderGrantRecord row in rows.Where(row =>
                    row.State != ProviderGrantRecovery.KeyRow
                )
                .OrderByDescending(row => row.ReceivedUtcTicks)
                .ThenBy(row => row.Id)
                .Take(Sample)
                .AsAsyncEnumerable()
                .WithCancellation(cancellationToken)
        )
        {
            any = true;
            yield return authorities.GetValueOrDefault(row.Authority)
                && CanRead(protector, row);
        }
        if (!any)
        {
            foreach (bool readable in authorities.Values)
            {
                yield return readable;
            }
        }
    }

    private static bool CanRead(
        ISecretProtector protector,
        ProviderGrantRecord row
    )
    {
        try
        {
            _ = protector.Unprotect(
                new(
                    row.Authority,
                    row.State == ProviderGrantRecovery.KeyRow
                        ? ["tasselli", "provider-grant-key"]
                        : ["tasselli", "provider-grant", row.ProviderId]
                ),
                row.ProtectedPayload
            );
            return true;
        }
        catch (Exception error) when (RecoveryKeys.CannotRead(error))
        {
            return false;
        }
    }
}
