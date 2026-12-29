using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Infrastructure.Consents;

// Reads the newest sealed rows of both tables before anything changes: a key
// ring that is too old fails on those first. It writes nothing. A row counts
// as readable only with the key of the account hashes, as the store needs it:
// without that key nobody can connect an account. The key alone answers for a
// database without sealed rows. The protector is called directly, because
// the rest of ConsentKey would make a missing key.
internal sealed class ConsentKeyRecovery<TGrant, TRevocation>(
    ConsentStorage<TGrant, TRevocation> storage,
    ConsentDatabases<TGrant, TRevocation> databases,
    Func<ISecretProtector> secrets
) : IRecoveryStep, IRecoveryTables
    where TGrant : ConsentGrantRecord, new()
    where TRevocation : ConsentRevocationRecord, new()
{
    private const int Sample = 100;

    public string Name => storage.Names.StoreKeys;

    public RecoveryStage Stage => RecoveryStage.Keys;

    public ValueTask<bool> AppliesAsync(CancellationToken cancellationToken) =>
        new(storage.IsMappedAsync(databases.Account, cancellationToken));

    public ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    ) =>
        ConsentRecovery<TGrant, TRevocation>.TablesAsync(
            databases.Account,
            [],
            cancellationToken
        );

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await context.ContinueAsync(cancellationToken);
        ISecretProtector protector = secrets();
        ConsentDatabase database = databases.Account;
        await using DbContext rows = await database.Open(cancellationToken);
        DbSet<TGrant> grants = rows.Set<TGrant>();
        TGrant? key = await grants
            .AsNoTracking()
            .SingleOrDefaultAsync(
                row => row.KeyHash == ConsentKeys.RowKey,
                cancellationToken
            );
        TGrant[] consents = await grants
            .AsNoTracking()
            .Where(row =>
                row.KeyHash != ConsentKeys.RowKey
                && row.ProtectedPayload != null
            )
            .OrderByDescending(row => row.RenewedUtcTicks)
            .ThenBy(row => row.KeyHash)
            .Take(Sample)
            .ToArrayAsync(cancellationToken);
        TRevocation[] revocations = await rows.Set<TRevocation>()
            .AsNoTracking()
            .Where(row => row.ProtectedPayload != null)
            .OrderByDescending(row => row.CreatedUtcTicks)
            .ThenBy(row => row.Id)
            .Take(Sample)
            .ToArrayAsync(cancellationToken);
        (SecretProtectionScope Scope, string Payload)[] sealedRows =
        [
            .. consents
                .Select(row =>
                    (
                        Time: row.RenewedUtcTicks,
                        Scope: storage.Seal.Grant(
                            row.ConnectionId,
                            database.Index
                        ),
                        Payload: row.ProtectedPayload!
                    )
                )
                .Concat(
                    revocations.Select(row =>
                        (
                            Time: row.CreatedUtcTicks,
                            Scope: storage.Seal.Revocation(
                                row.Id,
                                database.Index
                            ),
                            Payload: row.ProtectedPayload!
                        )
                    )
                )
                .OrderByDescending(row => row.Time)
                .Take(Sample)
                .Select(row => (row.Scope, row.Payload)),
        ];
        bool hashes =
            key is not null
            && ConsentKeys.CanRead(
                storage.Seal,
                protector,
                key,
                database.Index
            );
        long all = sealedRows.Length;
        long readable = hashes
            ? sealedRows.LongCount(row =>
                storage.Seal.Open(
                    protector,
                    row.Scope,
                    row.Payload,
                    keysLost: true
                )
                    is not null
            )
            : 0;
        if (all == 0 && key is not null)
        {
            all = 1;
            readable = hashes ? 1 : 0;
        }
        RecoveryStepResult result = RecoveryWork.Result(
            context,
            ("readable", readable),
            ("unreadable", all - readable)
        );
        return all > 0 && readable == 0 && !context.Request.AcceptUnreadableKeys
            ? result with
            {
                Outcome = RecoveryOutcome.Failed,
            }
            : result;
    }
}
