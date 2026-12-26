using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

// Removes the factors and recovery codes that were replaced after the restore
// point, with the reset of the store. An account that cannot be read is only
// counted: its factors do not work either.
internal sealed class FactorRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    Func<IRecoveryAccounts> accounts,
    TimeProvider time
)
    : StoreRecovery<AuthenticationAccountRecord>(
        "tasselli.factors",
        RecoveryStage.Access,
        open
    )
{
    public override async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await OpenAsync(cancellationToken);
        IRecoveryAccounts? store = null;
        HashSet<Guid> seen = [];
        long reset = 0;
        long unknown = 0;
        long unreadable = 0;
        await foreach (
            (string key, SubjectToSecure item) in RecoverySubjects.ReadAsync(
                context,
                cancellationToken
            )
        )
        {
            if (item.Factors == FactorResetScope.None)
            {
                continue;
            }
            Guid eventId = EventId(context.RunId, key, item.Factors);
            if (!seen.Add(eventId))
            {
                continue;
            }
            AuthenticationAccountRecord? account =
                await RecoverySubjects.AccountAsync(
                    database,
                    key,
                    cancellationToken
                );
            if (account is null)
            {
                unknown++;
                continue;
            }
            store ??= accounts();
            if (!store.CanRead(account))
            {
                unreadable++;
                continue;
            }
            if (context.Request.Apply)
            {
                await context.ContinueAsync(cancellationToken);
                // False when an earlier attempt of this run did it.
                await store.ResetFactorsAsync(
                    new(
                        item.Subject,
                        eventId,
                        item.Factors,
                        context.Request.ActorKey,
                        time.GetUtcNow()
                    ),
                    cancellationToken
                );
            }
            reset++;
        }
        return RecoveryWork.Result(
            context,
            ("reset", reset),
            ("unknown", unknown),
            ("unreadable", unreadable)
        );
    }

    // The sign-in events answer for the accounts, which hold no instant.
    public override Task<DateTimeOffset?> NewestRowAsync(
        CancellationToken cancellationToken
    ) =>
        NewestAsync<AuthenticationAuditRecord>(
            row => row.OccurredUtcTicks,
            cancellationToken
        );

    // The same for a run that is resumed, and another one for other factors
    // of the same person.
    private static Guid EventId(
        Guid runId,
        string key,
        FactorResetScope factors
    ) =>
        new(
            SHA256
                .HashData(
                    Encoding.UTF8.GetBytes(
                        "recovery-factors\0"
                            + runId.ToString("N")
                            + "\0"
                            + key
                            + "\0"
                            + ((int)factors).ToString(
                                CultureInfo.InvariantCulture
                            )
                    )
                )
                .AsSpan(0, 16)
        );
}
