using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Recovery;

namespace Tasselli.Authentication.EntityFrameworkCore;

// Deletes every row of a table of links, challenges and proofs: the restored
// database cannot say which were used after the restore point.
internal abstract class OneTimeStateRecovery<TRecord, TKey>(
    string name,
    string key,
    Func<CancellationToken, ValueTask<DbContext>> open
) : StoreRecovery<TRecord>(name, RecoveryStage.Access, open)
    where TRecord : class
    where TKey : notnull
{
    public override async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await OpenAsync(cancellationToken);
        (string Name, long Count)[] before = await CountAsync(
            database,
            cancellationToken
        );
        DbSet<TRecord> rows = database.Set<TRecord>();
        long deleted = await RecoveryWork.PagesAsync(
            context,
            token => rows.LongCountAsync(token),
            (size, token) =>
                rows.Select(row => EF.Property<TKey>(row, key))
                    .OrderBy(value => value)
                    .Take(size)
                    .ToArrayAsync(token),
            (keys, token) =>
                rows.Where(row => keys.Contains(EF.Property<TKey>(row, key)))
                    .ExecuteDeleteAsync(token),
            cancellationToken
        );
        return RecoveryWork.Result(context, [("deleted", deleted), .. before]);
    }

    // What the report says of the rows besides their number, read before they
    // go.
    protected virtual Task<(string Name, long Count)[]> CountAsync(
        DbContext database,
        CancellationToken cancellationToken
    ) => Task.FromResult<(string Name, long Count)[]>([]);
}

internal sealed class ChallengeRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open
)
    : OneTimeStateRecovery<AuthenticationChallengeRecord, string>(
        "tasselli.challenges",
        nameof(AuthenticationChallengeRecord.Key),
        open
    );

internal sealed class LoginContinuationRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open
)
    : OneTimeStateRecovery<LoginContinuationRecord, Guid>(
        "tasselli.login-continuations",
        nameof(LoginContinuationRecord.Id),
        open
    );

internal sealed class OidcLoginIntentRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open
)
    : OneTimeStateRecovery<OidcLoginIntentRecord, string>(
        "tasselli.oidc-login-intents",
        nameof(OidcLoginIntentRecord.Id),
        open
    );

internal sealed class ExternalLoginIntentRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open
)
    : OneTimeStateRecovery<ExternalLoginIntentRecord, string>(
        "tasselli.external-login-intents",
        nameof(ExternalLoginIntentRecord.Id),
        open
    );

// Also counts the links that still looked usable, invitations of the product
// among them: the product sends new ones. The rows that only queue the
// replacements of a subject are stored consumed, so they are not in it.
internal sealed class OneTimeIntentRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    TimeProvider time
)
    : OneTimeStateRecovery<OneTimeIntentRecord, Guid>(
        "tasselli.one-time-intents",
        nameof(OneTimeIntentRecord.Id),
        open
    )
{
    protected override async Task<(string Name, long Count)[]> CountAsync(
        DbContext database,
        CancellationToken cancellationToken
    )
    {
        long now = time.GetUtcNow().UtcTicks;
        return
        [
            (
                "unused",
                await database
                    .Set<OneTimeIntentRecord>()
                    .LongCountAsync(
                        row =>
                            row.ConsumedUtcTicks == null
                            && row.ExpiresUtcTicks > now,
                        cancellationToken
                    )
            ),
        ];
    }
}

internal sealed class ActionConfirmationRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open
)
    : OneTimeStateRecovery<ActionConfirmationRecord, Guid>(
        "tasselli.action-confirmations",
        nameof(ActionConfirmationRecord.Id),
        open
    );

internal sealed class RememberedFactorRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open
)
    : OneTimeStateRecovery<RememberedFactorRecord, Guid>(
        "tasselli.remembered-factors",
        nameof(RememberedFactorRecord.Id),
        open
    );
