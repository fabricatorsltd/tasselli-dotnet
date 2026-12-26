using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.EntityFrameworkCore;

// Gives a random password to each person whose password was replaced after the
// restore point, with the write of the store, so the participants of this
// process run and an import with IfAbsent finds the place taken. Nobody knows
// it: the person uses a reset link or another factor.
internal sealed class PasswordRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    Func<PasswordRefusal, IRecoveryAccounts> accounts,
    Func<IPasswordHasher> hasher,
    TimeProvider time
)
    : StoreRecovery<AuthenticationPasswordRecord>(
        "tasselli.passwords",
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
        var refusal = new PasswordRefusal();
        IRecoveryAccounts? store = null;
        HashSet<string> seen = new(StringComparer.Ordinal);
        long replaced = 0;
        long removed = 0;
        long unknown = 0;
        long without = 0;
        await foreach (
            (string key, SubjectToSecure item) in RecoverySubjects.ReadAsync(
                context,
                cancellationToken
            )
        )
        {
            if (!item.Password || !seen.Add(key))
            {
                continue;
            }
            // The write of the store creates an account that does not exist.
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
            IQueryable<AuthenticationPasswordRecord> row = database
                .Set<AuthenticationPasswordRecord>()
                .Where(value => value.AccountKey == key);
            AuthenticationPasswordRecord? password = await row.AsNoTracking()
                .SingleOrDefaultAsync(cancellationToken);
            if (password is null)
            {
                without++;
                continue;
            }
            store ??= accounts(refusal);
            bool readable = store.CanRead(account) && store.CanRead(password);
            if (context.Request.Apply)
            {
                await context.ContinueAsync(cancellationToken);
                if (!readable)
                {
                    await row.ExecuteDeleteAsync(cancellationToken);
                }
                else if (
                    !await WriteAsync(
                        store,
                        item.Subject,
                        context.Request.ActorKey,
                        refusal,
                        cancellationToken
                    )
                )
                {
                    RecoveryStepResult result = Result();
                    return result with
                    {
                        Outcome = RecoveryOutcome.Failed,
                        Counts = result.Counts.Add(
                            "refused by " + refusal.Participant,
                            1
                        ),
                    };
                }
            }
            if (readable)
            {
                replaced++;
            }
            else
            {
                removed++;
            }
        }
        return Result();

        RecoveryStepResult Result() =>
            RecoveryWork.Result(
                context,
                ("replaced", replaced),
                ("removed", removed),
                ("unknown", unknown),
                ("without password", without)
            );
    }

    // False when a participant refused.
    private async Task<bool> WriteAsync(
        IRecoveryAccounts store,
        AuthenticationSubject subject,
        string actorKey,
        PasswordRefusal refusal,
        CancellationToken cancellationToken
    )
    {
        refusal.Clear();
        try
        {
            PasswordWriteReport report = await store.WriteReportingAsync(
                new(
                    subject,
                    PasswordWriteKind.Set,
                    hasher().Hash(AuthenticationRules.Token()),
                    time.GetUtcNow()
                )
                {
                    SessionEffect = FactorChangeSessionEffect.RevokeAll,
                    ActorKey = actorKey,
                },
                cancellationToken
            );
            return report.Status == PasswordWriteStatus.Written
                ? true
                : throw new InvalidOperationException(
                    "A password of the recovery was not written."
                );
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.PasswordWriteRefused")
        {
            // Its text belongs to the product and can name a person.
            refusal.Resolve(error.InnerException);
            return false;
        }
    }
}

// Which participant refused a password: the error of the store does not say
// it. A participant refuses by throwing, or with a row of its own that fails
// when the store saves it.
internal sealed class PasswordRefusal
{
    private readonly Dictionary<object, string?> _rows = new(
        ReferenceEqualityComparer.Instance
    );
    private (Exception Error, string Participant)? _thrown;

    public string Participant { get; private set; } = "";

    public void Track(DbContext context, string? participant)
    {
        foreach (EntityEntry entry in context.ChangeTracker.Entries())
        {
            _rows.TryAdd(entry.Entity, participant);
        }
    }

    public void Threw(Exception error, string participant) =>
        _thrown = (error, participant);

    public void Resolve(Exception? error)
    {
        Participant =
            _thrown is { } thrown && thrown.Error == error
                ? thrown.Participant
                : (error as DbUpdateException)
                    ?.Entries.Select(entry =>
                        _rows.GetValueOrDefault(entry.Entity)
                    )
                    .FirstOrDefault(name => name is not null)
                    ?? "a participant";
    }

    public void Clear() => _rows.Clear();
}

internal sealed class NamedPasswordParticipant<TContext>(
    IPasswordWriteParticipant<TContext> inner,
    PasswordRefusal refusal
) : IPasswordWriteParticipant<TContext>
    where TContext : DbContext
{
    public async Task OnWritingAsync(
        TContext context,
        PasswordWriteNotice write,
        CancellationToken cancellationToken
    )
    {
        string name = inner.GetType().ToString();
        refusal.Track(context, null);
        try
        {
            await inner.OnWritingAsync(context, write, cancellationToken);
        }
        catch (Exception error)
        {
            refusal.Threw(error, name);
            throw;
        }
        refusal.Track(context, name);
    }
}
