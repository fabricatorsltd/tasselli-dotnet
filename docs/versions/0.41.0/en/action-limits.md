# Limit security actions durably

Use `IActionLimiter` for limits that must hold across instances and restarts,
such as 3 recovery mails per address per hour or 20 security resets per actor
per day. The HTTP rate limiter still protects endpoints; this limiter protects
one business action and records each acquisition in a database transaction.

## Register the limiter

Reference `Tasselli.Authentication.EntityFrameworkCore`, apply the mapping
and generate the migration with your own EF tooling:

```csharp
modelBuilder.ApplyConfiguration(new ActionLimitConfiguration("security"));
services.AddTasselliActionLimiter<AppDbContext>(options =>
    options.PartitionKey = [.. Convert.FromBase64String(limitKeyFromVault)]
);
```

`PartitionKey` is required: a host secret of at least 32 random bytes, read
from your secret store, never from configuration files in source control.
Startup fails without it. Every replica must use the same key; rotating it
starts every limit from zero. `AddTasselliActionLimiter` registers the scoped
`EfActionLimiter<AppDbContext>` on the scoped `AppDbContext`, and resolves
`IActionLimiter` to the same instance. With a context factory, construct
`new EfActionLimiter<AppDbContext>(context, options)` on the context that owns
the transaction. The `action_limits` table has one row per key: the key digest,
the limit name, the window in ticks, the acquisitions still inside the window
and an indexed expiry.

## Acquire, commit, then act

Tasselli stores and mail transports do not join your transaction:
`OneTimeIntentService`, factor resets and session operations open their own
database connections, and `IMailTransport` sends at once. Acquire the limit in a
short transaction, commit it, and only then call the store or send the mail:

```csharp
await using (
    IDbContextTransaction transaction =
        await context.Database.BeginTransactionAsync(cancellationToken)
)
{
    Result limit = await limiter.TryAcquireAsync(
        [
            new("reset.target", targetUserId, TimeSpan.FromDays(1), 3),
            new("reset.actor", actorKey, TimeSpan.FromDays(1), 20),
        ],
        clock.GetUtcNow(),
        cancellationToken
    );
    if (limit.IsFailure)
    {
        return limit.ToApiResult();
    }
    await transaction.CommitAsync(cancellationToken);
}
await authentication.ResetFactorsAsync(
    subject,
    eventId,
    FactorResetScope.All,
    actorKey,
    cancellationToken
);
```

Do not call a Tasselli store or send mail while the limiter transaction is
open. On SQLite the store's second connection waits for the write lock the
limiter holds and fails when the busy timeout expires. On PostgreSQL it does not
block, but the action commits on its own and the limit is not atomic with it.
Committing first means a failed action still counts against the limit, which is
the right default for security actions.

Keep the acquisition and the action in one transaction only when the action is
a host-owned write on the same `DbContext`, for example a row in your own table:
then a rollback also removes the acquisition.

- The call throws when the context has no current transaction. Without one the
  row locks would end at once and two requests could both pass.
- The window is sliding: a key admits at most `Max` acquisitions in any period
  of length `Window` ending at `now`.
- All keys or none. If any key is full, no acquisition is recorded and the
  result is a `RetryAfterError` with code `ActionLimit.Exceeded`. Its
  `RetryAfterSeconds` is the longest wait among the full keys, rounded up to
  whole seconds, so `ToApiResult` answers 429 with a correct `Retry-After`
  header.
- When the transaction rolls back, the acquisition rolls back with it. For a
  host-owned write in the same transaction that can fail, such as a wrong code,
  commit the acquisition first if the failed attempt must count.
- Make one `TryAcquireAsync` call per transaction with every key it needs. The
  ordering covers the keys of one call; two calls in one transaction can still
  deadlock against two calls in the opposite order.

## Count attempts that fail

For attempts that must count even when they fail, such as a guessed coupon code, let the
limiter commit by itself:

```csharp
services.AddTasselliCommittedActionLimiter<AppDbContext>();
```

It needs an `IDbContextFactory<AppDbContext>` and the partition key of
`AddTasselliActionLimiter`; start fails without the key. `ICommittedActionLimiter.TryAcquireAsync` opens its own context
and transaction and commits before it returns, so call it before you open a transaction of
your own. Keys, errors and the `action_limits` table are the same.

```csharp
DateTimeOffset now = clock.GetUtcNow();
ActionLimitKey[] keys = [new("coupon.user", userId, TimeSpan.FromHours(1), 10)];
Result limit = await limiter.TryAcquireAsync(keys, now, cancellationToken);
if (limit.IsFailure)
{
    return limit.ToApiResult();
}
```

To count only wrong codes, give the attempt of a right one back with
`ReleaseAsync(keys, now, cancellationToken)`, with the same instant.

## Locking and deadlocks

Each key's row is locked with a conditional `ExecuteUpdate`, then read. When
the row does not exist yet, the limiter inserts it through EF inside a savepoint
and locks it again; if a concurrent call inserted it first, the limiter rolls
back to the savepoint, which keeps the caller's transaction usable on
PostgreSQL, and retries. Because that insert saves through the caller's context,
the call throws when the context already has pending changes: acquire limits
first.

Rows are locked in ordinal order of their key digest, whatever order the caller
passes, so concurrent limiter calls over the same keys cannot deadlock each
other. Acquire limits before the transaction locks other rows. On SQLite the
whole database is locked by the first write, so the order matters on PostgreSQL
and SQL Server.

## Limits used by Tasselli

The [password services](/tasselli-dotnet/0.41.0/en/passwords) and the identity passkey
login take attempts through `IAuthenticationAttemptLimiter`.
`AddTasselliPasswordStore` implements it with `EfAuthenticationAttemptLimiter`,
which runs this limiter in its own context and transaction under the context's
execution strategy and commits before the caller continues, so an attempt
counts even when the caller fails later. A transient failure retries the whole
acquisition; a retry after a lost commit can count one attempt twice, never
zero times. `ReleaseAsync` gives back one acquisition per key, in the same way;
password login uses it to return the `password.login.name` and
`password.login.account` attempts of a password that verified. The keys are
`password.login.pair`, `password.login.name`, `password.login.account`,
`password.network`, `password.reauth`, `password.reset.pair`,
`password.reset.login`, `password.reset.network`, `passkey.login.network` and
`passkey.login.global`, in the same `action_limits` table and under the same
`PartitionKey` as your own limits. Do not reuse these names for product limits.
`mfa.login.pair` and `mfa.login.subject` cover the second
factor of a login (a correct factor gives its subject and pair attempts back
through `ReleaseAsync`) and `email-link.pair`, `email-link.login` and
`email-link.network` cover email login links. `password.reset.account` and
`email-link.account` are the per-account mail limits (10 per hour and 30 per
day by default). `external.reauth` and `external.network` cover the begin of
[provider reauthentication](/tasselli-dotnet/0.41.0/en/identity-http#reauthenticate-through-an-external-provider),
with the limits of password reauthentication. `factor.rename.subject` limits the
factor renames per subject over HTTP. `mfa.step-up.session` and
`mfa.step-up.subject` limit the
[TOTP codes of a step-up](/tasselli-dotnet/0.41.0/en/strong-authentication#limit-the-totp-codes-of-a-step-up); a
right code gives both attempts back.

## Supported providers

The limiter uses no hand-written SQL, only EF queries, `ExecuteUpdate`,
`SaveChanges` and savepoints, so it works on any relational provider with
savepoint support. Tasselli runs it against SQLite, PostgreSQL and SQL Server
2022, including the concurrency tests, and the deadlock tests against the last
two.

## Bounds

| Bound | Value |
| --- | --- |
| Keys per call | 1 to 8, no duplicates |
| `Name` | lower-case identifier, at most 64 characters |
| `Partition` | 1 to 256 characters, no control characters |
| `Window` | 1 second to 366 days |
| `Max` | 1 to 1000 |

`Name` and `Window` identify a limit, so 3 per hour and 20 per day on the same
partition are two keys with two rows.

## Partitions and personal data

The partition is never stored. The row key is an HMAC-SHA256 of the name,
window and partition under `PartitionKey`, so an email address or IP address
cannot be recovered from the table by hashing candidate values without the
host secret. Anyone holding both the table and the key still can, so protect the
key like other host secrets. `ActionLimitKey.ToString()` shows only the name,
`ActionLimiterOptions.ToString()` hides the key, and the error description names
the limit, never the partition.

## Clean up

`AddTasselliIdentityCleanup` deletes rows whose acquisitions are all outside
their window, which loses no limit state, together with the other expired identity
rows; see [clean up](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up).

Without it, call `EfActionLimiter<TContext>.PurgeAsync(now)` from your own
background job: resolve `EfActionLimiter<AppDbContext>` from a scope, or construct
it on a context. Each row is its own statement, by primary key, so the purge does not
deadlock with acquisitions. Call it outside a transaction and often enough that
the backlog stays small: it takes one round trip per row.

Next: [single-use emailed links](/tasselli-dotnet/0.41.0/en/one-time-intents) and
[request security](/tasselli-dotnet/0.41.0/en/request-security).
