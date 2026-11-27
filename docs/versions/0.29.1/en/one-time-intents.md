# Send single-use emailed links

Use `OneTimeIntentService` for password recovery, magic login and security
reset links. Tasselli generates the token, stores only its digest and consumes
it atomically. The product still decides who may request a link, what the link
does once redeemed and how the mail is sent. Available since
**0.22.0**.

## Register the service and store

Reference `Tasselli.Authentication` and
`Tasselli.Authentication.EntityFrameworkCore`, then register both parts:

```csharp
services.AddTasselliOneTimeIntents();
services.AddTasselliOneTimeIntentStore<AppDbContext>();
```

The store uses the host's `IDbContextFactory<AppDbContext>`. Apply
`OneTimeIntentConfiguration` in `OnModelCreating` and generate the migration
with your own EF tooling; Tasselli ships no migrations.

```csharp
modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration("security"));
```

The `one_time_intents` table holds the ID, purpose, authority, user ID,
credential version, token digest and UTC tick columns for creation, expiry,
consumption and completion. It is indexed by expiry and by subject (authority
and user ID). The subject index arrived in 0.29.0: generate a migration after
the upgrade. On a large PostgreSQL table, build it concurrently by editing the
generated migration, so writes to the table are not blocked.

## Issue a link

```csharp
IssuedOneTimeIntent issued = await intents.IssueAsync(
    "recovery",
    new AuthenticationSubject("identity", userId),
    user.CredentialVersion,
    TimeSpan.FromMinutes(20)
);
string link = $"https://app.example/recover?token={issued.Token}";
```

- The purpose is a lower-case identifier of at most 64 characters.
- The lifetime is between one minute and 30 days.
- The credential version is the product's own counter, for example the epoch
  your password or factor changes bump. Pass the current value.
- The subject's user ID is the immutable Guid of the
  [user](/tasselli-dotnet/0.29.1/en/strong-authentication#user-ids); the authority and the lowercase
  `"D"` text of the ID are stored in clear text.
- Put the token only in the mail. `IssuedOneTimeIntent.ToString()` is redacted
  so it does not reach logs by accident.

## Token format

A token is 66 characters: a 22-character base64url selector (the intent ID),
a dot and the 43-character base64url form of 32 random bytes from
`AuthenticationRules.Token()`. The selector finds the row; the secret is
compared in constant time with the stored SHA-256 digest. The raw token and the
raw secret are never written to the database. `IsWellFormed` checks the exact
format without a database call.

## Redeem a link

```csharp
OneTimeIntentRedemption result = await intents.ConsumeAsync(
    token,
    "recovery",
    (subject, cancellationToken) => users.CredentialVersionAsync(
        subject.UserId,
        cancellationToken
    )
);
if (result.Status != OneTimeIntentStatus.Redeemed)
{
    return Results.BadRequest();
}
```

When the link is the only reference to the user, pass a callback that reads
the subject's current credential version. It runs only after the secret and
purpose matched. Never pass back the version stored in the intent: that turns
the check off. When the caller already knows the user, for example a signed-in
security reset, pass the current version as a number instead.

Consumption is one conditional `UPDATE` on PostgreSQL and SQLite. It succeeds
only while the row is unconsumed and unexpired and its purpose and credential
version match. Under concurrent redemption exactly one caller receives
`Redeemed`; the others receive `AlreadyUsed`.

| Status | Meaning |
| --- | --- |
| `Redeemed` | This call consumed the intent; `Intent` is set |
| `Invalid` | Malformed token, unknown selector, wrong secret or wrong purpose |
| `Expired` | The secret matched but the intent expired |
| `AlreadyUsed` | The secret matched but the intent was consumed before |
| `CredentialChanged` | The secret matched but the credential version moved |

The specific statuses appear only after the secret matched, so they tell the
caller nothing it could not learn with the link. A credential mismatch does not
consume the row; because versions only grow, that link can never succeed.

## Finish the follow-up

Consumption commits on its own. If the follow-up runs later, for example a
password form opened from the link, call `FinishAsync(intent.Id)` when it
completes. A consumed intent without `FinishedAt` is one whose follow-up never
finished, which audit and support tooling can report. `FinishAsync` succeeds
once per consumed intent.

## Revoke outstanding links

Available since **0.27.0**. Revoke links that were mailed but not yet used,
for example when an account is blocked, its email address changes or a newer
link replaces them:

```csharp
// Every unconsumed link of the subject, whatever its purpose.
int revoked = await intents.RevokeForSubjectAsync(subject);

// Self-service and staff reset links only.
await intents.RevokeForSubjectAsync(subject, PasswordResetService.Purpose);

// One link, by the ID from IssuedOneTimeIntent.Id.
bool done = await intents.RevokeAsync(issued.Id);
```

A purpose revokes that purpose and every purpose that starts with it and a dot:
`PasswordResetService.Purpose` covers the `foundation.password-reset.staff.*`
links, and `EmailLinkLoginService.Purpose` covers the per-client purposes
`EmailLink.SameClient` stores. A revoked intent is deleted in one statement, so
its token answers `Invalid` and can never be consumed; a concurrent redemption
either consumed it first, and it is kept, or finds nothing. Consumed intents and
their `FinishAsync` follow-up are never touched, and `RevokeAsync` answers false
for them. The calls need no schema change of their own; the subject index they
use since 0.29.0 needs the migration described above.

They run through two default members of `IOneTimeIntentStore`,
`RevokeForSubjectAsync` and `TryRevokeAsync`, which throw
`NotSupportedException` until a third-party store implements them. The EF store
implements both on SQLite, PostgreSQL and SQL Server. The subject delete uses
the subject index on `Authority` and `UserId`.

## Clean up

Schedule `IOneTimeIntentStore.PurgeAsync(cutoff)` from a background job. It
deletes intents that expired before the cutoff. Keep the cutoff far enough in
the past for your audit needs.

## Password reset links

Since 0.25.0 `PasswordResetService` issues and redeems reset links through this
service with the purpose `foundation.password-reset`, the strong authentication
credential version and `ResetLifetime`; see
[reset a password](/tasselli-dotnet/0.29.1/en/passwords#reset-a-password). Do not issue intents with
that purpose from product code. Revoke them with
`RevokeForSubjectAsync(subject, PasswordResetService.Purpose)`, and email login
links with `EmailLinkLoginService.Purpose`.

## What stays product-owned

- Request throttling per address, actor and target; use an
  [action limit](/tasselli-dotnet/0.29.1/en/action-limits).
- Account lookup, enumeration-safe responses and mail delivery.
- Deciding when to revoke outstanding links: Tasselli never revokes them on
  its own, not when a newer link is issued nor when an account is blocked. Call
  `RevokeForSubjectAsync`, or bump the credential version, which invalidates all
  of them.
- Session creation or restriction after redemption.

The store uses only provider-neutral EF operations. Tasselli runs it against
SQLite and PostgreSQL and checks its SQL Server DDL without a live server. There
is no in-memory store: Tasselli ships no in-memory adapters for its security
stores.

Next: [strong authentication](/tasselli-dotnet/0.29.1/en/strong-authentication) and
[mail setup](/tasselli-dotnet/0.29.1/en/mail-setup).
