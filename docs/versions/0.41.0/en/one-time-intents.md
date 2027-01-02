# Send single-use emailed links

Use `OneTimeIntentService` for password recovery, magic login and security
reset links. Tasselli generates the token, stores only its digest and consumes
it atomically. The product still decides who may request a link, what the link
does once redeemed and how the mail is sent.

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
consumption and completion. An email login link and a reset link that the person
requested also keep the login typed, and an email confirmation its address, until the
link is consumed, or its row is revoked, erased or cleaned up. An unused link is only
cleaned up by [`AddTasselliIdentityCleanup`](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up), one day
after it expired by default: without it the row and the login stay until you call
`PurgeAsync`. The table is indexed by expiry and by subject (authority
and user ID). On a large PostgreSQL table, build the subject index concurrently by editing the
generated migration, so writes to the table are not blocked.

## Issue a link

```csharp
IssuedOneTimeIntent issued = await intents.IssueAsync(
    "recovery",
    new AuthenticationSubject("identity", userId),
    user.CredentialVersion,
    TimeSpan.FromMinutes(20)
);
string link = $"https://app.example/recover#token={issued.Token}";
```

- The purpose is a lower-case identifier of at most 64 characters.
- The lifetime is between one minute and 30 days.
- The credential version is the product's own counter, for example the epoch
  your password or factor changes bump. Pass the current value.
- The subject's user ID is the immutable Guid of the
  [user](/tasselli-dotnet/0.41.0/en/strong-authentication#user-ids); the authority and the lowercase
  `"D"` text of the ID are stored in clear text.
- Put the token in the URL fragment, never in the query. The browser does not send a
  fragment, so the token stays out of server logs and of the `Referer` header; the page
  reads it, removes it from the address bar and posts it.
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

Revoke links that were mailed but not yet used,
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
for them. The calls need no schema change of their own; they use the subject
index described above.

They run through two default members of `IOneTimeIntentStore`,
`RevokeForSubjectAsync` and `TryRevokeAsync`, which throw
`NotSupportedException` until a third-party store implements them. The EF store
implements both on SQLite, PostgreSQL and SQL Server. The subject delete is
meant to use the subject index on `Authority` and `UserId`; on a small table SQL
Server may scan instead.

Email confirmation also needs the default member `ReplaceForSubjectAsync`. It
adds the new intent and deletes the one the previous replacement for the same
subject and purpose added, in one read committed transaction, and replacements
for the same subject and purpose run one after the other. The default throws
`NotSupportedException`: revoking and adding in two calls would silently let
concurrent requests leave two confirmations. The EF store queues replacements
on a slot row per subject and purpose family in `one_time_intents`, and every
statement of a replacement goes through the primary key, so on PostgreSQL and
SQL Server replacements for different subjects never wait for each other;
SQLite runs one writer at a time anyway. The slot needs no schema change. It is stored consumed, so revocation and redemption never see
it, keeps no address, expires with the latest confirmation for `PurgeAsync`,
and the subject erasure deletes and counts it with the subject's other rows.
A host whose PostgreSQL default isolation is stricter than read committed
still gets read committed here; other one-time intent writes then need a
retrying execution strategy.

On SQL Server under locking read committed, a `RevokeForSubjectAsync` that
scans the table can deadlock with a replacement for the same subject. Nothing
is left half done and never two confirmations stay outstanding. Without a
retrying execution strategy the replacement retries itself up to three times
on a provider error; with one, for example `EnableRetryOnFailure()`, the
strategy retries it. Use a retrying strategy on SQL Server so the revocation
side is retried too. The revocation can deadlock with the purge of the
subject's expired intents as well, and either side can be the one that fails: the
background cleanup runs again, and the strategy retries the revocation.

## Clean up

Nothing is deleted until the host asks for it. `AddTasselliIdentityCleanup` does
it in the background, on every instance that calls it:

```csharp
builder.Services.AddTasselliIdentityCleanup(options =>
{
    options.Interval = TimeSpan.FromMinutes(15); // the default
    options.OneTimeIntentRetention = TimeSpan.FromDays(1); // the default
});
```

It cleans the stores the host registered and no other: one-time intents,
[login continuations](/tasselli-dotnet/0.41.0/en/identity-http), the
[provider login intents](/tasselli-dotnet/0.41.0/en/runtime-external-login) and the
[action limits](/tasselli-dotnet/0.41.0/en/action-limits). A host that registers none of them does not
start.

- `Interval` goes from 1 minute to 1 day. Each wait adds a random part of up to a
  quarter, and the first run comes after the first wait.
- A one-time intent goes `OneTimeIntentRetention` after its expiry, from 1 to 365
  days, so that a retry of a link used just before it, or a late click, still gets
  the right answer. Raise it when your audit needs the rows for longer. The other
  rows go once they expired.
- A store that fails is logged and counted on
  [`tasselli.identity_cleanup.failures`](/tasselli-dotnet/0.41.0/en/observability#identity-cleanup-counter);
  the others still run, and the next run tries again.
- Several instances can run it at once: each row is deleted once, by the clock of the
  instance that deletes it. Keep the clocks in sync.
- Your own store of login continuations or one-time intents is cleaned through its
  `PurgeAsync`. Your own store of provider login intents or action limits, or a
  class that wraps the Tasselli one, has no purge the cleanup can call: it logs one
  warning, and you purge that table yourself.
- Each store is resolved in a scope without a request. When your context needs a
  tenant to open its database, call the purges yourself for each tenant instead.

Without it, call `IOneTimeIntentStore.PurgeAsync(cutoff)` from your own background
job. It deletes intents that expired before the cutoff. Keep the cutoff at least one
day in the past.

The EF store deletes each row in its own statement, by primary key, so the purge
does not deadlock with a replacement that renews an expired slot row. It takes one
round trip per row: run it often enough that the backlog stays small.

## Password reset links

`PasswordResetService` issues and redeems reset links through this
service with the purpose `foundation.password-reset`, the strong authentication
credential version and `ResetLifetime`; see
[reset a password](/tasselli-dotnet/0.41.0/en/passwords#reset-a-password). Do not issue intents with
that purpose from product code. Revoke them with
`RevokeForSubjectAsync(subject, PasswordResetService.Purpose)`, and email login
links with `EmailLinkLoginService.Purpose`. A link that the person requested works only
while its login still resolves to the account.

A reset gives a password to an account that has none, for example one that signs in
only with a passkey or through a company's provider. Whoever reads the mailbox can then
sign in without that provider, so the second factor and the removals of the company no
longer decide. To keep such accounts out, set

```csharp
options.ResetRequiresPassword = true;   // PasswordCredentialOptions, false by default
```

A request for an account without a password then ends silently, like an unknown login:
no link and no mail. Links that were mailed before keep working until they expire, and a
link that staff issues with `IssueForSubjectAsync` always works. Leave the option off
when new users set their first password through a reset. If one host has both kinds of
account, decide in the `FindByLoginAsync` of your resolver instead: it answers null for
an account whose company allows only its provider.

## Recover an account that someone else used

A password reset changes the password and, by default, ends the sessions. It does not
remove passkeys, authenticator apps, device keys or linked providers, also those that
someone else added. When a person reports that another one was in the account, let staff
who verified the person in another way do all of this, in this order:

1. **Address.** Check that the stored address is the person's and that they alone read
   that mailbox. If not, store the right one first: every later link goes there.
2. **Block.** [Report the account as blocked](/tasselli-dotnet/0.41.0/en/passwords#report-a-blocked-account),
   so nobody signs in and adds a factor again while you work.
3. **Password and sessions.** `PasswordCredentialService.SetPasswordAsync(subject,
   password, actorKey)` with a long random password ends the use of the old one and
   every session. For an account without a password, end the sessions with
   `InteractiveSessionService.InvalidateSubjectAsync(subject, eventId, actorKey)`.
4. **Links.** `OneTimeIntentService.RevokeForSubjectAsync(subject)` ends every link that
   is still open.
5. **Linked providers.** Read `ILoginProviderLinks.ListLinkedProvidersAsync` and call
   `UnlinkAsync` for each provider account the person does not know. A linked provider
   signs in without the password. This call only removes the link: when you keep
   provider grants, also call `IProviderGrantStore.QueueRevocationAsync`, as the
   [unlink route](/tasselli-dotnet/0.41.0/en/identity-http#unlink-a-login-provider) does.
6. **Factors.** Show the person the list and remove what they do not know. When in
   doubt, `StrongAuthenticationService.ResetFactorsAsync(subject, eventId,
   FactorResetScope.All, actorKey)` removes them all, with the recovery codes; see
   [reset a subject's factors](/tasselli-dotnet/0.41.0/en/strong-authentication#reset-a-subjects-factors).
7. **Keys.** Revoke the API keys and personal tokens the account made.
8. **Product data.** Look in the [audit trail](/tasselli-dotnet/0.41.0/en/audit-trail) for what was changed
   meanwhile: forwarding rules, members, payment details.
9. **Way back.** Remove the block, then send a link with
   `PasswordResetService.IssueForSubjectAsync(subject, actorKey)`, only for an account
   with a password: the link would give one to an account that signs in without it. In
   the other order a link opened while the account is blocked is spent.

The same holds for an account that somebody registered with the address of another
person and never confirmed. The first login link or reset proves that the owner of the
mailbox is there now, but what the first person prepared stays: a password, a passkey, a
linked provider, a session. So either accept no factor and no linked provider before the
address is confirmed, or remove all of them, with the steps above, when an address is
confirmed for the first time.

## Confirm an email address

`EmailConfirmationService` proves that a subject
controls an address. The link stays the default: a single-use link with a
256-bit token. Code mode is opt-in and mails a six-character code that the
mail shows as two groups of three, such as `482 913` or `K7Q 2ZD`; once Code
mode is enabled the format is `Numeric` unless you choose `Alphanumeric`. The
product supplies the subject and the address, and marks the address verified
when the confirmation succeeds. Codes exist only for email confirmation: email
login links and password reset links are unchanged and stay link only.

```csharp
services.AddTasselliOneTimeIntentStore<AppDbContext>();
services.AddTasselliPasswordStore<AppDbContext>(); // the attempt limiter
services.AddScoped<IEmailConfirmationMailer, ConfirmationMailer>();
services.AddTasselliEmailConfirmation(options =>
{
    options.Mode = EmailConfirmationMode.Code;
    options.CodeFormat = OneTimeCodeFormat.Alphanumeric; // Numeric by default
    options.CodeKey = [.. Convert.FromBase64String(codeKeyFromVault)];
});
```

Start fails when the intent store, the attempt limiter or the mailer is
missing, and in Code mode when `CodeKey` is shorter than 32 bytes. No table or
column is added: confirmations are rows of `one_time_intents` and attempts are
rows of `action_limits`.

| Option | Default | Range |
| --- | --- | --- |
| `Mode` | `Link` | `Link` or `Code` |
| `CodeFormat` | `Numeric` | `Numeric` (10^6 codes) or `Alphanumeric` (A-Z and 0-9, 36^6 codes); read in Code mode only |
| `CodeLifetime` | 10 minutes | 2 to 30 minutes |
| `LinkLifetime` | 1 day | 5 minutes to 7 days |
| `MaxAttempts` | 5 | 1 to 10 code attempts per challenge |
| `AccountLimits` | 10 per hour, 30 per day | requests for the current address, key `email-confirmation.account`; empty disables it |
| `AddressLimits` | 5 per hour, 10 per day | requests for the current address, key `email-confirmation.address`, on top of the account key; empty disables it |
| `NewAddressAccountLimits` | 5 per hour, 10 per day | requests for a new address, key `email-change.account`: the account that asks; empty disables it |
| `NewAddressLimits` | 3 per hour, 5 per day | requests for a new address, key `email-change.address`: the new address, from any account; empty disables it |
| `MinimumDuration` | 400 ms | 0 to 2 seconds per request |
| `CodeKey` | empty | host secret of at least 32 bytes; required in Code mode, ignored in Link mode |

Read `CodeKey` from your secret store, never from configuration files in
source control, and give every replica the same value. Changing it
invalidates outstanding codes.

`MapTasselliEmailConfirmation` exposes the service over HTTP for the session
subject; see [the identity routes](/tasselli-dotnet/0.41.0/en/identity-http#confirm-an-email-address).

### Request and redeem a code

```csharp
EmailConfirmationChallenge challenge = await confirmations.RequestAsync(
    session.Subject,
    pendingAddress
);
// Return challenge.ChallengeId only to this client, in the response body or
// an HttpOnly cookie. The code travels only in the mail.

EmailConfirmationResult result = await confirmations.ConfirmCodeAsync(
    session.Subject,
    challengeId,
    typedCode
);
if (result.Status == EmailConfirmationStatus.Confirmed)
{
    await users.MarkEmailVerifiedAsync(result.Subject!.UserId, result.Address!);
}
```

A code is never a bearer: it redeems only with the challenge id of its
request, for the same subject (authority and user ID) and the code purpose.
Another subject, another authority, a link token, a forged or unknown
challenge id all answer `Invalid` without spending an attempt.

| Status | Meaning |
| --- | --- |
| `Confirmed` | This call consumed the confirmation; `Subject`, `Address` and `Reason` are set |
| `Invalid` | Malformed input, unknown, revoked or burned challenge, another subject, reason or purpose, or credentials changed since the request |
| `WrongCode` | The challenge matched and the code did not; one attempt was spent |
| `Expired` | The challenge matched but it expired |
| `AlreadyUsed` | The challenge matched but it was consumed before |
| `Exhausted` | The attempts were spent; this call deleted the challenge |

With the defaults, five wrong codes answer `WrongCode`, the sixth call answers
`Exhausted` even with the right code, and every later call answers `Invalid`.
Attempts are counted atomically in `action_limits`, so parallel guesses never
exceed `MaxAttempts`; under concurrent redemption of the right code exactly
one caller gets `Confirmed` and the others `AlreadyUsed`.

The input accepts what a person types or pastes: `482913`, `482 913`,
`482-913` and, for alphanumeric codes, lowercase letters. Spaces, tabs,
no-break spaces, hyphens, underscores and dots are dropped; any other
character, including full-width and non-Latin digits, makes the input
`Invalid`. `OneTimeCodes.TryNormalize` and `OneTimeCodes.Display` give the same
rules to product code.

### Redeem a link

Open the confirmation page signed in and pass the session's subject:

```csharp
EmailConfirmationResult result = await confirmations.ConfirmLinkAsync(
    token,
    session.Subject
);
```

A link that another account requested for the reader's address then answers
`Invalid` and stays unspent, so a reader who clicks a link they did not ask for
never confirms someone else's account. The subject is checked before the
state, so an expired or spent link of another account answers the same
`Invalid` and tells the reader nothing about it. `ConfirmLinkAsync(token)`
without a subject is the exception for products that must confirm on another device
without a session: the token carries the subject, so anyone who opens the link
confirms the address for the account that requested it.

### Confirm a new address

A person who changes the address of the account confirms the new one before the
account moves to it. Say so with a reason, in the request and in the redemption:

```csharp
await confirmations.RequestAsync(
    session.Subject,
    newAddress,
    EmailConfirmationReason.NewAddress,
    cancellationToken
);

EmailConfirmationResult result = await confirmations.ConfirmLinkAsync(
    token,
    session.Subject,
    EmailConfirmationReason.NewAddress,
    cancellationToken
);
if (result.Status == EmailConfirmationStatus.Confirmed)
{
    // Only while result.Address is still the address the person asked for.
    await users.MoveToEmailAsync(result.Subject!.UserId, result.Address!);
    // After the move: no link in the old mailbox works from here on.
    await intents.RevokeForSubjectAsync(result.Subject!, cancellationToken: cancellationToken);
}
```

`ConfirmCodeAsync` takes the reason in the same place, before the cancellation
token. A call without a reason means `CurrentAddress`, the address the account
already has. The two reasons are apart in everything:

- Each has its own limits, so requests for a new address never use up those of the
  current one.
- A link or a code of one reason answers `Invalid` where the other is expected. The
  link stays unspent and the code spends no attempt.
- A request revokes only the outstanding confirmation of its own reason.
  `RevokeAsync(subject)` revokes both, and `RevokeAsync(subject, reason)` one, for
  example when the person gives up the change.

A confirmed new address also revokes what was mailed to the address the account
leaves: the outstanding confirmations of the current address, the email login links and
the password reset links, those issued by staff included. The confirmation itself is
already spent, so it is not touched, and neither are the intents of your own purposes.
When a revocation fails, or the intent store cannot revoke, the answer is still
`Confirmed` and each failure is counted on
`tasselli.email_confirmation.revocation_failures`.

Revoke once more **after** your code moved the address, as the example does. Between the
confirmation and the move a new link still goes to the old mailbox, and only this call
covers it and the links of your own purposes. The call ends every open link of the
account, also one the person asked for a moment ago with the new address: they ask
again, and the next link goes to the new mailbox. Still compare the address on every
`Confirmed`: a confirmation whose address is no longer the one the account has or asks
for changes nothing.

Ask for a [recent authentication](/tasselli-dotnet/0.41.0/en/strong-authentication#require-a-fresh-factor-for-account-changes)
before you accept a new address, and tell the old address that it changed.

`ConfirmLinkAsync` for a new address always takes the subject: a link that moves an
account redeems only for the person who asked for it.

### Send the mail

`EmailConfirmationMessage` carries `Reason`, so that the mail for a new address can
say that the account moves to it: "confirm that you want to use this address for
your account". It also carries `Code` (`482913`) and `DisplayCode`
(`482 913`) in Code mode, and `Token` in Link mode. Show `DisplayCode` in both
the plain text and the HTML body, derive the remaining time from `ExpiresAt`,
and put a link token in the URL fragment. Name the product and tell readers who
did not ask to ignore the mail; codes can be phished over the phone or in a
chat, so say that nobody will ever ask for one:

```csharp
public sealed class ConfirmationMailer(IMailOutbox outbox)
    : IEmailConfirmationMailer
{
    public async Task SendAsync(EmailConfirmationMessage message, CancellationToken cancellationToken)
    {
        // Code mode: pass message.DisplayCode ("482 913") and message.ExpiresAt
        // to the template. Link mode: put message.Token in the URL fragment.
        // Enqueue only, never send inline, never log the code or token.
    }
}
```

```text
Your Example confirmation code is {{ displayCode }}. It expires in {{ minutes }} minutes.
Never share this code: we will never ask you for it.
If you did not ask to confirm this address, ignore this mail.

<p>Your Example confirmation code is <strong>{{ displayCode }}</strong>.
It expires in {{ minutes }} minutes.</p>
<p>Never share this code: we will never ask you for it.
If you did not ask to confirm this address, ignore this mail.</p>
```

The mailer runs inside the padded request window, so it must only enqueue. An
exception is swallowed and counted on
`tasselli.email_confirmation.delivery_failures`.

### Resend, limits and uniform answers

A new request revokes the subject's outstanding confirmations for the same
reason in the same store transaction that adds the new one, so after a resend
the previous code, challenge id or link answers `Invalid`. Requests sent at the
same time run one after the other and leave one confirmation outstanding, the
one of the request that ran last; every request still sends its mail.
`RevokeAsync(subject)` revokes without sending, for example when the address
changes.

A confirmation is bound to the credential version of its account, as reset and
email login links are. A password set, change or reset, or a factor change,
between the request and the redemption makes the code or the link answer
`Invalid`, also for `ConfirmLinkAsync(token)` without a subject, and the user
asks for a new one. In a sign-up, send the confirmation after the password and
the first factor are set. The version comes from the registered
`IStrongAuthenticationStore`; without that store the confirmation is bound to no
version.

A full account or address key ends the request silently and is counted on
`tasselli.email_confirmation.limited`. Each challenge allows `MaxAttempts`
guesses, so the keys bound how many guesses reach codes:

| Bound, with the defaults | Guesses per day | Numeric (10^6) | Alphanumeric (36^6) |
| --- | --- | --- | --- |
| One challenge | 5 | 5.0e-6 | 2.3e-9 |
| One target address (address key, 10 per day) | 50 | 5.0e-5 per day, about 1.8% per year | 2.3e-8 per day |
| One target address, current and new together (10 and 5 per day) | 75 | 7.5e-5 per day, about 2.7% per year | 3.4e-8 per day |
| One account spreading requests over many addresses (account key, 30 per day) | 150 | 1.5e-4 per day | 6.9e-8 per day |
| One account, current and new together (30 and 10 per day) | 200 | 2.0e-4 per day | 9.2e-8 per day |

The rows with both reasons apply to a product that also confirms new addresses: the
keys are separate, so their totals add up. Everyone who asks for the same new
address shares its key, so a full one can delay a person who wants to move there by
up to a day.

The keys bound guessing per account and per address. They do not bound a
distributed attacker: 1,000 accounts aimed at distinct addresses make 150,000
guesses a day, about one confirmed numeric code a week (0.14 per day), against
6.9e-5 per day for alphanumeric codes. With both reasons they make 200,000, which is
0.18 per day against 9.2e-5. Where a verified address or domain
grants trust, for example joining an organisation by its mail domain, use
`Alphanumeric` and add a product key per network or per domain with an
[action limit](/tasselli-dotnet/0.41.0/en/action-limits).

Every request answers the same shape and takes at least `MinimumDuration`,
whether the mail was sent, a key was full or the mailer failed. It ends at that
minimum rather than on a timer tick, unless the request's own work takes
longer. In Code mode a
request that sent nothing still returns a well-formed challenge id, which
answers `Invalid`. An address that is empty, longer than 256 characters or
holds control characters throws `Authentication.InvalidInput`.

### Storage and audit

The code and the challenge secret are never stored. The row keeps two 128-bit
digests: one of the challenge secret, and an HMAC-SHA256 of the code keyed by
the 256-bit challenge secret mixed with `CodeKey`. The requester holds the
challenge id, so without a server key anyone who can read the database, a
replica, an export or a backup taken within the code lifetime could test every
code offline and skip the attempt limits; `CodeKey` is required in Code mode
for that reason. The address is kept in the row until consumption, as for
email login links. The subject erasure deletes the subject's rows and the limit
keys of the addresses it is given: pass a pending, unconfirmed address among
the erasure's logins too, and also a new address the account asked to move to.

With an `IStrongAuthenticationStore` registered, a redemption writes
`Authentication.EmailConfirmed` and a burned challenge
`Authentication.EmailConfirmationExhausted` through the default member
`RecordSubjectEventAsync`. For a new address the events are
`Authentication.EmailChangeConfirmed` and
`Authentication.EmailChangeConfirmationExhausted`. The rows carry the account key and the event code,
never the address, code or challenge id. A third-party store that does not
implement it writes nothing. An exception from it after `Confirmed` leaves the
confirmation spent. Burned challenges are counted on
`tasselli.email_confirmation.exhausted`.

Do not issue intents with the purposes `EmailConfirmationService.Purpose`
(`tasselli.email-confirmation`), `EmailConfirmationService.NewAddressPurpose`
(`tasselli.email-change`), or the `.code` purpose below each of them, from product
code. `RevokeForSubjectAsync(subject, EmailConfirmationService.Purpose)` revokes the
links and codes of the current address and none of a new one: use
`RevokeAsync(subject)` for all of them. The email login and reset purposes do not
cover them.

## What stays product-owned

- Request throttling per address, actor and target; use an
  [action limit](/tasselli-dotnet/0.41.0/en/action-limits).
- Account lookup, enumeration-safe responses and mail delivery.
- Deciding when to revoke outstanding links: apart from
  [a confirmed new address](/tasselli-dotnet/0.41.0/en/one-time-intents#confirm-a-new-address), Tasselli
  does not revoke them on its own, not when a newer link is issued nor when an
  account is blocked. Call
  `RevokeForSubjectAsync`, or bump the credential version, which invalidates all
  of them.
- Session creation or restriction after redemption.

The store uses only provider-neutral EF operations. Tasselli runs it against
SQLite, PostgreSQL and SQL Server 2022. There is no in-memory store: Tasselli
ships no in-memory adapters for its security stores.

Next: [strong authentication](/tasselli-dotnet/0.41.0/en/strong-authentication) and
[mail setup](/tasselli-dotnet/0.41.0/en/mail-setup).
