# Erase a data subject

`ISubjectEraser` erases or redacts everything Tasselli stores about one
person: identity rows, sessions, attempt limits, mail, notifications,
detection signals and legacy token sessions, plus the stores of your own that
you register as participants. It is a library call: Tasselli maps no route for
it.

An erasure is not finished when the call returns. It is finished when a run
answers `Completed`. This guide walks a host through a safe erasure in order:

1. [Register every stage](/tasselli-dotnet/0.41.0/en/subject-erasure#register-every-stage) your
   host uses.
2. [Do your three duties](/tasselli-dotnet/0.41.0/en/subject-erasure#before-you-call-it) before the
   call.
3. Optionally
   [gate a reversible deletion](/tasselli-dotnet/0.41.0/en/subject-erasure#schedule-a-reversible-deletion).
4. [Build the request](/tasselli-dotnet/0.41.0/en/subject-erasure#build-the-request) from your own
   records, within the [request limits](/tasselli-dotnet/0.41.0/en/subject-erasure#request-limits),
   in [slices](/tasselli-dotnet/0.41.0/en/subject-erasure#erase-in-slices) when a subject has more.
5. [Read the report](/tasselli-dotnet/0.41.0/en/subject-erasure#read-the-report) and run again with
   the same `ErasureId` until it answers `Completed`.

For the access context alone, `EraseAccessContextAsync` covers one table (see
[erase on request](/tasselli-dotnet/0.41.0/en/access-context#erase-on-request)).

## Register every stage

Register the eraser, the identity stage and one stage per package you use.
The identity stage is required, because it writes the erasure event:

```csharp
builder.Services.AddTasselliSecurityAlerts<DetectionDbContext>(options => { /* ... */ });

builder.Services.AddTasselliSubjectErasure();
builder.Services.AddTasselliIdentityErasure<AppDbContext>();
builder.Services.AddTasselliMailErasure<AppDbContext>();              // Tasselli.Infrastructure; or AddTasselliTenantMailErasure() for every router database
builder.Services.AddTasselliNotificationErasure();                    // Tasselli.Infrastructure, every router database
builder.Services.AddTasselliDetectionErasure<DetectionDbContext>();   // Tasselli.Detection.EntityFrameworkCore
builder.Services.AddTasselliLegacySessionErasure<AppDbContext>();     // legacy refresh sessions
builder.Services.AddTasselliProviderGrantStore<AppDbContext>();       // provider grants, see below
builder.Services.AddTasselliSubjectErasureParticipant<OrderErasure>(); // your own stores, see the participant order
builder.Services.AddTasselliSubjectErasureParticipant<UserErasure>();
```

`AddTasselliIdentityErasure` uses the strong authentication store you
registered with `AddStrongAuthenticationStore` over the same context, so the
event gets its access chain rows and partition like any other event. Startup
fails without it, and fails when one of your participants declares the
reserved `Identity` stage.

`AddTasselliDetectionErasure<TContext>` needs `AddTasselliSecurityAlerts`
registered first over the same context. It throws
`InvalidOperationException` at registration otherwise: a detection stage over
a context that holds no signals would report `Done` while the subject's
signals stay.

`AddTasselliProviderGrantStore<TContext>`
([the grant store](/tasselli-dotnet/0.41.0/en/oidc-login#let-tasselli-keep-and-revoke-the-grants))
registers its own participant, `tasselli.provider-grants`, at the `Product` stage
with the store `provider_grants`, so you do not register another. It revokes the
subject's provider
grants at the providers and deletes the rows. A grant the provider rejected or could not
be reached for is kept and reported `Partial` with `Pending` and `RerunAfter`, never
thrown, so `StopProductsAfterFailure` does not hold back later participants: run again
with the same `ErasureId`.

`AddTasselliMailboxGrants<TContext>`
([mailboxes connected by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes)) registers
`tasselli.mailbox-grants`, at the `Notifications` stage, with the stores
`mailbox_grants` and `mailbox_revocations`. It ends every consent the subject
gave, also for a mailbox that others use, and revokes at the provider. The stage
runs again after the identity stage, so it also ends a consent that was saved
during the run. At Google the revocation waits, so the run reports `Partial` with
`RerunAfter`: run again with the same `ErasureId`. `StopProductsAfterFailure` never
holds this participant back, but if it reports `Failed`, your `Product`
participants do not run; `Partial` does not stop them.

`AddTasselliCalendarGrants<TContext>`
([calendars connected by consent](/tasselli-dotnet/0.41.0/en/connecting-calendars)) registers
`tasselli.calendar-grants` in the same way, with the stores `calendar_grants`,
`calendar_revocations` and `calendar_publications`. Disable the connections of the person
or raise their revision, and delete your copy of their events: Tasselli does not hold
them. It also deletes what it remembers about the calendars it created, in `calendar_publications`. The calendars
stay at the provider: to remove them too, call `ICalendarPublisher.DeleteCalendarAsync`
before the erasure, while the consent is there.

A stage you do not register is not run and not reported. Register a stage for
every Tasselli package that stores data in your host.

With a database per tenant, register `AddTasselliTenantMailErasure()` in place of
`AddTasselliMailErasure<TContext>()`. It runs the mail steps on
each database of the [tenant catalog](/tasselli-dotnet/0.41.0/en/tenant-databases#a-database-per-tenant),
suspended tenants included, and reports one entry per database
index, such as `mail:3`, under the participant `tasselli.mail`, so the report has
the same shape for every subject. A database that fails is reported `Failed` with
`Erasure.ParticipantFailed` and the next one still runs; run again with the same
`ErasureId`. Start fails when both registrations are present, because the router
lists the account database too. It also fails when
`AddTasselliTenantMailOutboxDispatcher` is registered with
`AddTasselliMailErasure<TContext>()`, which would leave the other tenant databases
unerased. It needs `AddTasselliMailOutbox` and the `Application` access role.

## Before you call it

Your code owns three duties Tasselli cannot check:

- **Authorize the caller.** Require a permission named for erasure and a fresh
  step-up. For self-service, take the subject from the authenticated principal,
  never from the request body. Pass the actor key of the person present; under
  impersonation that is the staff member.
- **Make the subject unknown first.** Your resolver and principal source must
  answer null for the subject before the call. `Blocked` is not enough: a
  blocked subject is still mailed email links and gets audit rows. A login
  for a subject you still resolve creates the account again; the report then
  sets `AccountRecreated` and the run is `Incomplete`.
- **Take every request field from your own records.** `Logins`,
  `MailAddresses`, `MailMarkerKeys`, `ActorKeys`, `LegacyTokenUserId` and
  `PreviewTexts` decide what is deleted. Never take them from the request body
  of the person asking. `LegacyTokenUserId` must equal the subject's user id;
  any other value is refused with `Erasure.InvalidRequest`.

**Mail is matched by the subject's key first.** The outbox
stores the account key of `MailOutboxItem.Subject` with each queued mail, and
the mail stage finds every row keyed to the subject whatever its recipient
spelling: you do not need to remember the addresses the subject used.
Notification and digest mail carry the key; set `Subject` on the mail you
enqueue yourself, such as password reset and email login links (see
[enqueue inside your transaction](/tasselli-dotnet/0.41.0/en/background-work#enqueue-inside-your-transaction)).
An outbox row keyed to another subject is never deleted or redacted by
spelling, even when its recipient equals one of `MailAddresses`; the report
counts it in `Protected`. Its delivery log rows are protected only while
Tasselli can prove the link, see the table below.

**Mail without a key is matched by recipient spelling, not by owner.** Rows
enqueued without `Subject` or in a host that ignores the
column carry no key, and Tasselli cannot tell who owns their address today.
Every such row whose recipient equals one of `MailAddresses` is deleted or
redacted, whoever the mail was for. When an address the subject used now
belongs to someone else (a shared mailbox, a recycled address, a colleague who
took over a role address), passing it deletes that person's unkeyed pending
mail and redacts their unkeyed sent mail. Pass only the exact spellings you
mailed the subject at, and only while the subject still owned them. This check
is yours.

Logins are safer: the identity stage asks your
`IAuthenticationAccountResolver` about each login and skips one that resolves
to another account now (see
[read the report](/tasselli-dotnet/0.41.0/en/subject-erasure#read-the-report)). A host without a
resolver has no account to protect and every login is used. Pass in `Logins` also an
address that still waits for its [confirmation](/tasselli-dotnet/0.41.0/en/one-time-intents#confirm-an-email-address),
including a new one the account asked to move to: the mail limits of confirmations
count by address.

## Schedule a reversible deletion

A product that queues deletion (a request with a grace period, cancellable
until it is claimed) registers a gate, so that the erasure refuses to destroy
anything until the product has committed the claim that ends recovery:

```csharp
builder.Services.AddTasselliSubjectErasureGate<DeletionRequestGate>();
```

The request row, its states, the grace period, the scheduler, who may cancel
and the address snapshot stay in your product. Claim with one conditional
update `Pending -> Erasing` that stores a fresh `ErasureId` and commits;
cancel with the same kind of update `Pending -> Cancelled`, so exactly one of
them wins. When you commit the claim, also make the subject unknown to your
resolver.

`ISubjectErasureGate.FindClaimAsync` reads committed data in its own short
read and returns the claim, or null. The erasure confirms only a claim whose
authority, user id and `ErasureId` equal the request's and whose state is
`Erasing` or `Erased`. Anything else, including an exception or a call that
exceeds `SubjectErasureOptions.GateTimeout` (10 seconds by default), answers
`Refused` with `Erasure.NotConfirmed` before any write. The gate runs on every
call, retries included; `Erased` lets the detection rerun go ahead. The gate
protects only hosts that register it.

## Build the request

```csharp
SubjectErasureReport report = await eraser.EraseAsync(
    new SubjectErasureRequest(subject, actorKey)
    {
        ErasureId = claim.ErasureId,                  // reuse it to finish an incomplete run
        Logins = ["ada@example.com", "ada"],          // at most 16
        MailAddresses = ["ada@example.com"],          // exact spellings for mail without a key, at most 16
        MailMarkerKeys = ["welcome:" + userId],       // at most 64
        ActorKeys = ["staff-ada"],                    // keys the subject used as staff, at most 16
        PreviewTexts = ["Ada Lovelace"],              // names to replace in existing previews, at most 8
        LegacyTokenUserId = userId,                   // only when you map RefreshSessions
    },
    cancellationToken
);
```

Store the `ErasureId` with your deletion record before the first call: every
later run of the same erasure needs it.

### Request limits

A request outside these limits answers `Refused` with `Erasure.InvalidRequest`
before any store is read, with one exception: a preview text of 1 or 2
characters. So does an `ErasureId` that already names another audit event.

| Field | Entries | Each entry |
| --- | --- | --- |
| `ErasureId` | 1 | Not `Guid.Empty` |
| `ActorKey` (the person asking) | 1 | 1 to 128 of ASCII letters, digits, `.`, `_`, `:` and `-` |
| `Logins` | At most 16 | 1 to 256 characters, not blank, no control characters |
| `MailAddresses` | At most 16 | 1 to 320 characters, not blank, no control characters |
| `MailMarkerKeys` | At most 64 | 1 to 100 characters, not blank, no control characters |
| `ActorKeys` | At most 16 | As `ActorKey` |
| `PreviewTexts` | At most 8 | Up to 200 characters, not blank, no control characters; 3 or more are replaced, 1 or 2 are skipped |
| `LegacyTokenUserId` | 0 or 1 | Equal to the subject's user id |

The entry limits count the list as you pass it, duplicates included; the run
then removes duplicates (ordinal comparison).

A preview text of 1 or 2 characters does not refuse the run.
Replacing a text that short would mangle unrelated words, so it is left out of
every stage, your participants included, and counted once per distinct text
in `PreviewTextsSkipped`. When that count is not zero, those texts were not
masked anywhere: mask them in your own stores or accept them.

The length counts UTF-16 code units, not letters. A two-ideograph name such as
`李明`, a two-letter name and a single emoji all fall under the skip and stay
unmasked in previews and notification texts. A run with skipped texts still
answers `Completed`: a rerun would skip them again, so `Incomplete` would
never clear. Check `PreviewTextsSkipped` on every report and handle those
names yourself.

### Erase in slices

When a subject has more logins, addresses, marker keys, actor keys or preview
texts than one request takes, run the erasure several times with the same
`ErasureId`, each time with the next slice:

```csharp
foreach (string[] slice in logins.Chunk(16))
{
    SubjectErasureReport part = await eraser.EraseAsync(
        new SubjectErasureRequest(subject, actorKey)
        {
            ErasureId = erasureId,
            Logins = [.. slice],
        },
        cancellationToken
    );
    // check part.Status as below
}
```

Every run erases what the subject key alone reaches and what its own slice
names. The first run writes the one erasure event; the later slices find it,
write no second event (`EventWritten` is false) and still erase their texts.
A new `ErasureId` per slice would write one event per slice. Read the report
of every slice: the erasure is complete when each part of it was.

## What happens to each table

| Data | Action |
| --- | --- |
| Account, factors, password, passkey credential ids, continuations | Deleted. Device keys live in the account payload, so they go with it, and their `Hash("device-key:" + id)` rows in `authentication_credentials` go with the index rows of the account, which frees the public key |
| OIDC and runtime provider login intents that carry the subject in a Reauthenticate context | Deleted; `Failed` with `Erasure.StoreUnreachable` when the registered `IOidcLoginIntentStore` or `IExternalLoginIntentStore` keeps them outside the identity context |
| Sessions and tokens of the subject, and impersonation sessions it held on other accounts | Deleted |
| Challenges | Each payload decrypted and matched; the subject's deleted |
| One-time intents, consumed or not | Deleted; `Failed` with `Erasure.StoreUnreachable` when the registered intent store keeps them outside the identity context |
| Attempt limits keyed by the subject or by a named login | Deleted for every window configured now; a login your resolver maps to another account now is skipped; `Failed` with `Erasure.StoreUnreachable` when the registered action limiter keeps them outside the identity context |
| Action confirmation rows (`authentication_action_confirmations`) of the subject | Deleted; `Failed` with `Erasure.StoreUnreachable` when the registered `IActionConfirmationStore` keeps them outside the identity context |
| Provider grants (`provider_grants`) bound to the subject | Revoked at the provider, then deleted: every client of every account. Kept, with `Partial`, when the provider rejected the request or could not be reached, unless `DeleteUnrevokedOnErasure` deletes them as abandoned. A grant that cannot be revoked (`Unsupported`) or whose own payload can never be read is deleted and audited as abandoned; while the key store does not answer, or the account hash key of the store cannot be read or its row is missing, the grants are kept with `Partial` and counted `Unreadable`. Only with `AddTasselliProviderGrantStore`; the audit events stay |
| Consents of connected mailboxes (`mailbox_grants`, `mailbox_revocations`) given by the subject | The token is revoked at the provider and removed; Microsoft cannot revoke one consent. The ended row stays without token, account and subject, so queued mail waits until the mailbox is connected again, by any account, for at most `MailboxTokenOptions.HoldQueuedMail`, three days by default. Raise the revision of the mailbox too, because a node can go on sending with an access token in memory for about an hour. `Partial` with `RerunAfter` while a row of the subject holds a token. Only with `AddTasselliMailboxGrants` |
| Consents of connected calendars (`calendar_grants`, `calendar_revocations`, `calendar_publications`) given by the subject | The token is revoked at the provider and removed; Microsoft cannot revoke one consent. The ended row stays without token, account and subject, and any account may connect it next. Raise the revision of the connection too, because a node can go on reading or publishing with an access token in memory for about an hour. The rows of `calendar_publications` are deleted, also after a disconnect; the calendars stay at the provider. `Partial` with `RerunAfter` while a row of the subject holds a token. Only with `AddTasselliCalendarGrants` |
| Remembered factor rows (`authentication_remembered_factors`) of the subject | Deleted; their audit events stay. `Failed` with `Erasure.StoreUnreachable` when the registered `IRememberedFactorStore` keeps them outside the identity context. A host that does not map the table, because it never sets `RememberedFactor`, has nothing to erase and no `Failed` |
| `access.zone-test.subject` limit rows and the author key of runtime blocks | The limit rows are deleted. The author key of a block the subject wrote is set to null; the block stays. `Failed` with `Erasure.StoreUnreachable` when the access tables live outside the identity context |
| Attempt limits keyed by login or subject and network (`*.pair`), or by session (`mfa.step-up.session`) | Kept until they expire: the network or the session is not known |
| Access context rows of the subject and of its actor keys | Deleted, without a second event; `Failed` with `Erasure.StoreUnreachable` when the registered access context store is over another context |
| Detection signals of the subject | Deleted after source and detail are removed from the deliveries of their alerts |
| Other signals naming one of `ActorKeys` | Actor removed |
| Unsent mail (`Pending`, `Failed`, `Superseded`, `Cancelled`) keyed to the subject, or without a key at a named spelling | Deleted |
| Sent or possibly sent mail (`Accepted`, `UnknownOutcome`, retried `Pending`) found the same way | Kept until its retention; recipient replaced with `erased@erased.invalid`, payloads, account key, [trace id](/tasselli-dotnet/0.41.0/en/background-work#find-the-mail-of-a-request), `CorrelationKey`, `Context`, `SupersedeKey` and `DeduplicationKey` removed |
| Error texts of those mail rows, and subjects and error texts of their delivery log rows | The `CorrelationKey` of the log is removed; the texts are replaced with `erased:<ErasureId>`; the delivery log of a row found by key is found through `OutboxItemId`, whatever its spelling |
| Outbox rows at a named spelling keyed to another subject | Untouched; counted in `Protected` |
| Delivery log rows at a named spelling whose outbox row is still stored and keyed to another subject | Untouched; counted in `Protected`. When ownership cannot be proven (the log does not map `OutboxItemId`, the row has none, or its outbox row was already purged) the row is redacted by spelling, as for mail without a key |
| Mail previews of those rows | Anonymized: addresses and `PreviewTexts` replaced, expiry unchanged |
| By-value attachments of a deleted or redacted mail row | Removed with the payload. Referenced attachments are the host's own stored bytes: your participant erases them |
| The subject in Cc, Bcc or Reply-To of other people's queued mail | Removed, display name included; the mail is still sent. Entries are compared as text (case, inner whitespace, quotes, comments, angle brackets and trailing dots ignored), so a spelling the mail parsers read differently goes too; an entry no parser reads that still carries the subject's local part stays and is counted `Unreadable`. An entry whose display name holds the subject's address (`"ada@example.com" <bob@example.com>`) is removed too, so that recipient loses the copy |
| Notifications addressed to the subject, with everything that hangs from them, in every database the router lists | Deleted |
| Notifications the subject wrote, that mention it or that name it as staff in their source key | Kept; author, mention and source key reference removed, `MailAddresses` and `PreviewTexts` replaced in titles and texts, parameters emptied, trace id cleared, link kept; delivery address snapshots matching `MailAddresses` cleared |
| The subject's notification reads, watermarks, preferences, digest settings, digests, recipient rows, pushes and unsubscribe targets | Deleted |
| Document presence entries of the subject (`presence_entries`) | Presence adds no erasure participant: the `Erased` session end and the presence sweep remove them within `EntryLifetime + SweepInterval` (see [Document presence](/tasselli-dotnet/0.41.0/en/presence#subject-erasure)) |
| Usage memory rows of the subject and its opt-out flag (`usage_entries`, `usage_opt_outs`) | Deleted by account key at the `Product` stage when `AddTasselliUsageStore` (or `AddTasselliUsageErasure`) is registered; the report asks for a rerun after `ErasureRerunAfter` (see [Search and usage memory](/tasselli-dotnet/0.41.0/en/search#subject-erasure-tenant-removal-and-export)) |
| Verifications in the background (`audit_verifications`) of the subject or started while impersonating it, also by one of `ActorKeys` | Deleted by the `tasselli.audit-verifications` participant at the `Product` stage when `AddTasselliAuditVerifications` is registered (see [the audit trail](/tasselli-dotnet/0.41.0/en/audit-trail#verify-a-long-chain-in-the-background)) |
| Webhook messages that name the subject in `SubjectKeys`, with their deliveries and attempts, in every database the router lists | Deleted by the `tasselli.webhooks` participant at the `Notifications` stage when `AddTasselliWebhookStore` is registered; subscription authors that name the subject are replaced with `[erased]`. A message published without `SubjectKeys` stays until `Retention` (see [Send webhooks to your tenants](/tasselli-dotnet/0.41.0/en/outbound-webhooks#tenancy-and-erasure)) |
| Recorded requests with an `Idempotency-Key` (`idempotency_requests`) of the subject, also those made while impersonating it, in every database the router lists | Deleted by the `tasselli.idempotency` participant at the `Notifications` stage when `AddTasselliIdempotencyStore` is registered |
| Legacy `RefreshSessions` and `UserSessionCounters` | Deleted for `LegacyTokenUserId` |
| `authentication_audit`, `authentication_audit_action`, `authentication_audit_access`, access chain | Kept; one `Authentication.SubjectErased` event added. The action detail rows hold digests and codes only, and redacting them would break the chain hash |
| Audit trail entries (change log) | Kept until their chain is retired; actor keys stay computable from the user id (see [the audit trail](/tasselli-dotnet/0.41.0/en/audit-trail#erasure-and-the-audit-trail)) |

The `erased:<ErasureId>` token resolves to the erasure event, whose `Id` is the
`ErasureId`. Anyone who can read `authentication_audit` and knows the user id
can link it to the subject, so it is pseudonymization, not anonymization.

The event holds the subject key only when earlier audit rows already hold it,
and the actor key; no address, login or count. For a self-service erasure of
a subject without audit rows, pass a fixed actor key such as `self-service`.

## Order of the stages

The order is fixed:

1. Mail, so pending mail is not sent while slower stages run.
2. Notifications, one report entry per database (see
   [Erasure](/tasselli-dotnet/0.41.0/en/notifications#erasure)).
3. Detection.
4. Legacy token sessions.
5. Your product participants.
6. The identity stage: it deletes its rows and writes the event in one
   transaction.
7. Notifications and mail again, for anything written or enqueued meanwhile.

Within a stage, the Tasselli stores run first, then the participants that
declare that stage, in the order you registered them. A participant that
declares the `Mail` or `Notifications` stage runs twice per run, in step 1 or
2 and again in step 7.

By default every stage runs even when an earlier one failed: a failure is
recorded as `Failed` and the run goes on, so the run erases as much as it can.
A participant therefore cannot assume that an earlier one succeeded. Two rules
follow:

- **Register a dependent participant first.** When one participant needs rows
  another deletes (for example the order ids it finds through your user row),
  register the one that reads before the one that deletes.
- **Make every participant idempotent.** A rerun calls it again after a
  failure anywhere in the run, and with the same `ErasureId` it must change
  nothing more and report the same stores.

### Stop after a failed participant

When ordering and idempotency are not enough, because a later participant
must not run once an earlier one failed (it deletes the rows the failed one
still needs to read), turn on `StopProductsAfterFailure`:

```csharp
builder.Services.AddTasselliSubjectErasure(options =>
    options.StopProductsAfterFailure = true
);
```

After the first participant with a `Failed` store, the `Product` participants
not yet run are not called. Each of their declared stores is reported
`Skipped` with `Erasure.ParticipantNotRun` and the run is `Incomplete`; a
rerun with the same `ErasureId` runs them. Participants of earlier stages, the
Tasselli stores, the identity stage and the second notification and mail pass
always run, so the event is written and late mail is still erased. A decoy run
never calls participants and answers as before. Leave the option off unless
your participants depend on each other: with it on, one failing participant
holds back the erasure of every later product store until the rerun.

### See earlier outcomes

`SubjectErasureContext.EarlierStores` holds the store reports
of the same run before the call, in report order: Tasselli stores and
participants alike, and in the second pass the identity stage too. A
participant can check there whether a store it depends on ended `Done` before
it deletes anything. It is a snapshot of this run only: on a rerun an earlier
store may report zeros because its rows went in an earlier run.

## Read the report

The report carries counts per participant and store, never keys, addresses or
texts. Decide on `Status`, never on the counts alone:

| `Status` | When | What to do |
| --- | --- | --- |
| `Completed` | Every store `Done` or `Skipped` (not with `Erasure.ParticipantNotRun`), nothing `Pending` or `Unreadable`, no `RerunAfter` and the account row gone | Nothing more for this request (or this slice) |
| `Incomplete` | A store `Failed` or `Partial`, a participant not run (`Erasure.ParticipantNotRun`), rows `Pending` or `Unreadable`, a `RerunAfter`, or `AccountRecreated` | Fix the cause the table below names, then run again with the same `ErasureId` |
| `Refused` | An invalid request (`Erasure.InvalidRequest`), a gate that did not confirm (`Erasure.NotConfirmed`) or a legacy call on a current user id (`Erasure.NotLegacy`) | Nothing was touched; fix the request or the claim |

A `Partial` store, a pending `RerunAfter` and `AccountRecreated` each make the
run `Incomplete`.

| Sign in the report | Meaning | What to do |
| --- | --- | --- |
| `RerunAfter` on the report | Signals still queued in memory on some node are written after the detection stage | Wait that long plus your longest node clock skew, then run once more with the same `ErasureId` |
| `AccountRecreated` | The account row exists again after the identity stage: something still resolves the subject | Make the subject unknown to your resolver and principal source, then run again |
| A store `Failed` with `Erasure.ParticipantFailed` | That stage threw | Run again; if it keeps failing, read your logs |
| A store `Failed` with `Erasure.StoreUnreachable` | A registered intent store, action limiter, action confirmation store, remembered factor store or access context store keeps its rows outside the identity erasure context | Map those tables in that context, or register the Tasselli EF stores over it |
| A store `Failed` with `Erasure.StoreNotReported` | Your participant returned no entry for a store it declares | Fix the participant (see [your participants](/tasselli-dotnet/0.41.0/en/subject-erasure#your-participants)) |
| A store `Skipped` with `Erasure.ParticipantNotRun` | `StopProductsAfterFailure` held back this participant after an earlier one failed | Fix the failure, then run again with the same `ErasureId` |
| A store `Partial` | Some rows were left for a retry; `action_limits` is `Partial` when your resolver threw for a login | Run again |
| `Pending` above zero | Mail was in flight | Run again later |
| `Unreadable` above zero | Rows failed to decrypt | See below; challenges go with the session prune, the others need your action |
| `LoginsSkipped` above zero | Logins whose attempt limits were kept: your resolver maps them to another account now, or threw | Nothing when another account owns them; when it threw, the run is `Incomplete` and a rerun checks again |
| `PreviewTextsSkipped` above zero | Preview texts of 1 or 2 characters were not replaced | Mask them yourself or accept them |
| `Protected` above zero on `mail_outbox` or `mail_delivery_log` | Rows at a spelling you named that are keyed to another subject's mail; left untouched | Check that they are not the subject's: a wrong `Subject` at enqueue, or a shared mailbox keyed to someone else, keeps them out of this erasure. Erase or redact those yourself |
| `MatchedBySubjectKey` and `MatchedByText` | How the deleted and redacted rows of `mail_outbox` and `mail_delivery_log` were found: by the subject's key, or by a spelling on a row without a key | Nothing; `MatchedByText` falls to zero once every mail you queue carries `Subject` |

A new `ErasureId` is a new erasure with its own event; reuse the id until the
run answers `Completed`.

### Rerun after RerunAfter

Run the erasure again once, after `RerunAfter` plus your longest node clock
skew, with the same `ErasureId`. A rerun after the delay returns no
`RerunAfter` and, with nothing else open, answers `Completed`. The delay
counts from the erasure event, which the first run writes: a run before the
delay has passed (an impatient retry, a later slice) returns the time left,
so a host that always waits `RerunAfter` converges. The report's `RerunAfter`
is the longest delay any store asks for.

```csharp
SubjectErasureReport report;
int attempts = 0;
do
{
    report = await eraser.EraseAsync(request, cancellationToken);
    if (report.Status != SubjectErasureStatus.Incomplete || ++attempts == 5)
    {
        break;
    }
    await Task.Delay(
        (report.RerunAfter ?? TimeSpan.FromMinutes(1)) + maxClockSkew,
        cancellationToken
    );
} while (true);
// Completed: done. Refused or still Incomplete: alert an operator with the report.
```

A run still `Incomplete` after a few attempts usually needs a person:
`AccountRecreated`, `Erasure.StoreUnreachable`, `Erasure.StoreNotReported` and
`Unreadable` do not go away by waiting, except for challenges that a session
prune deletes, as described below.

### Stores left unreadable or unreachable

A mail row whose preview fails to decrypt keeps its recipient, so a retry
finds the preview again; its payloads are removed, its error text replaced
and it is never sent again. The row is still purged `CompletedRetention`
after it completed, while the preview lives until its own expiry; after the
purge no run finds that preview. When a run reports `mail_previews` with
`Unreadable`, delete those previews by hand: no configured key reads them.

The identity stage erases intents, attempt limits and access context rows in
the context you pass to `AddTasselliIdentityErasure`. When the intent store,
the action limiter or the access context store you registered keeps its rows
elsewhere (another context, or a store of your own), the identity stage
cannot reach them: that store's entry is `Failed` with
`Erasure.StoreUnreachable` and the run stays `Incomplete`. Map those tables in
the identity erasure context, or register the stores over it. The check
accepts only the Tasselli EF stores over that context: a decorator you
register around one of them is reported unreachable too, and every run
stays `Incomplete`. This is a known limitation; register the
Tasselli store undecorated when you need `Completed` runs.

Any challenge that fails to decrypt (a rotated or lost key) is counted
`Unreadable` on every run, and keeps every erasure `Incomplete` while it is
stored. `PruneSessionsAsync` deletes expired challenges without decrypting
them, and `AddTasselliSessionPruning` runs it every 15 minutes by default. Once
the challenge has expired and the next prune has deleted it, run the erasure
again. Delete undecryptable challenges by hand, after you have checked them, only
where no prune reaches them: the host runs none, the context of its session
store does not map the challenges, or it uses strong authentication without
interactive sessions.

## Your participants

Implement `ISubjectErasureParticipant` for each store you own (your user
table, your own mail, product attempt limits, anything keyed by your user id):

- declare the stores you report in `Stores`, and return one entry for every
  declared store on every run, zeros included. A declared store
  you leave out is reported `Failed` with `Erasure.StoreNotReported` and the
  run stays `Incomplete`. It matters for decoys too: a decoy run reports every
  declared store `Done` with zeros, so a participant that leaves a store out
  for real subjects lets anyone who reads reports tell a decoy apart;
- report only declared stores: a report for an undeclared store fails every
  store of that participant;
- be idempotent per `ErasureId` and do not throw for "nothing found";
- read `context.EarlierStores` when you depend on a store that ran before you
  (see [earlier outcomes](/tasselli-dotnet/0.41.0/en/subject-erasure#see-earlier-outcomes));
- throw on failure: the run records `Failed` and goes on, and never copies the
  exception message;
- never write `authentication_audit` rows;
- delete with `ExecuteDelete` and record your own audit draft without the
  personal values, or mark those fields `Protected`: a tracked delete through
  a context with the audit interceptor copies the row's values into the audit
  trail;
- when your partition resolver derives a tenant from the subject key through
  your data, keep that mapping until `EraseAsync` returns `Completed`, so the
  event lands in the subject's tenant chain;
- with a database per tenant, register `AddTasselliTenantMailErasure()` for the
  mail and reach every tenant database from your participant, as shown below;
- redact any shadow columns you added to the outbox or the delivery log.

```csharp
public sealed class UserErasure(AppDbContext db) : ISubjectErasureParticipant
{
    public string Name => "product.users";
    public SubjectErasureStage Stage => SubjectErasureStage.Product;
    public ImmutableArray<string> Stores => ["users", "user_tokens"];

    public async Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
        SubjectErasureContext context,
        CancellationToken cancellationToken
    )
    {
        Guid id = context.Request.Subject.UserId;
        int tokens = await db.UserTokens
            .Where(row => row.UserId == id)
            .ExecuteDeleteAsync(cancellationToken);
        int users = await db.Users
            .Where(row => row.Id == id)
            .ExecuteDeleteAsync(cancellationToken);
        return
        [
            new(Name, "users", SubjectErasureOutcome.Done) { Deleted = users },
            new(Name, "user_tokens", SubjectErasureOutcome.Done) { Deleted = tokens },
        ];
    }
}
```

A participant runs once for each erasure, not once for each database. With a
database per tenant it opens every tenant through the router, which includes the
suspended ones; `ITenantScope.RunAsync` refuses those and would leave personal
data behind:

```csharp
await foreach (TenantDatabase database in router.AllAsync(cancellationToken))
{
    // The account database is index 0.
    if (database.Index == router.AccountDatabase.Index)
    {
        continue;
    }
    await using var tenant = (TenantDb)await router.OpenAsync(
        database, TenantDatabaseAccess.Application, cancellationToken);
    await EraseInTenantAsync(tenant, context, cancellationToken);
}
```

With [one database for all tenants](/tasselli-dotnet/0.41.0/en/tenant-isolation#work-across-tenants) it
runs inside `ITenantRows.RunAcrossTenantsAsync` and names the filter it ignores.

The [password write participant](/tasselli-dotnet/0.41.0/en/passwords) is not called: deleting the
password is not a password write. End personal API tokens in your erasure
participant too.

## Decoys

A decoy is never erased. The erasure looks the subject up in the decoy
catalog after reloading it on this node; when the catalog cannot confirm the
answer the run ends `Incomplete` with one `tasselli.decoys` store `Failed` and
nothing touched. For a decoy, the run answers exactly as for a subject with
nothing to erase, changes no row, never calls your participants, writes the
erasure event and queues one `decoy.erasure.attempt` signal whose detail is the
`ErasureId`. The detection stage makes the same fresh catalog lookup for a
decoy as for a real subject, and asks for the same `RerunAfter`. When the
catalog cannot check a requested login or address, the run ends the same way,
with nothing touched. One difference stays: a requested address the catalog
does not know as the decoy's is still reported 0 on a decoy run, where a real
run would erase or redact its mail; only a requester who names a third
party's address with mail can see it, and the attempt still raises
`decoy.erasure.attempt`.

## What remains

| Residual | Bound |
| --- | --- |
| Attempt limit pair and session rows | Your longest pair window, at most 366 days; state it in your records of processing |
| Attempt limits under a changed window or a rotated partition key | Their expiry |
| Attempt limits of a login another account resolves to now (`LoginsSkipped`) | That account's; they are not the subject's to erase |
| Attempt limits of a login now held by an account your resolver does not return (disabled or not eligible, so it answers null) | None: they are reset with the subject's, which resets that account's counters too |
| Mail without a key at a recipient spelling you did not name, marker keys or texts you did not name | Your participant |
| Delivery log rows of keyed mail whose outbox row was already purged, at a spelling you did not name | `DeliveryLogRetention`, or your own purge |
| Preview texts of 1 or 2 characters (`PreviewTextsSkipped`) | Your participant, or accepted |
| Personal data in mail models, subjects, contexts or keys of other people's mail | Until sent or purged |
| File names and by-value attachment bytes in other people's queued mail that mention the subject | Until that mail is sent and purged after `CompletedRetention`; the erasure does not read them |
| Bytes an attachment reference points to | Your participant; Tasselli stores no copy |
| Previews of other people's mail that mention the subject, names you did not pass | Preview retention, at most 365 days |
| Previews of the subject's mail whose outbox row was already purged, including a row held for an undecryptable preview | Preview retention, at most 365 days; new previews mask the item's addresses by default |
| Signals under a rotated detection key | Counted `Unreadable`; delete them as the detection guide says |
| Recorded responses of API keys and of other people that mention the subject (`idempotency_requests`) | `TasselliIdempotencyOptions.Window`, 24 hours by default |
| A BFF assertion issued before the identity stage | `AccessLifetime`, at most 15 minutes |
| Challenges that fail to decrypt | Their expiry and the next session prune, or your own delete where no prune reaches them. Every erasure still decrypts the whole table |

Keep EF sensitive data logging off in production: the erasure passes addresses
and logins as query parameters.

A restore of the database brings erased people back. The
[recovery after a restore](/tasselli-dotnet/0.41.0/en/recovery-after-restore#erasures) erases them again
from a log that you keep outside the database.

## Erase rows left under a legacy user id

A legacy user id is user id text that is not the lowercase `"D"` form of a
Guid: an email, a username, a number, an uppercase or braced Guid. Such a text
gives a different account key from the Guid the subject is re-enrolled under,
so the subject signs in again and enrolls its factors again under a new key,
and the rows under the old key stay until they are erased; until then
`ProbeKeyRingAsync` counts such an account row as failed, and
`BackfillFactorSummariesAsync` and `ClearFactorSummariesAsync` throw on a batch
that holds one, on every run.

Product migration code erases those rows with `ILegacySubjectEraser`,
registered by `AddTasselliLegacySubjectErasure<TContext>()`. Startup fails
without your `ILegacySubjectErasureAuthorizer`, which confirms the exact
authority, legacy text, replacement user id, tenant partition and `ErasureId`
from your committed re-enrolment record. The legacy text is used exactly as
stored: never trimmed, case-folded or parsed, and a canonical Guid text answers
`Erasure.NotLegacy`. An account row under the old key must name exactly that
text, and the access chain and your partition resolver must agree with the
tenant you assert; otherwise the call is refused with nothing written. Only
rows proven to belong to the old key or the exact pair are touched; nothing
keyed by a current user id is. The request limits, slices and report above
apply to it too.

A re-enrolled subject often keeps its address. Mail keyed to the current
subject, or to any account, is left untouched and counted in `Protected`.
`MailAddresses` are still applied as given to mail without a key: name only
addresses the current subject no longer uses, otherwise the legacy erasure
deletes its unkeyed pending mail and redacts its unkeyed sent mail. A login
your resolver maps to the current subject (or any other account) is skipped
and counted in `LoginsSkipped`, so its attempt limits stay; without a resolver
every login is applied as given.

Next: [the access context](/tasselli-dotnet/0.41.0/en/access-context) and
[the audit trail](/tasselli-dotnet/0.41.0/en/audit-trail#erasure-and-the-audit-trail).
