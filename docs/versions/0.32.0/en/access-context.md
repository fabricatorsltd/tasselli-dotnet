# Record where sign-ins come from

Use the access context to keep the client data of authentication events: the IP
address, the user agent, client labels and a client-reported location. You can
show it on a "recent activity" page, hand it to staff investigating an account,
or feed your own alerting. It is an authentication security feature. It needs
no [audit trail](/tasselli-dotnet/0.32.0/en/audit-trail), and the audit trail needs no access context.
Available since **0.27.0**.

The data is descriptive. Tasselli never uses it to allow, deny or step up a
request, and it is never identity or assurance proof.

## Register the access context

Reference `Tasselli.Authentication.EntityFrameworkCore`, apply the mapping
and generate the migration with your own EF tooling. Tasselli ships none, and
the migration adds one table, `authentication_access_context`:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationAccessContextConfiguration("security"));
```

Register the options and the store next to your other authentication
registrations, and add the middleware to the request pipeline:

```csharp
builder.Services.AddTasselliAccessContext(options =>
{
    options.CaptureIpAddress = true;
    options.CaptureUserAgent = true;
    options.Retention = TimeSpan.FromDays(90);
});
builder.Services.AddTasselliAccessContextStore<AppDbContext>();

app.UseTasselliAccessContext();
```

- `AddTasselliAccessContext` registers the request accessor
  (`IAccessContextAccessor`) and validates `AccessContextOptions` at start.
- `AddTasselliAccessContextStore<TContext>` registers `IAccessContextStore`
  and `IAccessHistory` on the strong authentication tables. It fails at start
  when `AddTasselliAccessContext` is missing.
- `UseTasselliAccessContext` throws at startup when
  `AddTasselliAccessContext` is missing. Place it after the middleware that
  resolves the client address (`UseBffClientIp` or the forwarded-headers
  middleware): it reads the same trusted resolution, `GetClientIp`, and never
  the raw forwarded headers.
- The strong authentication store writes one `authentication_access_context`
  row next to each `authentication_audit` row, in the same transaction, when
  the context maps the table and at least one field was captured. Without the
  mapping the events are still written and no client data is stored.
- Outside a request that `UseTasselliAccessContext` started, such as
  background work, the accessor is empty and no row is written. The middleware
  clears the accessor when the request ends, so work you start from a request
  and do not await never sees that request's address.

## Choose what to capture

Every capture is off by default.

| Option | Default | Captures |
| --- | --- | --- |
| `CaptureIpAddress` | `false` | The trusted client IP from `GetClientIp` |
| `CaptureUserAgent` | `false` | The `User-Agent` header, cut to 512 characters |
| `CaptureClientLabels` | `false` | The device name and client version reported at login |
| `CaptureLocation` | `false` | The client-reported location, only with consent (see below) |
| `IpPrecision` | `Full` | `Full` or `Truncated` (IPv4 `/24`, IPv6 `/48`) |
| `LocationPrecision` | `Rounded` | `Rounded` or `Exact` |
| `LocationDecimalPlaces` | `2` | Decimal places of `Rounded`, 0 to 6 |
| `Retention` | 180 days | How long a row is kept, 1 day to 3650 days |

`Full` is the default because an investigation needs the whole address; the
180-day retention bounds how long it stays. Choose `Truncated` when your
purpose does not need the host part. An invalid combination fails at start.

### Relation to the session capture flags

`SessionHttpOptions` has its own flags: `CaptureUserAgent`, `CaptureIpAddress`,
`CaptureDeviceInformation` and `CaptureClientLocation`. They fill the login
information stored with the session itself. The access context options are
separate: enabling one set does not enable the other.

| You want | Set |
| --- | --- |
| IP or user agent on each event | `AccessContextOptions.CaptureIpAddress` or `CaptureUserAgent` |
| IP or user agent on the session | `SessionHttpOptions.CaptureIpAddress` or `CaptureUserAgent` |
| Device name and client version on each event, from the HTTP login routes | `SessionHttpOptions.CaptureDeviceInformation` and `AccessContextOptions.CaptureClientLabels` |
| Location on each event, from the HTTP login routes | `SessionHttpOptions.CaptureClientLocation` and `AccessContextOptions.CaptureLocation` |

The HTTP transport rejects login information that carries labels or a location
unless its own flag is on, so both flags are needed. Client labels and location
reach the access context only when a session starts: Tasselli reads them from
the validated login information of that call. A failed password attempt, a
step-up or a refresh records the IP address and user agent, not labels or
location.

## Location and consent

A location is a pair of coordinates, an accuracy in meters and a capture time
that the client reports with `ConsentReported = true`. Tasselli stores it and
nothing else:

- It is client-reported and unverified. Treat it as a hint, never as proof of
  where someone is.
- It is never derived from an IP address. Tasselli has no IP-to-location
  lookup.
- Tasselli never uses it for an authorization or risk decision.
- A location without `ConsentReported` is refused with
  `Authentication.InvalidLoginInformation`, as are coordinates out of range, an
  accuracy above 100 km and a capture time more than 5 minutes ahead or more
  than a day old.
- `ClientReportedLocation.ConsentReference` (at most 128 characters) holds your
  consent record id or version, so you can trace the consent later. Tasselli
  stores no consent records: the consent text, its versions and its withdrawal
  are the product's.

## Reduce the precision

With `LocationPrecision.Rounded`, Tasselli rounds latitude and longitude to
`LocationDecimalPlaces` before storage (2 places is about 1.1 km at the
equator) and raises `AccuracyMeters` to at least the rounding error, so the
stored accuracy never claims more than the coordinates keep. Set
`LocationPrecision.Exact` only with a purpose written in your records of
processing.

## Retention and pruning

Each row expires `Retention` after its event. The event row in
`authentication_audit` stays; only the client data goes. Nothing prunes by
itself: the host schedules it, for example from a background job.

```csharp
int deleted;
do
{
    deleted = await store.PruneAccessContextAsync(clock.GetUtcNow(), 500, cancellationToken);
} while (deleted > 0);
```

`PruneAccessContextAsync(now, batchSize, cancellationToken)` deletes up to
`batchSize` expired rows (1 to 1000) and returns the count, so call it until it
returns 0. Resolve `IAccessContextStore` from a scope. A row past its expiry is
already hidden from the history, whether or not it has been pruned.

The protected context is encrypted with the authentication state protector, so
the table holds no readable address. Each row also keeps a commitment, a hash
over the context and a random salt that lives only inside the encrypted
payload. It lets the [access chain](/tasselli-dotnet/0.32.0/en/audit-trail) stay verifiable after the
row is gone, and once the row is deleted the salt is gone, so the hash cannot be
guessed back to an address.

## Erase on request

To erase before the retention ends, for example after a data subject request:

```csharp
int removed = await store.EraseAccessContextAsync(
    subject,
    actorKey: staffKey,
    clock.GetUtcNow(),
    cancellationToken
);
```

`EraseAccessContextAsync` deletes every access context row of that subject and
writes one `Authentication.AccessContextErased` event in the same transaction.
The erasure event carries no client data, so it does not store your requester's
address under the subject. The events stay, and the call returns the number of
rows deleted. `actorKey` is the staff member who asked, or `null`.

## Erase a data subject

`EraseAccessContextAsync` covers one table. To erase or redact everything
Tasselli stores about one person, call `ISubjectEraser`. It is a library call:
Tasselli maps no route for it. Available since **0.29.0**.

Register it with one participant per package you use. The identity stage is
required, because it writes the erasure event:

```csharp
builder.Services.AddTasselliSubjectErasure();
builder.Services.AddTasselliIdentityErasure<AppDbContext>();
builder.Services.AddTasselliMailErasure<AppDbContext>();              // Tasselli.Infrastructure
builder.Services.AddTasselliNotificationErasure();                    // Tasselli.Infrastructure, every router database
builder.Services.AddTasselliDetectionErasure<DetectionDbContext>();   // Tasselli.Detection.EntityFrameworkCore
builder.Services.AddTasselliLegacySessionErasure<AppDbContext>();     // legacy refresh sessions
builder.Services.AddTasselliSubjectErasureParticipant<UserErasure>(); // your own stores
```

`AddTasselliIdentityErasure` uses the strong authentication store you
registered with `AddStrongAuthenticationStore` over the same context, so the
event gets its access chain rows and partition like any other event. Startup
fails without it, and fails when one of your participants declares the
reserved `Identity` stage.

### Before you call it

Your code owns three duties Tasselli cannot check:

- **Authorize the caller.** Require a permission named for erasure and a fresh
  step-up. For self-service, take the subject from the authenticated principal,
  never from the request body. Pass the actor key of the person present; under
  impersonation that is the staff member.
- **Make the subject unknown first.** Your resolver and principal source must
  answer null for the subject before the call. `Blocked` is not enough: a
  blocked subject is still mailed email links and gets audit rows. A login
  for a subject you still resolve creates the account again; the report then
  sets `AccountRecreated`.
- **Take every request field from your own records.** `Logins`,
  `MailAddresses`, `MailMarkerKeys`, `ActorKeys`, `LegacyTokenUserId` and
  `PreviewTexts` decide what is deleted. A wrong value resets another
  person's attempt limits or redacts another person's mail.
  `LegacyTokenUserId` must equal the subject's user id; any other value is
  refused with `Erasure.InvalidRequest`.

```csharp
SubjectErasureReport report = await eraser.EraseAsync(
    new SubjectErasureRequest(subject, actorKey)
    {
        ErasureId = request.ErasureId,                // reuse it to finish an incomplete run
        Logins = ["ada@example.com", "ada"],          // at most 16
        MailAddresses = ["ada@example.com"],          // exact spellings you mailed, at most 16
        MailMarkerKeys = ["welcome:" + userId],       // at most 64
        ActorKeys = ["staff-ada"],                    // keys the subject used as staff, at most 16
        PreviewTexts = ["Ada Lovelace"],              // names to replace in existing previews, at most 8
        LegacyTokenUserId = userId,                   // only when you map RefreshSessions
    },
    cancellationToken
);
```

An invalid request answers `Refused` with `Erasure.InvalidRequest` before any
store is read. So does an `ErasureId` that already names another audit event.

### What happens to each table

| Data | Action |
| --- | --- |
| Account, factors, password, passkey credential ids, continuations | Deleted |
| OIDC and runtime provider login intents that carry the subject in a Reauthenticate context (since 0.30.0) | Deleted; `Failed` with `Erasure.StoreUnreachable` when the registered `IOidcLoginIntentStore` or `IExternalLoginIntentStore` keeps them outside the identity context |
| Sessions and tokens of the subject, and impersonation sessions it held on other accounts | Deleted |
| Challenges | Each payload decrypted and matched; the subject's deleted |
| One-time intents, consumed or not | Deleted; `Failed` with `Erasure.StoreUnreachable` when the registered intent store keeps them outside the identity context |
| Attempt limits keyed by the subject or by a named login | Deleted for every window configured now; `Failed` with `Erasure.StoreUnreachable` when the registered action limiter keeps them outside the identity context |
| Attempt limits keyed by login or subject and network (`*.pair`) | Kept until they expire: the network is not known |
| Access context rows of the subject and of its actor keys | Deleted, without a second event; `Failed` with `Erasure.StoreUnreachable` when the registered access context store is over another context |
| Detection signals of the subject | Deleted after source and detail are removed from the deliveries of their alerts |
| Other signals naming one of `ActorKeys` | Actor removed |
| Unsent mail (`Pending`, `Failed`, `Superseded`, `Cancelled`) | Deleted |
| Sent or possibly sent mail (`Accepted`, `UnknownOutcome`, retried `Pending`) | Kept until its retention; recipient replaced with `erased@erased.invalid`, payloads removed |
| Error texts of those mail rows and delivery log rows | Replaced with `erased:<ErasureId>` |
| Mail previews of those rows | Anonymized: addresses and `PreviewTexts` replaced, expiry unchanged |
| The subject in Cc, Bcc or Reply-To of other people's queued mail | Removed, display name included; the mail is still sent. Entries are compared as text (case, inner whitespace, quotes, comments, angle brackets and trailing dots ignored), so a spelling the mail parsers read differently goes too; an entry no parser reads that still carries the subject's local part stays and is counted `Unreadable`. An entry whose display name holds the subject's address (`"ada@example.com" <bob@example.com>`) is removed too, so that recipient loses the copy |
| Notifications addressed to the subject, with everything that hangs from them, in every database the router lists (since 0.32.0) | Deleted |
| Notifications the subject wrote, that mention it or that name it as staff in their source key | Kept; author, mention and source key reference removed, `MailAddresses` and `PreviewTexts` replaced in titles and texts, parameters emptied, link kept; delivery address snapshots matching `MailAddresses` cleared |
| The subject's notification reads, watermarks, preferences, digest settings, digests, recipient rows and unsubscribe targets | Deleted |
| Legacy `RefreshSessions` and `UserSessionCounters` | Deleted for `LegacyTokenUserId` |
| `authentication_audit`, access chain | Kept; one `Authentication.SubjectErased` event added |
| Audit trail entries (change log) | Kept until their chain is retired; actor keys stay computable from the user id (see [the audit trail](/tasselli-dotnet/0.32.0/en/audit-trail#erasure-and-the-audit-trail)) |

The `erased:<ErasureId>` token resolves to the erasure event, whose `Id` is the
`ErasureId`. Anyone who can read `authentication_audit` and knows the user id
can link it to the subject, so it is pseudonymization, not anonymization.

The event holds the subject key only when earlier audit rows already hold it,
and the actor key; no address, login or count. For a self-service erasure of
a subject without audit rows, pass a fixed actor key such as `self-service`.

### Order, retries and the report

Mail runs first, so pending mail is not sent while slower stages run; then
notifications (one report entry per database, see
[Erasure](/tasselli-dotnet/0.32.0/en/notifications#erasure)), detection, legacy sessions and your
participants; then the identity stage deletes its rows and writes the event in
one transaction; then notifications and mail run again for anything written or
enqueued meanwhile. Every stage runs even when an earlier one
failed, and every stage is idempotent.

The report carries counts per participant and store, never keys, addresses or
texts. `Status` is `Completed`, `Incomplete` or `Refused`. Run an
`Incomplete` erasure again with the same `ErasureId`: it finishes the rest and
writes no second event (`EventWritten` is false). A new `ErasureId` is a new
erasure with its own event. A run is `Incomplete` when a store failed, when
mail was in flight (`Pending`) or when rows failed to decrypt (`Unreadable`).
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
stays `Incomplete`. This is a known limitation of 0.29; register the
Tasselli store undecorated when you need `Completed` runs.

Any challenge that fails to decrypt (a rotated or lost key) is counted
`Unreadable` on every run: until a challenge pruner ships, such a row keeps
every erasure `Incomplete`. Delete the undecryptable challenges once you have
checked them.

Signals still queued in memory on any node are written after the detection
stage. The detection store reports `RerunAfter`: run the erasure again with
the same `ErasureId` after that delay plus your longest node clock skew.

### Your participants

Implement `ISubjectErasureParticipant` for each store you own (your user
table, your own mail, product attempt limits, anything keyed by your user id):

- declare the stores you report in `Stores`; the report holds one entry per
  declared store on every run;
- be idempotent per `ErasureId` and do not throw for "nothing found";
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
- with a database per tenant, register one mail and one product participant
  per tenant context, or one that iterates your tenants;
- redact any shadow columns you added to the outbox or the delivery log.

The [password write participant](/tasselli-dotnet/0.32.0/en/passwords) is not called: deleting the
password is not a password write. End personal API tokens in your erasure
participant too.

### Decoys

A decoy is never erased. The erasure looks the subject up in the decoy
catalog after reloading it on this node; when the catalog cannot confirm the
answer the run ends `Incomplete` with one `tasselli.decoys` store `Failed` and
nothing touched. For a decoy, the run answers exactly as for a subject with
nothing to erase, changes no row, never calls your participants, writes the
erasure event and queues one `decoy.erasure.attempt` signal whose detail is the
`ErasureId`. The detection stage makes the same fresh catalog lookup for a
decoy as for a real subject. When the catalog cannot check a requested login
or address, the run ends the same way, with nothing touched.

### What remains

| Residual | Bound |
| --- | --- |
| Attempt limit pair rows | Your longest pair window, at most 366 days; state it in your records of processing |
| Attempt limits under a changed window or a rotated partition key | Their expiry |
| Recipient spellings, marker keys or texts you did not name | Your participant |
| Personal data in mail models, subjects, contexts or keys of other people's mail | Until sent or purged |
| Previews of other people's mail that mention the subject, names you did not pass | Preview retention, at most 365 days |
| Previews of the subject's mail whose outbox row was already purged, including a row held for an undecryptable preview | Preview retention, at most 365 days; new previews mask the item's addresses by default |
| Signals under a rotated detection key | Counted `Unreadable`; delete them as the detection guide says |
| A BFF assertion issued before the identity stage | `AccessLifetime`, at most 15 minutes |
| Challenges | No pruner yet: every erasure decrypts the whole table |

Keep EF sensitive data logging off in production: the erasure passes addresses
and logins as query parameters.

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

## Erase rows left under a pre-0.29 user id

A subject re-enrolled under a Guid may have left rows under its old user id
text ([upgrade from 0.28](/tasselli-dotnet/0.32.0/en/strong-authentication#upgrade-from-028) says
which users get a new key). Product migration code erases them with `ILegacySubjectEraser`,
registered by `AddTasselliLegacySubjectErasure<TContext>()`. Startup fails
without your `ILegacySubjectErasureAuthorizer`, which confirms the exact
authority, legacy text, replacement user id, tenant partition and `ErasureId`
from your committed re-enrolment record. The legacy text is used exactly as
stored: never trimmed, case-folded or parsed, and a canonical Guid text answers
`Erasure.NotLegacy`. An account row under the old key must name exactly that
text, and the access chain and your partition resolver must agree with the
tenant you assert; otherwise the call is refused with nothing written. Only
rows proven to belong to the old key or the exact pair are touched; nothing
keyed by a current user id is.

`MailAddresses` and `Logins` are applied as given, and a re-enrolled subject
often keeps its address and login. Name only addresses and logins the current
subject no longer uses: otherwise the legacy erasure deletes its pending mail,
redacts its sent mail and resets its login attempt limits.

## Read the history

`IAccessHistory.ListAsync` returns a subject's authentication events, newest
first, with the client data that is still held:

```csharp
CursorPage<AccessHistoryItem> page = await history.ListAsync(
    subject,
    new AccessHistoryQuery(cursorRequest),
    cancellationToken
);
foreach (AccessHistoryItem item in page.Items)
{
    Console.WriteLine($"{item.OccurredAt:u} {item.EventCode} {item.Client?.IpAddress}");
}
```

- `cursorRequest` comes from `PaginationParser.Parse` with a cursor policy, as
  in [pagination](/tasselli-dotnet/0.32.0/en/pagination). Pass `page.NextCursor` as `After` for the
  next page. A page holds at most 100 items
  (`AccessHistoryQuery.MaximumLimit`); a larger limit throws.
- `Client` is `null` when nothing was captured, after the retention ended and
  after an erasure.
- Client data belongs to the person at the device. When someone else acted on
  the account (an impersonation session, a staff revocation or reset, an export
  made while impersonating), the context row is keyed and encrypted under that
  actor (`AccountKey` is the actor's key): it never appears in the account's
  history, the actor's erasure and the retention remove it, and the account's
  erasure does not touch it. No history lists it, because a history lists the
  events of its own account. An actor key longer than 64 characters does not
  fit the column, and then no client data is kept.
- The history lists events whose account is the subject. A failed login for an
  unknown account has no subject and appears in nobody's history.
- Who may read a history is your decision. Tasselli does not check the
  caller: an account page reads the signed-in subject's own history, and a
  staff page needs a [permission](/tasselli-dotnet/0.32.0/en/authorization) you define.

## React to events

Register `IAccessContextObserver` to run your own rules, such as a mail on a
new device or a new country:

```csharp
public sealed class NewDeviceAlert(KnownDevices devices) : IAccessContextObserver
{
    public async Task OnAccessAsync(AccessContextEvent accessEvent, CancellationToken cancellationToken)
    {
        if (accessEvent.EventCode == "Authentication.SessionCreated"
            && accessEvent.AccountKey is { } account
            && accessEvent.Client is { } client
            && await devices.IsNewAsync(account, client, cancellationToken))
        {
            await devices.NotifyAsync(account, cancellationToken);
        }
    }
}

builder.Services.AddSingleton<IAccessContextObserver, NewDeviceAlert>();
```

The store calls each observer once per event, after the transaction committed
and in registration order. It is best effort: an exception is swallowed and
counted on `tasselli.access_context.observer_failures` (meter
`Tasselli.Authentication`), and a crash between commit and the observer
loses the call. The `authentication_audit` row is the durable record. The
observer sees every event the store writes, with `Client` set to `null` when
nothing was captured. Tasselli ships no risk rules.

The observer is a feed, not an alert path. A lost call is lost for good, so do not
build durable alerting on it. To alert on decoy accounts, planted credentials and
honeypot paths, register [intrusion detection](/tasselli-dotnet/0.32.0/en/intrusion-detection): its
signals are queued, written within about a second, stored sealed and delivered
from their own durable outbox to a webhook or a mailbox. A signal still in the
queue at a crash is lost, except that the decoy sweep recovers the password
failures. If your observer mails or notifies, skip decoy accounts with
`IDecoyCatalog.IsDecoyAccountKey(accessEvent.AccountKey)`, because the observer
sees the `PasswordRejected` rows of decoys keyed by account key only.

## Legal basis for keeping the data

The legal basis is the product's to choose and state in its privacy notice.
Tasselli supplies the mechanisms: capture options that are off by default,
precision reduction, a retention limit and an erasure call.

If a deployment must keep the data past an erasure request, the basis depends on
why:

- GDPR Art. 17(3)(b) covers only an obligation under Union or Member State law.
  It fits where EU GMP (Directive (EU) 2017/1572 and Annex 11) requires the
  audit trail. It does not follow from US 21 CFR Part 11 alone.
- Otherwise Art. 17(3)(e), the establishment, exercise or defence of legal
  claims, or a documented legitimate interest is the usual basis.

Next: [the operation audit trail](/tasselli-dotnet/0.32.0/en/audit-trail) and
[strong authentication](/tasselli-dotnet/0.32.0/en/strong-authentication).
