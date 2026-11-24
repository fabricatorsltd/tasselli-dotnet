# Record where sign-ins come from

Use the access context to keep the client data of authentication events: the IP
address, the user agent, client labels and a client-reported location. You can
show it on a "recent activity" page, hand it to staff investigating an account,
or feed your own alerting. It is an authentication security feature. It needs
no [audit trail](/dotnet-foundation/0.28.0/en/audit-trail), and the audit trail needs no access context.
Available since **0.27.0**.

The data is descriptive. Foundation never uses it to allow, deny or step up a
request, and it is never identity or assurance proof.

## Register the access context

Reference `Fabricators.Authentication.EntityFrameworkCore`, apply the mapping
and generate the migration with your own EF tooling. Foundation ships none, and
the migration adds one table, `authentication_access_context`:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationAccessContextConfiguration("security"));
```

Register the options and the store next to your other authentication
registrations, and add the middleware to the request pipeline:

```csharp
builder.Services.AddFoundationAccessContext(options =>
{
    options.CaptureIpAddress = true;
    options.CaptureUserAgent = true;
    options.Retention = TimeSpan.FromDays(90);
});
builder.Services.AddFoundationAccessContextStore<AppDbContext>();

app.UseFoundationAccessContext();
```

- `AddFoundationAccessContext` registers the request accessor
  (`IAccessContextAccessor`) and validates `AccessContextOptions` at start.
- `AddFoundationAccessContextStore<TContext>` registers `IAccessContextStore`
  and `IAccessHistory` on the strong authentication tables. It fails at start
  when `AddFoundationAccessContext` is missing.
- `UseFoundationAccessContext` throws at startup when
  `AddFoundationAccessContext` is missing. Place it after the middleware that
  resolves the client address (`UseBffClientIp` or the forwarded-headers
  middleware): it reads the same trusted resolution, `GetClientIp`, and never
  the raw forwarded headers.
- The strong authentication store writes one `authentication_access_context`
  row next to each `authentication_audit` row, in the same transaction, when
  the context maps the table and at least one field was captured. Without the
  mapping the events are still written and no client data is stored.
- Outside a request that `UseFoundationAccessContext` started, such as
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
reach the access context only when a session starts: Foundation reads them from
the validated login information of that call. A failed password attempt, a
step-up or a refresh records the IP address and user agent, not labels or
location.

## Location and consent

A location is a pair of coordinates, an accuracy in meters and a capture time
that the client reports with `ConsentReported = true`. Foundation stores it and
nothing else:

- It is client-reported and unverified. Treat it as a hint, never as proof of
  where someone is.
- It is never derived from an IP address. Foundation has no IP-to-location
  lookup.
- Foundation never uses it for an authorization or risk decision.
- A location without `ConsentReported` is refused with
  `Authentication.InvalidLoginInformation`, as are coordinates out of range, an
  accuracy above 100 km and a capture time more than 5 minutes ahead or more
  than a day old.
- `ClientReportedLocation.ConsentReference` (at most 128 characters) holds your
  consent record id or version, so you can trace the consent later. Foundation
  stores no consent records: the consent text, its versions and its withdrawal
  are the product's.

## Reduce the precision

With `LocationPrecision.Rounded`, Foundation rounds latitude and longitude to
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
payload. It lets the [access chain](/dotnet-foundation/0.28.0/en/audit-trail) stay verifiable after the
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
  in [pagination](/dotnet-foundation/0.28.0/en/pagination). Pass `page.NextCursor` as `After` for the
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
- Who may read a history is your decision. Foundation does not check the
  caller: an account page reads the signed-in subject's own history, and a
  staff page needs a [permission](/dotnet-foundation/0.28.0/en/authorization) you define.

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
counted on `fabricators.access_context.observer_failures` (meter
`Fabricators.Authentication`), and a crash between commit and the observer
loses the call. The `authentication_audit` row is the durable record. The
observer sees every event the store writes, with `Client` set to `null` when
nothing was captured. Foundation ships no risk rules.

The observer is a feed, not an alert path. A lost call is lost for good, so do not
build durable alerting on it. To alert on decoy accounts, planted credentials and
honeypot paths, register [intrusion detection](/dotnet-foundation/0.28.0/en/intrusion-detection): its
signals are queued, written within about a second, stored sealed and delivered
from their own durable outbox to a webhook or a mailbox. A signal still in the
queue at a crash is lost, except that the decoy sweep recovers the password
failures. If your observer mails or notifies, skip decoy accounts with
`IDecoyCatalog.IsDecoyAccountKey(accessEvent.AccountKey)`, because the observer
sees the `PasswordRejected` rows of decoys keyed by account key only.

## Legal basis for keeping the data

The legal basis is the product's to choose and state in its privacy notice.
Foundation supplies the mechanisms: capture options that are off by default,
precision reduction, a retention limit and an erasure call.

If a deployment must keep the data past an erasure request, the basis depends on
why:

- GDPR Art. 17(3)(b) covers only an obligation under Union or Member State law.
  It fits where EU GMP (Directive (EU) 2017/1572 and Annex 11) requires the
  audit trail. It does not follow from US 21 CFR Part 11 alone.
- Otherwise Art. 17(3)(e), the establishment, exercise or defence of legal
  claims, or a documented legitimate interest is the usual basis.

Next: [the operation audit trail](/dotnet-foundation/0.28.0/en/audit-trail) and
[strong authentication](/dotnet-foundation/0.28.0/en/strong-authentication).
