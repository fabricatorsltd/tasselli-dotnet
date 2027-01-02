# Connect and read a person's calendar

A signed-in person connects their own Microsoft 365 or Google account: they pick the
account at the provider and agree, and your application reads their calendars, publishes
events into a calendar that it creates there, or both. Tasselli runs the flow, seals the
refresh token, renews it, reads and writes the events and removes the token on disconnect.
Reading changes nothing. Publishing touches only the calendar that Tasselli created.

You keep the list of connections, the screens, the routes, your copy of the events and
the decision of who may connect or read one. Everything is opt-in: a host that calls none
of these registrations sees no change.

Read [what has not been tried](/tasselli-dotnet/0.41.0/en/connecting-calendars#what-has-not-been-tried) before
you promise this to anyone.

## What you need

| Package | For |
| --- | --- |
| `Tasselli.Authentication.OpenIdConnect` | The providers, the flow and the renewal |
| `Tasselli.Calendars` | Reading, publishing, and the access tokens of connected calendars |
| `Tasselli.Calendars.Google`, `Tasselli.Calendars.MicrosoftGraph` | The reader and writer of each provider; add the ones you use |
| `Tasselli.Infrastructure` | Storing consents, with EF Core |
| `Tasselli.Authentication.EntityFrameworkCore` | The one-time intent store |

Your application also needs:

- signed-in people behind an `IStrongAuthenticationAuthority`, such as
  [Tasselli identity](/tasselli-dotnet/0.41.0/en/strong-authentication);
- an `ISecretProtector` whose keys every web node and every worker shares (see
  [protect secrets](/tasselli-dotnet/0.41.0/en/secret-protection));
- an `IDbContextFactory` of your context;
- with several web nodes, one ASP.NET Core Data Protection key ring for all of them;
- the ASP.NET Core runtime in every process that reads or publishes, workers included,
  because the package with the providers refers to it.

## Register at Microsoft

The steps in the console are in
[create the applications](/tasselli-dotnet/0.41.0/en/provider-applications). This is what calendars need.

Register an application in Microsoft Entra ID for calendars only. Start fails when it has
the client id of a sign-in provider or of a mailbox provider of the same process.

1. Choose who may use it. For any organization, choose accounts in any organizational
   directory and pass `organizations` to the provider. For your own directory only, pass
   its directory id. Personal Microsoft accounts do not work.
2. Add a **Web** redirect URI,
   `https://app.example.com/auth/oidc/callback/microsoft-calendar`. The last segment is
   the id of your provider.
3. Create a client secret.
4. Add the delegated Microsoft Graph permissions `openid`, `profile`, `offline_access`,
   `User.Read` and `Calendars.Read`. To publish, add `Calendars.ReadWrite` in place of
   `Calendars.Read`.

Microsoft has no permission for one calendar only. With `Calendars.ReadWrite` an
administrator approves writing to every calendar of the person, and Tasselli is what keeps
to the one it created.

**Expect that an administrator of each customer has to approve.** The
[recommended consent policy of Microsoft](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-app-consent-policies#microsoft-recommended-current-settings)
does not let people consent to any calendar permission by themselves. Plan this step
before you give the button to a customer. How to send them the approval is in
[approve it](/tasselli-dotnet/0.41.0/en/provider-applications#approve-it).

## Register at Google

Use a Google Cloud project of its own, not the one of your sign-in and not the one of your
mailboxes. Disconnecting calendars revokes at Google, and that
[ends every consent of the account for the whole project](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke).
The start refuses a calendar provider whose client is of the project of a mailbox
provider in the same process. It does not see a mailbox provider of another process, and
it does not compare the project of your sign-in: check those yourself.

1. Enable the Google Calendar API.
2. Configure the consent screen with the scopes `openid`, `email`,
   `https://www.googleapis.com/auth/calendar.events.readonly` and
   `https://www.googleapis.com/auth/calendar.calendarlist.readonly`. To publish, add
   `https://www.googleapis.com/auth/calendar.app.created`; an application that only
   publishes needs this one and not the two before. Google itself limits it to the
   calendars that your application created. On 29 December 2026 the console listed it
   among the non-sensitive scopes.
3. Create an OAuth client of type web application with the redirect URI
   `https://app.example.com/auth/oidc/callback/google-calendar`.
4. Publish the project and ask for verification, as for
   [mailboxes](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#register-at-google). While the project is in
   "Testing", each consent
   [ends after seven days](https://developers.google.com/identity/protocols/oauth2#expiration).

## Add it to your application

```csharp
Uri publicOrigin = new("https://app.example.com");

// In every process that reads or publishes, also a worker without a web server.
builder.Services.AddTasselliCalendarProviders(
    new OidcProvider("google-calendar", OidcProviderProfile.Google,
        googleCalendarClientId, publicOrigin),
    new OidcProvider("microsoft-calendar", OidcProviderProfile.Microsoft,
        microsoftCalendarClientId, publicOrigin, "organizations"));
builder.Services.AddTasselliOidcClientSecrets(builder.Configuration.GetSection("Oidc"));
builder.Services.AddTasselliCalendarTokens();
builder.Services.AddTasselliCalendarGrants<AppDb>(); // storage with EF Core
builder.Services.AddTasselliGoogleCalendars();
builder.Services.AddTasselliGraphCalendars();
builder.Services.AddSingleton<ICalendarConnectionAuthority, CalendarAuthority>();

// Only where people connect.
builder.Services.AddTasselliOneTimeIntentStore<AppDb>();
builder.Services.AddTasselliCalendarConsent<ConnectCalendar>();

WebApplication app = builder.Build();
app.UseAuthentication(); // serves the callback
```

- The client secrets come from `Oidc:ClientSecrets:google-calendar` and
  `Oidc:ClientSecrets:microsoft-calendar`.
- `AddTasselliCalendarProviders` comes before `AddTasselliCalendarConsent`.
- A calendar provider keeps the default scopes, and only Google and Microsoft are
  accepted.
- Add the [one-time intent cleanup](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up).
- `AddTasselliCalendarTokens` takes `CalendarTokenOptions`: how many connections a node
  keeps tokens for (`MaximumConnections`, 1,000), the deadline of a renewal and how early
  a token is renewed.

### Model and migration

Add the configuration, keep your own table of connections with a revision as a
concurrency token, then generate a migration. Tasselli ships none. A host that does not
connect calendars needs no migration.

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    // calendar_grants, calendar_revocations, calendar_publications
    modelBuilder.ApplyTasselliCalendarGrants();
    modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
    modelBuilder.Entity<CalendarAccount>().Property(c => c.Revision).IsConcurrencyToken();
}

public sealed class CalendarAccount
{
    public string Id { get; set; } = "";
    public Guid OwnerId { get; set; }
    public string ProviderId { get; set; } = ""; // "google-calendar" or "microsoft-calendar"
    public long Revision { get; set; }
    public bool Enabled { get; set; }
    public CalendarProvider Provider { get; set; }
    public string? AccountId { get; set; }
    public string? Address { get; set; }
    public List<string> ReadableCalendars { get; set; } = [];

    public void Connected(CalendarProvider provider, string accountId, string address)
    {
        // The ids chosen before belong to another account.
        if (AccountId != accountId) ReadableCalendars = [];
        (Provider, AccountId, Address, Enabled) = (provider, accountId, address, true);
        Revision++; // always: it drops the token cached for the old revision
    }

    public void Disable()
    {
        Enabled = false;
        ReadableCalendars = [];
        Revision++;
    }
}
```

### The authority

Your `ICalendarConnectionAuthority` decides at every call whether a connection may be
read or published to, and which calendars may be read. A stored consent alone does
nothing.

```csharp
public sealed class CalendarAuthority(IDbContextFactory<AppDb> databases)
    : ICalendarConnectionAuthority
{
    public async Task<CalendarConnection?> ResolveAsync(
        string connectionId, short? databaseIndex, CalendarCapability capability,
        CancellationToken ct)
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        CalendarAccount? row = await db.CalendarAccounts.SingleOrDefaultAsync(
            c => c.Id == connectionId && c.Enabled, ct);
        return row is null ? null : new CalendarConnection(
            row.Id, row.Revision, row.Provider,
            CalendarCapability.Read | CalendarCapability.ListCalendars)
        {
            DatabaseIndex = databaseIndex,
            AccountId = row.AccountId,
            ReadableCalendars = [.. row.ReadableCalendars],
        };
    }
}
```

- **Never go back with the revision.** A row created again under the id of an old one
  has to start above the old revision. Until then the calls fail with `Unavailable` on
  every node that knew it.
- The sample allows reading only. To publish, add `CalendarCapability.Publish` to what it
  returns. To keep the list of calendars for the settings page, answer by `capability`.
- **`AccountId` is required.** Without it, or with another account than the one of the
  consent, the call fails with `InvalidConfiguration`.
- **Keep returning a connection whose consent ended.** The call then fails with
  `AuthenticationRequired`, which your page can act on. With null it fails with
  `AccessDenied`.
- **Do not depend on a signed-in person.** Workers ask too, and so does the background
  pass that renews unused consents.

## Connect

Map two `POST` routes. The first starts the flow and the second finishes it.
`CalendarAccounts` is your own service that finds a connection of the signed-in person.

```csharp
app.MapPost("/calendars/{id}/connect", async (string id, HttpContext http,
    CalendarAccounts accounts, CalendarConsentFlow flow, CancellationToken ct) =>
{
    CalendarAccount account = await accounts.RequireOwnAsync(id, ct); // your rule
    await flow.BeginAsync(http, new CalendarConsentRequest(
        account.ProviderId, account.Id, DatabaseIndex: null, account.Revision,
        CalendarCapability.Read | CalendarCapability.ListCalendars,
        "/settings/calendars"));
}).RequireTasselliAssurance(AuthenticationAssurance.Primary, TimeSpan.FromMinutes(10));

app.MapPost("/calendars/finish",
    (HttpContext http, CalendarConsentFlow flow, CancellationToken ct) =>
        flow.FinishAsync(http, ct))
    .RequireAuthorization(policy => policy
        .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
        .RequireAuthenticatedUser());
```

`BeginAsync` wants a recent sign-in by your step-up policy, and refuses an impersonation
session. The return path is a local path without a query.

Ask for `Read | ListCalendars`, for `Publish`, or for all three. A later consent replaces
what the one before covered, so to add publishing to a connection that reads, ask for all
three.

The page calls both routes with `fetch`, as in
[the page of mailboxes](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#the-page). The person comes back with one
of these:

| Query | What to do |
| --- | --- |
| `?calendar=finish` | Post to the second route, at once |
| `?calendar=denied` | The person did not agree. Keep the button |
| `?calendar=failed` | Offer to start again |

The finish answers `{ "calendar": "..." }`:

| Answer | Meaning | What the page does |
| --- | --- | --- |
| `connected` | Saved | Asks which calendars to read, or creates the calendar to publish into |
| `missing-permission` | The person left out a permission | Explains it and offers to connect again |
| `other-account` | The connection has a consent of another account | Says to use the same account, or to disconnect first |
| `try-again` | Access to this account is being ended, or Microsoft did not answer about it | Waits up to two minutes and offers to connect again |
| `repeated` | Already finished, or nothing to finish, as after a reload | Reads the connection again for a few seconds |
| `failed` | Anything else | Offers to start again. The server log has a warning with the step and the reason |

### Save the connection

The finish calls your `ICalendarConsentCompletion`. Check again that the person owns the
connection and that the revision is the one of the start, then save your row and the
consent in one transaction:

```csharp
public sealed class ConnectCalendar(
    IDbContextFactory<AppDb> databases, ICalendarGrantWriter grants)
    : ICalendarConsentCompletion
{
    public async Task CompleteAsync(CalendarConsent consent, CancellationToken ct)
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        CalendarAccount account = await db.CalendarAccounts.SingleAsync(c =>
            c.Id == consent.ConnectionId && c.OwnerId == consent.Subject.UserId
            && c.Revision == consent.Revision, ct);
        account.Connected(consent.Provider, consent.Account.Subject, consent.Address);
        await grants.SaveAsync(consent, db, ct);
        await db.SaveChangesAsync(ct);
    }
}
```

- `consent.Account.Subject` is the value of `CalendarConnection.AccountId`.
- A completion that throws leaves nothing saved. Audit the connection here. Let
  `CalendarConsentConflictException` pass: the finish then answers `try-again`.
- `SaveAsync` throws `InvalidOperationException` when the connection has a consent of
  another account that was not disconnected.
- **Refuse here a person who is being erased.**
- `consent.Address` is a label, not proof of who the person is. Never use it to find an
  account, to admit someone to a company or to confirm a domain.
- On SQLite, call `SaveAsync` before the first write of your transaction.

## Let the person choose the calendars

A consent to read opens every calendar of the account at the provider, so
`ReadableCalendars` is the only limit. **An empty list reads nothing.** Ask the person
after connecting, and save only ids that `ListCalendarsAsync` returned:

```csharp
app.MapPut("/calendars/{id}/readable", async (string id, string[] chosen,
    CalendarAccounts accounts, ICalendarReader reader, CancellationToken ct) =>
{
    CalendarAccount account = await accounts.RequireOwnAsync(id, ct);
    var known = (await reader.ListCalendarsAsync(account.Id, databaseIndex: null, ct))
        .Select(calendar => calendar.Id)
        .ToHashSet(StringComparer.Ordinal);
    if (!chosen.All(known.Contains)) return Results.BadRequest();
    await accounts.SaveReadableAsync(account, chosen, ct); // your write, raises Revision
    return Results.NoContent();
}).RequireAuthorization(policy => policy
    .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
    .RequireAuthenticatedUser());
```

`ListCalendarsAsync` gives the id, the name, `IsPrimary` and `CanWrite` of each calendar.
The name is text of the person: encode it on your page. A calendar entry that cannot be
understood is left out of the list. With Google, calendars that the
person may only see as free or busy are left out. The Microsoft reader has no filter of
its own for them.

`CalendarConnection.EveryCalendar` allows every calendar, also those added later. Write it
only when your user chose that, and never accept it from the browser.

## Read the events

```csharp
CalendarWindow window = await reader.ReadAsync(new CalendarReadRequest(
    account.Id, DatabaseIndex: null, calendarId, from, from.AddDays(60)), ct);
```

`ReadAsync` returns the events of one calendar that overlap the window, each occurrence of
a series on its own, in no fixed order.

- A window is at most 366 days, and `To` is not included.
- `MaximumEvents` is 2,500 by default and at most 10,000. When the window holds more,
  `IsComplete` is false: read a shorter window.
- An invalid request throws `ArgumentException`.
- A call has 60 seconds in all.

There are no change tokens. To see what changed, read the window again and compare
`Version`, only for equality. `Id` stays while the event stays in its calendar.

### When an event is gone

Remove events from your copy only when `IsComplete` is true. Compare only the events you
stored for the same connection and calendar that overlap the window, or a window that moves
forward deletes your past events. A missing event was removed or moved out of the window.

An event can be missed when the calendar changes while its pages are read. Remove a copy
only after two complete readings that agree.

Compare your stored copies with the window by
[the same rule as the reader](/tasselli-dotnet/0.41.0/en/connecting-calendars#days-and-moments), before you remove
one.

`Unreadable` counts events that could not be understood. Above zero, `IsComplete` is false.

### Days and moments

`Start` and `End` are a `CalendarTime`, and `End` is not included.

- A whole day is a date without a time zone: `IsDate` is true, read `Date`. Do not turn it
  into an instant to show it, or it moves to another day for someone else.
- A moment is in UTC: read `Instant`.

To decide what is in a window, a whole day counts as midnight to midnight in UTC, whatever
the zone of the calendar. A window of whole local days always holds the whole days of that
zone, and can hold one more at an edge. An event of no length that starts exactly at `From`
is in the window, and one at `To` is not.

### Private and declined events

- **Private events come with their title and location**, and `IsPrivate` set. Decide what
  to show and to whom: never show them to others by default. At Microsoft this covers
  events marked personal, private or confidential.
- `IsDeclined` says that the person refused the invitation, so it does not take their time.
- `Availability` is `Free`, `Tentative`, `Busy`, `OutOfOffice` or `WorkingElsewhere`.
  Treat `Unknown` as busy.

Left out: cancelled events, and at Google also birthdays and working locations. The
Microsoft reader returns what Graph lists in the calendar, apart from cancelled events.
Guests, descriptions and links of online meetings are not returned. Titles and locations
are cleaned and cut at 1,024 characters. They come from whoever wrote the invitation:
encode them on your page.

## Publish events to a calendar of its own

Your application can put events, such as bookings or shifts, into a calendar that Tasselli
creates in the person's account. No call takes the id of a calendar, so none can reach
another one. Register this beside the calls above, in every process that publishes:

```csharp
builder.Services.AddTasselliCalendarPublishing();
```

The consent and your authority both have to include `CalendarCapability.Publish`. Then
`ICalendarPublisher` has four calls:

```csharp
// Once, when the person asks for the calendar.
string calendarId = await publisher.CreateCalendarAsync(
    account.Id, databaseIndex: null, "Example bookings", ct);

// Creates the event with this key, or makes it as given here.
await publisher.PutAsync(account.Id, databaseIndex: null,
    new PublishedEvent($"booking-{booking.Id}", booking.Title,
        CalendarTime.At(booking.Start), CalendarTime.At(booking.End))
    {
        Location = booking.Room,
    }, ct);

await publisher.RemoveAsync(account.Id, databaseIndex: null, $"booking-{booking.Id}", ct);

// Deletes the calendar with all its events.
await publisher.DeleteCalendarAsync(account.Id, databaseIndex: null, ct);
```

### Keys and repeats

A key is your own name for an event, 1 to 200 characters on one line, case-sensitive. It
is not sent to the provider. The same key is the same event.

- `PutAsync` and `RemoveAsync` can be repeated without making a second event, so repeat one
  that failed. `RemoveAsync` succeeds also when the event or the calendar is already gone.
- Of two different puts of one key at once, the last wins. Send the current state and not
  a change to it, from an outbox or a job rather than inside the request.

### What an event holds

| Field | Limits |
| --- | --- |
| `Title` | 1 to 1,024 characters on one line |
| `Description` | Plain text, at most 8,192 characters. Google counts `&` as five and `<` or `>` as four, and cuts what goes beyond |
| `Location` | At most 1,024 characters on one line |
| `Start`, `End` | Both moments, written in whole seconds, or both whole days; at most 366 days apart. `End` is not included: for a whole day it is at least the day after |
| `Availability` | `Busy` by default; `Unknown` is refused |
| `IsPrivate` | Marks the event as private at the provider |

A value outside these limits throws `ArgumentException`. There are no guests, no
reminders and no recurrence: publish each occurrence with its own key.

| `Availability` | At Microsoft | At Google |
| --- | --- | --- |
| `Free` | Free | Free |
| `Tentative` | Tentative | Busy |
| `Busy` | Busy | Busy |
| `OutOfOffice` | Out of office | Busy |
| `WorkingElsewhere` | Working elsewhere | Free |

### What the person can do

- **Your application wins.** What the person changed in these fields, a removed event
  included, is written again at the next put. A series they made of it ends.
- At Microsoft, an event they moved to another calendar is theirs: the next put writes a
  new one. Guests they invited stay, and a later put or remove can make Microsoft write to
  them.
- **They can delete the calendar.** `PutAsync` then answers `CalendarNotFound`, as it does
  before the calendar is created. Offer to create it again, never do it unasked, and then
  publish every event again. Google notices with a delay: for a while a put can succeed,
  and `CreateCalendarAsync` may still return the old calendar.

### Create the calendar

- The name is 1 to 200 characters on one line. A call while the calendar is there returns
  its id and leaves the name as it is.
- At Microsoft, a name that the account already uses answers `NameTaken`.
- `Conflict` means that another call is creating the calendar, or that a creation got no
  answer less than two minutes ago. Wait and call again. Such a creation can leave one
  extra empty calendar, and at Microsoft the next try can then answer `NameTaken`.
- A host that also reads should leave this calendar out of the choice, by the returned id,
  or it reads its own events back.

Google allows 600 calls a minute for a person, and limits writes to one calendar that
follow each other quickly: about 45 in 20 seconds were too many in our trial, and then the
deletion of the calendar was refused too. A new event takes two calls at Google and four
at Microsoft. You get `Throttled`, with `RetryAfter` when it is set.

## When a call fails

Reading and publishing throw `CalendarException`. The message names the failure only.

| `Failure` | Meaning | What to do |
| --- | --- | --- |
| `Unavailable` | The provider, the network or your store did not answer, the call took over 60 seconds, or your snapshot of the connection is older than one already used | Try again later |
| `Throttled` | The provider asks to wait, or every slot of the token cache is busy | Wait `RetryAfter` when it is set |
| `AuthenticationRequired` | The consent is missing, ended or does not cover the call, or `AddTasselliCalendarTokens` is not registered | Ask the person to connect again |
| `AccessDenied` | Your authority returned nothing or does not allow the capability, the calendar is not in `ReadableCalendars`, or the provider refused | Check the connection and the choice |
| `CalendarNotFound` | The account has no such calendar, or no longer. When publishing, also not created yet | Take it out of the choice; when publishing, offer to create it |
| `InvalidConfiguration` | A wrong client secret, a missing or wrong `AccountId`, or the provider of the connection is not registered | Fix the host |
| `Rejected` | The provider refused the request or gave an answer that cannot be read | Look at `StatusCode`; try later |
| `NameTaken` | Microsoft: the account has a calendar with this name | Choose another name |
| `Conflict` | Someone else is changing the same calendar or event now | Try again; a creation can need two minutes |

A node keeps access tokens in memory. After an erasure, or after a consent ended on another
node, **a token already held can work until it expires, about an hour.** Until then only
your authority stops the reading and the publishing: disable the connection or raise its
revision.

## When a consent ends

A consent can end without anyone asking: a password reset, a sign-in rule of the
organization, a long time without use. The call then fails with `AuthenticationRequired`
and nothing is read or published until the person connects again, with the same account.

To keep unused connections alive, the background pass renews a consent that was not renewed
for 30 days (`CalendarGrantStoreOptions.RenewIdleAfter`).

To tell the person, register one `ICalendarGrantObserver`. It runs in the transaction that
records the end, so add tracked changes only and let Tasselli save:

```csharp
builder.Services.AddScoped<ICalendarGrantObserver, CalendarNotices>();

public sealed class CalendarNotices : ICalendarGrantObserver
{
    public Task OnChangedAsync(
        CalendarGrantChange change, DbContext context, CancellationToken ct)
    {
        if (change.Outcome == CalendarGrantOutcome.Ended)
        {
            context.Add(new ReconnectCalendar { ConnectionId = change.ConnectionId }); // yours
        }
        return Task.CompletedTask;
    }
}
```

The other outcomes report a revocation after a disconnect or an erasure: `Revoked`,
`RevocationAbandoned` and, for Microsoft, `RevocationUnsupported`. For the last two, tell
the person to remove the access at the provider. No revocation happens, and you hear
nothing, while another calendar connection of the same database uses the same account.

## Disconnect

Disable your row and remove the consent in the same transaction:

```csharp
await using AppDb db = await databases.CreateDbContextAsync(ct);
CalendarAccount account = await db.CalendarAccounts.SingleAsync(
    c => c.Id == id && c.OwnerId == userId, ct);
account.Disable();
await grants.DisconnectAsync(account.Id, db, cancellationToken: ct); // ICalendarGrantWriter
await db.SaveChangesAsync(ct);
```

The calendar that Tasselli created stays with the person, events included. If you promise
otherwise, call `DeleteCalendarAsync` before `Disable` and the disconnect, while the
consent works and your authority still allows `Publish`. After a consent ended, only the
person can delete it. The same account finds its calendar again when it reconnects the
same connection.

A token renewal that lands in between fails the save with `DbUpdateConcurrencyException`:
run the whole operation again. If you keep a
[recovery history](/tasselli-dotnet/0.41.0/en/connecting-calendars#after-a-restore), write the event first.

- **Google:** the background pass revokes the token after 15 minutes, only when no other
  live calendar consent of the account is in this database. `revokeAtProvider: false`
  skips it. A revocation ends every consent of the account in the Google project.
- **Microsoft:** nothing can be revoked. Say on the page that the permission stays until
  the person or an administrator removes the application at Microsoft.

Your copy of the events is yours: delete it here if that is what you promise.

## Run it

- **Background pass.** `AddTasselliCalendarGrants` runs it on each node, at start and every
  five minutes: due revocations, unused consents, finished rows.
- **Workers.** A process without a web server registers the same services, without the
  intent store and the consent flow. It needs the same database and the same keys. One
  that publishes calls `AddTasselliCalendarPublishing` too.
- **Tenant databases.** Pass the router's index as `DatabaseIndex` of the request and of
  every call, open that database in your completion and your authority, and set it on the
  connection. Decide on a router before anyone connects, as for
  [mailboxes](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#a-database-for-each-tenant).
- **Erasure.** The participant `tasselli.calendar-grants` ends every consent the person
  gave (see [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure)). Run the erasure again while it reports
  `Partial`. Disable their connections or raise the revision, and delete your copy of their
  events. It also forgets their calendars in `calendar_publications`, but the calendars
  stay at the provider: if you promise to remove them, call `DeleteCalendarAsync` before
  the erasure and before you make the person unknown.
- **Metrics** are on the meter `Tasselli.Calendars`, which `AddTasselliObservability`
  subscribes. The list is in [background work](/tasselli-dotnet/0.41.0/en/background-work#calendar-meter).
- **Your own store.** Implement `ICalendarGrantStore` instead of
  `AddTasselliCalendarGrants`, and renew and revoke with `CalendarGrants`. The background
  pass, the erasure and the recovery step are then yours. To publish, implement
  `ICalendarPublicationStore` too, and delete its entry when you erase the person.

## After a restore

A restored backup can bring back a connection that was disconnected after it. With a
[history outside the database](/tasselli-dotnet/0.41.0/en/recovery-after-restore#keep-a-history-outside-the-database),
write `CalendarDisconnected(connectionId)` for every disconnect. The recovery then ends the
named consents, and the background pass revokes them after the hosts start. Your own row
went back too: disable the disconnected ones in a step of your own at the `Product` stage.

Without a history, **a calendar disconnected after the backup is connected again** and can
be read, and published to, as soon as the hosts start. Before you start them, compare your
list of connections with what you know, then disable and disconnect those that should not
be there.

The chosen calendars are as they were at the restore point, and no event of the history says
they changed. A consent given after the backup is lost here and still valid at the provider.

What Tasselli remembers about its calendars went back too. A calendar created after the
restore point is unknown, and one created again after it is still the old one in the
table: publishing answers `CalendarNotFound` or goes into the old calendar. Events written
after the restore point are still at the provider.

If the keys that seal the consents are lost, follow the steps for
[mailboxes](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#when-the-keys-are-lost) with the step
`calendar-grants` and the tables `calendar_grants` and `calendar_revocations`. Tasselli
empties `calendar_publications` itself when it makes the new key. The calendars stay at the
provider, so creating one makes another, or answers `NameTaken` at Microsoft.

## What has not been tried

On 29 December 2026 one real account at each provider was connected, read and
disconnected: a Microsoft 365 work account and a Google Workspace account, both in the
organization that owns the application. The read covered 240 days of every calendar of the
list, with series, whole days, private and declined events, and more than one page of
events at Microsoft.

Publishing was tried with the same two accounts: a calendar was created and deleted, and
events were written, changed, turned into whole days, removed and written again. Four puts
of one key at the same time always left one event. At Microsoft some of those puts answered
`Conflict`.

Not tried yet. Try these in your own tenant and project:

- a customer that is another organization, and what an administrator sees there;
- at Microsoft, a calendar that a colleague shared: a consent to read asks only for
  `Calendars.Read`, so it may be listed and then refused when read;
- a permission that the person leaves out on the page of Google;
- a Google window with more than one page of events;
- the verification of your application at Google, and accounts outside your organization;
- an event that the person moves, copies or adds guests to in Outlook or Google Calendar.
