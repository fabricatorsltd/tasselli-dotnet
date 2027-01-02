# Connect a person's mailbox by consent

A signed-in person connects their own Microsoft 365 or Gmail mailbox: they pick
the account at the provider and agree, and your application sends from it. At
Microsoft it can also [read the mailbox](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#read-the-mailbox),
and the person can connect a
[shared mailbox](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#connect-a-shared-mailbox) they have rights
on. Tasselli runs the flow, seals the refresh token, renews it, holds queued mail
when the consent ends and removes it on disconnect.

You keep the list of mailboxes, the screens, the routes and the decision of who
may connect or use one. Everything is opt-in: a host that calls none of these
registrations sees no change. Defined in RFC 0022.

Use this when the sender is a person's mailbox. For a mailbox your application
owns, or one a customer's administrator opens to it, see
[app-only Graph tokens](/tasselli-dotnet/0.41.0/en/connected-mail#app-only-graph-tokens-for-each-connection)
and [transactional mail](/tasselli-dotnet/0.41.0/en/transactional-mail).

Read [what has not been tried](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#what-has-not-been-tried)
before you promise this to anyone.

## What you need

| Package | For |
| --- | --- |
| `Tasselli.Authentication.OpenIdConnect` | The providers, the flow and the renewal |
| `Tasselli.Mailing` | The access tokens of connected mailboxes |
| `Tasselli.Mailing.MicrosoftGraph`, `Tasselli.Mailing.Google` | Sending, and reading at Microsoft |
| `Tasselli.Infrastructure` | Storing consents and the outbox, with EF Core |
| `Tasselli.Authentication.EntityFrameworkCore` | The one-time intent store |

Your application also needs:

- signed-in people behind an `IStrongAuthenticationAuthority`, such as
  [Tasselli identity](/tasselli-dotnet/0.41.0/en/strong-authentication);
- an `ISecretProtector` whose keys every web node and every worker shares (see
  [protect secrets](/tasselli-dotnet/0.41.0/en/secret-protection));
- with several web nodes, one ASP.NET Core Data Protection key ring for all of
  them, also when your `ISecretProtector` does not use it: the state and the
  cookie of the finish are protected with it;
- the [mail outbox](/tasselli-dotnet/0.41.0/en/background-work#persist-before-delivery), if queued mail
  has to wait for a person;
- the ASP.NET Core runtime in every process that sends, workers included, because
  the package with the providers refers to it.

## Register at Microsoft

Every step in the two consoles is in
[create the applications](/tasselli-dotnet/0.41.0/en/provider-applications). This is what mailboxes need.

Register an application in Microsoft Entra ID for mailboxes only. Start fails
when it has the client id of a provider that people sign in with, those of its
native apps included. The client ids of [runtime providers](/tasselli-dotnet/0.41.0/en/runtime-external-login)
are in your store, so the start cannot compare them: check those yourself.

1. Choose who may use it. For any organization, choose accounts in any
   organizational directory and pass `organizations` to the provider. For your
   own directory only, pass its directory id. Personal Microsoft accounts do not
   work: `common` and `consumers` fail at start.
2. Add a **Web** redirect URI,
   `https://app.example.com/auth/oidc/callback/microsoft-mail`. The last segment
   is the id of your provider.
3. Create a client secret.
4. Add the delegated Microsoft Graph permissions `openid`, `profile`,
   `offline_access`, `User.Read`, `Mail.Send` and `Mail.ReadWrite`. List
   `Mail.ReadWrite` even if most people can do without it, so that an
   administrator can
   [approve it for everyone](https://learn.microsoft.com/entra/identity-platform/application-consent-experience).
   To read add `Mail.Read`, and for shared mailboxes the ones of
   [their table](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#connect-a-shared-mailbox).

What the others have to do:

- **The person** picks their work or school account and agrees.
- **Their administrator** often has to approve. The
  [recommended default of Microsoft](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-app-consent-policies#microsoft-recommended-current-settings)
  lets a person approve `Mail.Send` but not `Mail.Read` or `Mail.ReadWrite`, and an
  application of an unverified publisher can
  [need an administrator](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-risk-based-step-up-consent).

## Register at Google

Use a Google Cloud project of its own, not the one of your sign-in. Disconnecting
a mailbox revokes at Google, and that
[ends every consent of the account for the whole project](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke).

1. Enable the Gmail API.
2. Configure the consent screen with the scopes `openid`, `email` and
   `https://www.googleapis.com/auth/gmail.send`.
3. Create an OAuth client of type web application with the redirect URI
   `https://app.example.com/auth/oidc/callback/google-mail`.
4. Publish the project and ask for verification.

**The verification.** Each application carries it for itself. `gmail.send` is a
sensitive scope, and the
[review can take up to 10 days](https://developers.google.com/identity/protocols/oauth2/production-readiness/sensitive-scope-verification).
Without it people see a warning and only
[100 users in total](https://support.google.com/cloud/answer/7454865) can agree.
While the project is in "Testing", each consent
[ends after seven days](https://developers.google.com/identity/protocols/oauth2#expiration).
An application used only inside the organization that owns the project needs no
review.

The person picks an account and agrees. Their Workspace administrator can
restrict which applications may use Gmail.

## Add it to your application

```csharp
Uri publicOrigin = new("https://app.example.com");

// In every process that sends mail, also a worker without a web server.
builder.Services.AddTasselliMailboxProviders(
    new OidcProvider("microsoft-mail", OidcProviderProfile.Microsoft,
        microsoftClientId, publicOrigin, "organizations"),
    new OidcProvider("google-mail", OidcProviderProfile.Google,
        googleClientId, publicOrigin));
builder.Services.AddTasselliOidcClientSecrets(builder.Configuration.GetSection("Oidc"));
builder.Services.AddTasselliMailboxTokens();
builder.Services.AddTasselliMailboxGrants<AppDb>(); // storage with EF Core
builder.Services.AddTasselliGraphMail();
builder.Services.AddTasselliConnectedGmail();
builder.Services.AddScoped<IMailConnectionAuthority, MailboxAuthority>();

// Only where people connect.
builder.Services.AddTasselliOneTimeIntentStore<AppDb>();
builder.Services.AddTasselliMailboxConsent<ConnectMailbox>();

WebApplication app = builder.Build();
app.UseAuthentication(); // serves the callback
```

- The client secrets come from `Oidc:ClientSecrets:microsoft-mail` and
  `Oidc:ClientSecrets:google-mail`.
- `AddTasselliMailboxProviders` comes before `AddTasselliMailboxConsent`.
- If you have an `IMailAccessTokenSource` of your own, register it before
  `AddTasselliMailboxTokens`: it keeps every other request.
  `AddTasselliGraphConnectionTokens` can come before or after.
- A mailbox provider cannot set scopes, token retention, native clients or
  reauthentication, and only Google and Microsoft are accepted.
- You also need an `IDbContextFactory<AppDb>`, and the
  [one-time intent cleanup](/tasselli-dotnet/0.41.0/en/one-time-intents#clean-up).

### Model and migration

Add the two configurations, keep your own table of mailboxes with a revision as a
concurrency token, then generate a migration. Tasselli ships none.

```csharp
protected override void OnModelCreating(ModelBuilder modelBuilder)
{
    modelBuilder.ApplyTasselliMailboxGrants(); // mailbox_grants, mailbox_revocations
    modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
    modelBuilder.Entity<Mailbox>().Property(m => m.Revision).IsConcurrencyToken();
}

public sealed class Mailbox
{
    public string Id { get; set; } = "";
    public Guid OwnerId { get; set; }
    public string ProviderId { get; set; } = ""; // "microsoft-mail" or "google-mail"
    public long Revision { get; set; }
    public bool Enabled { get; set; }
    public MailProvider Provider { get; set; }
    public string? MailboxId { get; set; }
    public string? Address { get; set; }

    public void Connected(MailProvider provider, string id, string address)
    {
        (Provider, MailboxId, Address, Enabled) = (provider, id, address, true);
        Revision++; // always: it drops the token cached for the old revision
    }

    public void Disable()
    {
        Enabled = false;
        Revision++;
    }
}
```

### The authority

Your [`IMailConnectionAuthority`](/tasselli-dotnet/0.41.0/en/connected-mail#product-authority-and-credentials)
still decides at every send whether the mailbox may be used. A stored consent
alone sends nothing.

```csharp
public sealed class MailboxAuthority(IDbContextFactory<AppDb> databases) : IMailConnectionAuthority
{
    public async Task<MailConnection?> ResolveAsync(
        string connectionId, short? databaseIndex, MailCapability capability, CancellationToken ct)
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        Mailbox? row = await db.Mailboxes.SingleOrDefaultAsync(
            m => m.Id == connectionId && m.Enabled, ct);
        return row is null ? null : new MailConnection(
            row.Id, row.Revision, row.Provider, MailboxOwnership.User,
            MailAuthentication.DelegatedOAuth, row.MailboxId!, MailCapability.Send, [row.Address!])
        {
            DatabaseIndex = databaseIndex,
        };
    }

    public async Task EnsureCurrentAsync(
        MailConnection connection, MailCapability capability, CancellationToken ct)
    {
        MailConnection? current = await ResolveAsync(
            connection.Id, connection.DatabaseIndex, capability, ct);
        if (current?.Revision != connection.Revision)
        {
            throw new MailSubmissionException(MailFailure.Unavailable);
        }
    }
}
```

Three rules matter here:

- **Keep returning a mailbox whose consent ended.** Otherwise the send fails as
  `Unavailable` before the token source is asked, and the mail is not held.
- **Refuse with `MailSubmissionException`, as above.** Any other exception, also
  one of your database, counts as `Unavailable`: the mail did not leave, and the
  outbox tries it again. This check also runs in the middle of a large mail.
- **Do not depend on a signed-in person.** Workers ask too, and so does the
  background pass that renews unused consents.

## Connect a mailbox

Map two `POST` routes. The first starts the flow and the second finishes it.

```csharp
app.MapPost("/mailboxes/{id}/connect", async (string id, bool? small, HttpContext http,
    Mailboxes mailboxes, IMailboxGrantStore grants, MailboxConsentFlow flow, CancellationToken ct) =>
{
    Mailbox mailbox = await mailboxes.RequireOwnAsync(id, ct); // your rule
    MailboxGrant? before = await grants.FindAsync(mailbox.Id, null, ct);
    await flow.BeginAsync(http, new MailboxConsentRequest(
        mailbox.ProviderId, mailbox.Id, DatabaseIndex: null, mailbox.Revision,
        MailCapability.Send, "/settings/mailboxes")
    {
        // The choice of the person, then what the mailbox had, then the default.
        LargeMessages = small is null ? before?.LargeMessages ?? true : !small.Value,
    });
}).RequireTasselliAssurance(AuthenticationAssurance.Primary, TimeSpan.FromMinutes(10));

app.MapPost("/mailboxes/finish", (HttpContext http, MailboxConsentFlow flow, CancellationToken ct) =>
    flow.FinishAsync(http, ct))
    .RequireAuthorization(policy => policy
        .AddAuthenticationSchemes(InteractiveSessionDefaults.Scheme)
        .RequireAuthenticatedUser());
```

`BeginAsync` wants a recent sign-in by your step-up policy, so that a stolen
session cannot connect someone else's mailbox. With
[Tasselli identity](/tasselli-dotnet/0.41.0/en/strong-authentication), put `RequireTasselliAssurance` on
the route so that a step-up proof sent with the request counts;
`AcceptTasselliStepUp` alone is not enough. An impersonation session is refused.

`Capabilities` is `MailCapability.Send`, `Read` or both. `ListFolders` goes with
`Read`, or alone for a screen that only shows the folders. Google supports `Send`
only: `BeginAsync` throws `ArgumentException` for the rest. Each flow asks for the
whole set and replaces what the mailbox had, so pass everything it needs.

The finish route names the session scheme because `FinishAsync` reads the user of
the request. In a host without a default scheme, a signed-in person gets 401
without it.

The return path is a local path without a query. `LoginHint` on the request fills
in an address at Google and proves nothing. Microsoft gets no hint: it accepts none
beside the account chooser, which the person always sees.

### Save the mailbox

The finish calls your `IMailboxConsentCompletion`. Check again that the person
owns the mailbox and that the revision is the one of the start, then save your row
and the consent in one transaction:

```csharp
public sealed class ConnectMailbox(IDbContextFactory<AppDb> databases, IMailboxGrantWriter grants)
    : IMailboxConsentCompletion
{
    public async Task CompleteAsync(MailboxConsent consent, CancellationToken ct)
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        Mailbox mailbox = await db.Mailboxes.SingleAsync(m =>
            m.Id == consent.ConnectionId && m.OwnerId == consent.Subject.UserId
            && m.Revision == consent.ConnectionRevision, ct);
        mailbox.Connected(consent.Provider, consent.MailboxId, consent.Address);
        await grants.SaveAsync(consent, db, ct);
        await db.SaveChangesAsync(ct);
    }
}
```

A completion that throws leaves nothing saved. Audit the connection here, in the
same transaction. On SQLite, call `SaveAsync` before the first write of your
transaction: until the first background pass has run, it needs a second
connection, which waits for your write transaction and then fails.

`SaveAsync` throws `InvalidOperationException` when the mailbox has a consent of
another account, or one for another mailbox, that was not disconnected, for example
when two people finish at the same time. **Refuse here a person who is being erased:** a consent saved after
the last pass of the erasure stays until the erasure runs again.

`consent.Address` is a label, not proof of who the person is. The administrator of
another Microsoft directory writes it. Do not use it to find an account, to admit
someone to a company or to confirm a domain.

### The page

The page calls both routes with `fetch`: a `POST` with a JSON body from your own
site, over HTTPS, with the session.

```js
// Add the headers your other POST routes need, such as X-Session-CSRF.
const post = url => fetch(url, {
  method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
});

// small: true or false for a button that chooses, nothing to keep what it had.
async function connect(id, small) {
  const query = small === undefined ? "" : `?small=${small}`;
  const response = await post(`/mailboxes/${id}/connect${query}`);
  if (!response.ok) return showError(response); // for example a step-up first
  location.assign((await response.json()).authorizationUrl);
}

// On /settings/mailboxes, after the person comes back:
if (new URLSearchParams(location.search).get("mailbox") === "finish") {
  await renewSession();
  const response = await post("/mailboxes/finish");
  if (!response.ok) return showError(response); // signed out: renew, post again
  show((await response.json()).mailbox);
}
```

Finish at once: a Microsoft code
[lasts about a minute](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow).

The person returns with `?mailbox=` and one of these:

| Query | What to do |
| --- | --- |
| `finish` | Post to the second route |
| `denied` | The person did not agree. Keep the buttons |
| `failed` | Offer to start again |

The finish answers `{ "mailbox": "..." }`:

| Answer | Meaning | What the page does |
| --- | --- | --- |
| `connected` | Saved | Shows the mailbox |
| `missing-permission` | The person left out a permission | Explains it and offers to connect again |
| `other-account` | The mailbox has a consent of another account | Says to use the same account, or to disconnect first |
| `other-mailbox` | Your request names another mailbox than the consent it has: another shared one, or shared in place of their own | Says to disconnect first |
| `no-access` | Microsoft does not let the person open the shared mailbox, or does not know it | Says to ask the administrator for the rights, and shows the address |
| `try-again` | Google: access to this account is being ended. Microsoft: it did not answer about the account or the shared mailbox | Waits up to two minutes and offers to connect again |
| `repeated` | Already finished, or nothing to finish, as after a reload | Reads the mailbox again for a few seconds |
| `failed` | Anything else | Offers to start again. The server log has a warning with the step and the reason |

One browser holds one unfinished flow: a second tab that comes back replaces the
first. The cookie that carries the code to the finish is about 3.5 KB and can
reach 8.3 KB, so a proxy that limits a header to 8 KiB can refuse the finish.

A failed flow keeps no token and revokes nothing. At Google the person may still
see the access listed, and can remove it there.

## Large and small messages

By default a Microsoft mailbox can send large messages, such as a quote with its
drawings. Microsoft then asks for `Mail.ReadWrite`, **which lets the application
read and change all mail of the mailbox**, and which an administrator often has to
approve. A larger mail is written as a draft in the mailbox, its files are
uploaded and the draft is sent (see
[large mail over Graph](/tasselli-dotnet/0.41.0/en/connected-mail#large-mail-over-microsoft-graph)).
`GraphMailOptions.LargeMessages` does not need to be set: the consent decides.

| Mailbox | What one mail can carry |
| --- | --- |
| Microsoft, default consent | Your own limits: by default 6 MiB of attachments and 10 MiB for the whole mail |
| Microsoft, small messages only | One request of 4,000,000 bytes: about 2.1 MiB of files and images |
| Gmail | Your own limits: by default 6 MiB of attachments and 10 MiB for the whole mail |

To send more, raise both limits: `MailAttachmentOptions.MaximumTotalBytes`, and
`MaximumMimeBytes` of `GraphMailOptions` and `GmailOptions`
(see [limits and defaults](/tasselli-dotnet/0.41.0/en/connected-mail#limits-and-defaults)). A Microsoft
mailbox takes
[35 MB unless its administrator changed it](https://learn.microsoft.com/office365/servicedescriptions/exchange-online-service-description/exchange-online-limits#message-limits),
and Gmail up to 35 MiB. One queued mail stores at most 8 MiB of files by value,
all together: attach larger ones by
[reference](/tasselli-dotnet/0.41.0/en/connected-mail#attach-by-value-or-by-reference).

What happens to a quote or an invoice that is too large:

- **Over your attachment limit:** queueing it throws `MailAttachmentException`
  with `TooLarge`, and nothing is queued.
- **Over the whole-mail limit:** it fails at send time with `MessageTooLarge`.
- **Over about 2 MB from a small-messages mailbox:** it fails with
  `MessageTooLarge` and the `ProviderRequest` limit kind, before any token or
  request. It is not tried again and not held, and it is **not sent later** when
  the person gives the larger permission: queue it again.

To warn before you queue, read `MailboxGrant.LargeMessages` and compare the files
and images of the mail with 2 MiB.

### Always offer both buttons

A person whose organization refuses may see a Microsoft page that says so and
never come back to you. While a Microsoft mailbox is not connected, or its consent
has ended, show both:

- **Connect**, the default;
- **Connect for small messages only**, the same route with `?small=true`.

Put this next to the first button. It is true of Tasselli; say more if your
application does more with the permission.

> Microsoft will ask you to let this application read and change all mail in your
> mailbox. Microsoft requires this to send messages with more than about 2 MB of
> files. The application uses it to prepare those messages in Drafts and to check
> that they were not already sent. If you or your organization do not want this,
> choose "Connect for small messages only".

Tasselli never falls back to the small permission by itself. Once an
administrator approves, the person presses the first button again. A mailbox
already connected for small messages needs `?small=false`, or the route asks for
what it had.

- **Small to large:** a new flow with `?small=false`, same account. The old
  consent goes on sending until the new one is saved.
- **Large to small:** a new flow with `?small=true`. Tasselli then asks only for
  `Mail.Send`, but **the permission stays at Microsoft**, because a refresh token
  covers
  [everything already approved](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow#refresh-the-access-token).
  To take it away, the person or an administrator removes the application at
  Microsoft and the person connects again.

At Google the choice is recorded and changes nothing.

## Read the mailbox

Microsoft 365 only. Register the reader next to the rest, and read with
`IMailboxReader` as in [read a connected mailbox](/tasselli-dotnet/0.41.0/en/reading-mailboxes):

```csharp
builder.Services.AddTasselliGraphMailboxReader();
```

1. Pass `MailCapability.Send | MailCapability.Read` in the request, or `Read` alone.
   Microsoft then asks for `Mail.Read`, which often needs an administrator.
   `LargeMessages` counts only together with `Send`: a mailbox that only reads never
   asks for `Mail.ReadWrite`.
2. In your completion, save `consent.Capabilities` in your row.
3. In your authority, build the connection with those capabilities and with
   `ReadableFolders`: **a consent opens the whole mailbox at Microsoft, and only
   `ReadableFolders` limits the folders**.

**Mailboxes connected before.** A consent for sending does not cover reading. When your
connection says `Read` and the consent does not, the reader fails with
`AuthenticationRequired` before it asks for a token or calls Graph. The consent does not
end and sending goes on. To tell the two cases apart, look at the `MailboxGrant`:
`EndedAt` is null and `Capabilities` has no `Read`. Ask the person to connect again with
both capabilities.

The other way round, a consent that only reads sends nothing: the mail fails with
`AuthenticationRequired`, or `MessageTooLarge` when it is large, before any request to
Graph and is not held.

When a page connects a mailbox again, take `Capabilities` from the grant as you do for
`LargeMessages`. `LargeMessages` is always false in a grant without `Send`, so do not
take it from there when you add sending.

**Taking reading away** is a new flow without `Read`. Tasselli stops reading, but the
permission stays at Microsoft, as with large messages.

## Connect a shared mailbox

Microsoft 365 only. The person signs in with their own account, and your application
uses the shared mailbox with their rights:

```csharp
await flow.BeginAsync(http, new MailboxConsentRequest(
    mailbox.ProviderId, mailbox.Id, DatabaseIndex: null, mailbox.Revision,
    MailCapability.Send | MailCapability.Read, "/settings/mailboxes")
{
    SharedMailbox = mailbox.SharedAddress, // from your own data, such as sales@example.com
    LargeMessages = false,
});
```

Pass the same `SharedMailbox` when the page connects the mailbox again: the
`MailboxGrant` does not show it. The address travels in the encrypted state, never in the callback. Use the primary
address: Graph looks for a user principal name, so an alias may not be found. It can
have letters, digits and `. - _ +`. `consent.MailboxId` and `consent.Address` are both
this address in lower case, and your authority uses them as for any other mailbox.

Microsoft asks for other permissions than for the person's own mailbox. Add them to the
application:

| What you ask for | Permission |
| --- | --- |
| `Send` | `Mail.Send.Shared` |
| `Send` with `LargeMessages` | `Mail.Send.Shared`, `Mail.ReadWrite.Shared` |
| `Read` | `Mail.Read.Shared` |

- **The administrator** gives the person rights on the mailbox in Exchange: **Full
  access** to read or to send large messages, and **Send as** to send. Often they also
  have to approve the permissions. A change in Exchange can take a while to work.
- **The person** connects as usual and picks their own account, not the shared one.

**These permissions open every shared mailbox the person has rights on**, not only this
one. Tasselli uses the token for the mailbox of the consent alone, also when a person
connected their own: with another `MailboxId` in your connection the call fails with
`InvalidConfiguration`. Store `consent.MailboxId` as it is, not the address in its place.

### What the finish checks

| You asked for | What is checked |
| --- | --- |
| `Read`, `ListFolders` or large messages | The person can open the inbox. Without access the answer is `no-access` and nothing is saved |
| Small messages only | Nothing: no request can prove it without a permission to read |

**The right to send as the mailbox is never checked**, because only sending proves it.
Without it the mailbox shows as connected and every mail fails. Send a test message
right after connecting.

### Who it belongs to

The consent stays that of the person who gave it. When they leave, lose their rights or
are erased, the shared mailbox stops working until it is connected again. A colleague
gets `other-account`: disconnect first, except after an erasure. Decide in your route who
may connect a shared mailbox, and check it again in the completion.

A connection also keeps its mailbox: to move it from one shared mailbox to another, or
between the person's own and a shared one, disconnect first. Otherwise the finish
answers `other-mailbox`. Cursors, folder ids and queued mail belong to the old one.

## Send from the mailbox

Queue mail with the mailbox as `Sender` and its address as `From`. Without
`From`, the outbox uses `DefaultFrom`, which the mailbox may not send from.

```csharp
MailOutboxItem item = new("app", "quote", "customer@example.com", model)
{
    Sender = mailbox.Id,
    From = mailbox.Address,
};
await outbox.EnqueueAndSaveAsync(item, ct);
```

Tasselli renews tokens on several nodes without a lock. Nothing falls back to
another mailbox.

## When a consent ends

A consent can end without anyone asking: a Microsoft password reset by an
administrator, a sign-in rule that wants the person again, a Google password
change, a long time without use (see
[Microsoft](https://learn.microsoft.com/entra/identity-platform/refresh-tokens)
and [Google](https://developers.google.com/identity/protocols/oauth2#expiration)).
To keep unused mailboxes connected, the background pass renews a consent that was
not renewed for 30 days (`RenewIdleAfter`).

When the provider says a consent ended, **queued mail waits**:

- the outbox tries it again every 15 minutes, or every
  `MailOutboxOptions.MaxRetryAfter` when that is shorter, without spending an
  attempt and without calling the provider;
- for three days, counted **from the end of the consent**, not from when the mail
  was queued. `MailboxTokenOptions.HoldQueuedMail` changes this, up to 30 days;
  zero turns it off;
- after that the mail uses the attempts it has left and fails, and so does mail
  queued later.

The wait needs the outbox and an authority that still returns the mailbox. A
direct send gets a `MailSubmissionException` with `Hold` set, and
[your own classifier](/tasselli-dotnet/0.41.0/en/background-work#classify-failures) has to honor it.

Files attached by reference are read again at each of these tries, about 288 times
in three days. Keep them available for the whole wait, or the mail fails with
`AttachmentMissing`.

Mail is **not** held when your client secret is wrong or has expired. It fails
after its attempts, about 15 minutes with the defaults, while the mailboxes stay
connected. Watch the expiry date of the Microsoft secret.

### Tell the person

Register one `IMailboxGrantObserver`. It runs in the transaction that records the
end, so add tracked changes only and let Tasselli save:

```csharp
builder.Services.AddScoped<IMailboxGrantObserver, MailboxNotices>();

public sealed class MailboxNotices : IMailboxGrantObserver
{
    public Task OnChangedAsync(MailboxGrantChange change, DbContext context, CancellationToken ct)
    {
        if (change.Outcome == MailboxGrantOutcome.Ended)
        {
            context.Add(new ReconnectNotice { MailboxId = change.ConnectionId }); // your table
        }
        return Task.CompletedTask;
    }
}
```

An observer that throws undoes the end. The mail then spends its attempts and
fails, and is not held, until the end can be stored.

The other outcomes report a revocation after a disconnect or an erasure:
`Revoked`, `RevocationAbandoned` and, for Microsoft, `RevocationUnsupported`. You
get none when another live consent in the same database has the same account: then
nothing is revoked, at Microsoft too. To show the state on a page, read `EndedAt`
of the grant from `IMailboxGrantStore`.

`RevocationAbandoned` means that the token was not revoked: every try at the
provider failed, or the token can never be read, because its key is lost.
Tell the person to remove the access at the provider. For a disconnect whose token
cannot be read it arrives during `DisconnectAsync`, with your own context, before
you save. If the observer throws there, the consent stays.

**Only the same account can reconnect.** While a mailbox has a consent, ended or
not, another account gets `other-account`, and the same account for another mailbox gets
`other-mailbox`. To change either, disconnect first.

## Disconnect

Disable your row and remove the consent in the same transaction:

```csharp
await using AppDb db = await databases.CreateDbContextAsync(ct);
Mailbox mailbox = await db.Mailboxes.SingleAsync(m => m.Id == id && m.OwnerId == userId, ct);
mailbox.Disable();
await grants.DisconnectAsync(mailbox.Id, db, cancellationToken: ct); // IMailboxGrantWriter
await db.SaveChangesAsync(ct);
```

A token renewal that lands in between fails the save with
`DbUpdateConcurrencyException`: run the whole operation again. If you keep a
[recovery history](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#after-a-restore), write the event
first.

A key store that does not answer, or a key ring without keys, never costs a
consent: `DisconnectAsync` throws, an erasure stays `Partial` and a revocation
waits. Try again when the keys are back.

- **Nothing is held.** Queued mail of the mailbox ends as `Failed`, unless you
  cancel it first.
- **Google:** the background pass revokes the token. It waits 15 minutes, so
  access ends up to about 20 minutes later. It revokes only when no other live
  consent of the same account is in this database. A provider that is down is
  tried 12 times over about a day. `revokeAtProvider: false` skips the
  revocation.
- **Microsoft:** nothing can be revoked. Say on the page that the permission
  stays in force until the person or an administrator removes the application at
  Microsoft.

`GraphConnectionTokenCache.Forget` does not reach the tokens of connected
mailboxes. A node can keep an access token in memory for about an hour; your
authority refuses the send all the same.

## A database for each tenant

The callback names no tenant, so the database travels in the encrypted state of
the flow. In a route that has authorized the tenant:

- pass the router's index as `DatabaseIndex` of the request and to `FindAsync`.
  With any router, also `AddTasselliSingleTenantDatabase`, the index is never
  null; with that one it is `0`, or the index you gave it;
- in the completion, open the database of `consent.DatabaseIndex` and check the
  membership again. `SaveAsync` refuses the context of another database;
- in the authority, look in the named database only (see
  [database index](/tasselli-dotnet/0.41.0/en/connected-mail#database-index)).

**Decide on a router before anyone connects.** The index is part of the seal. When
a host without a router adds one later, also `AddTasselliSingleTenantDatabase`, the
index goes from null to a number: no stored consent can be read any more, and
nobody can connect. A change of the index given to
`AddTasselliSingleTenantDatabase` does the same.

The background pass and the erasure visit every database of the router. A Google
revocation compares only consents of one database, so it also ends the access of
the same account connected in another tenant, whose mail is then held.

## After a restore

A restored backup can bring back a mailbox that was disconnected after it. If you
run the [recovery](/tasselli-dotnet/0.41.0/en/recovery-after-restore), prepare for this now.

**With a history outside the database**, write `MailboxDisconnected(mailboxId)`
for every disconnect, and for every change that takes a permission away (from large to
small messages, or no more reading), and return it from your `IRecoveryHistory`. The recovery then ends the named
consents, and the background pass revokes them after the hosts start. All the
others are kept. A disconnect that is missing from the history comes back connected, and
nothing can notice.

Your own row went back too, and the recovery does not touch it. Without its consent
the mailbox cannot send, but your pages show it as active. Disable the disconnected
ones before the hosts start, in
[a step of your own](/tasselli-dotnet/0.41.0/en/recovery-after-restore#what-happens-to-your-data) at the
`Product` stage. The event does not say which of the two happened, so note it in
your log: a mailbox changed to small messages stays enabled and the person connects
it again. Until then its mail fails and is not held.

**Without a history** (`WithoutHistory`), nobody can say which mailboxes were
disconnected. Every consent is kept and counted in the report, so **a mailbox
disconnected after the backup is connected again**, also one of an erased person,
and can send as soon as the hosts start. At Microsoft its token still works. At
Google a revocation that had completed makes it fail at its next renewal. After the
run has succeeded and before you start the hosts:

1. compare your list of mailboxes with what you know, from tickets, mail to
   people or your own logs;
2. disable and disconnect those that should not be there;
3. look for mailboxes changed to small messages or to sending only, which have the
   larger permission again.

Also expect this:

- a consent given after the backup is lost here and still valid at the provider. A
  mailbox with an older consent goes on with that one; otherwise the person
  connects again;
- a consent that ended after the backup is live again until its next renewal, and
  the three days of its mail start then;
- held mail is usually due by then, so the recovery turns it into
  `UnknownOutcome` like other [held mail](/tasselli-dotnet/0.41.0/en/recovery-after-restore#held-mail).
  The person connects first, then you requeue it;
- a flow in progress fails at its finish;
- a copy for test or development loses both tables and calls no provider.

A host with its own `IMailboxGrantStore` writes its own recovery step.

### When the keys are lost

The consents are sealed with your key ring. When it cannot be restored, nobody can
connect a mailbox, new ones included: `mailbox_grants` also holds a key of its own,
sealed in the same way, and Tasselli never replaces it. Removing that row alone does
not help, because Tasselli refuses to make a new key while consents are left.

**Look for the key ring first.** In the report of the recovery, compare
`unreadable` of `mailbox-grants` with the sum of its `kept` and `ended` counts:

- **They are equal:** no consent can be read, and emptying the tables loses nothing.
- **It is lower, and `mailbox-grants.keys` has no `readable` row:** only the key of
  its own is lost, as when the ring lacks its newest key. The consents that can be
  read go on sending, but nobody can connect a mailbox. Emptying the tables is the
  only way to connect again, and costs the consents that still work. First start the
  hosts and see that connecting a new mailbox really answers `failed`.
- **It is lower, and `mailbox-grants.keys` has `readable` rows:** do not empty the
  tables. The people whose consent cannot be read disconnect and connect again.

To empty them, with every process stopped and after the recovery has succeeded,
use the schema you gave them:

```sql
DELETE FROM mailbox_revocations;
DELETE FROM mailbox_grants;
```

Then start the hosts. Every person connects again, and until then queued mail of
these mailboxes fails and is not held. The old consents stay valid at the provider,
where only the person or an administrator can remove them.

## Run it

- **Background pass.** `AddTasselliMailboxGrants` runs it on each node, at start
  and every five minutes: due revocations, unused consents, finished rows.
  Revocations and renewals each stop after five minutes, and the next pass goes
  on. An unused consent that cannot be renewed, or whose mailbox your authority
  does not return, is tried again after an hour, then less often, up to once a day.
- **Erasure.** The participant `tasselli.mailbox-grants` ends every consent the
  person gave, also for a shared mailbox (see
  [subject erasure](/tasselli-dotnet/0.41.0/en/subject-erasure)). It reports `Partial` with `RerunAfter`
  until the tokens are gone: run the erasure again. The ended row stays, so
  queued mail of that mailbox waits, up to the three days above, and any account may
  connect it next. **Raise the revision of the mailbox when you erase the person**, or
  disable it if its mail must not wait: a node that has an access token in memory
  goes on sending with it for up to about an hour. Your observer gets no `Ended`
  for it, only the outcome of the revocation.
- **Metrics** are on the [mail meter](/tasselli-dotnet/0.41.0/en/background-work#mail-meter).
- **Your own store.** Implement `IMailboxGrantStore` instead of
  `AddTasselliMailboxGrants`, and renew and revoke with `MailboxGrants`. The
  background pass, the erasure and the recovery step are then yours.

## What has not been tried

Tasselli tests this flow against a fake provider. It was also tried by hand on
2026-12-28, with one Microsoft 365 organization and one Google Workspace
organization. What came back:

- Microsoft accepted a small message, one with a 5 MiB file and one with a file of
  3,050,000 bytes, all from the person's own mailbox.
- By consent, the person's own mailbox and a shared one were read, and Microsoft
  accepted a small message and one with a 5 MiB file from the shared one.
- A shared mailbox that does not exist gives `no-access`.
- When an administrator must approve, Microsoft shows its own page. A person who
  cancels there comes back with `denied`.
- Google leaves `iss` out when a person declines. The page reads `denied`.
- Google accepts `scope` when a token is renewed.
- With a Google account that has no Gmail, the consent succeeds and each send fails
  with HTTP 400.

Try these in your own tenant and project before you rely on them:

- sending from a Gmail mailbox;
- what Microsoft answers for a shared mailbox that exists, to a person without rights
  on it or with the right to read only;
- a finish within its one minute on a slow page;
- revoking at Google: how long it takes, and what it ends in other clients of the
  project;
- a renamed Google address;
- a file between 2,999,000 and 3,000,000 bytes at Microsoft;
- whether a token asked for `Mail.Send` alone still carries a `Mail.ReadWrite`
  approved before.
