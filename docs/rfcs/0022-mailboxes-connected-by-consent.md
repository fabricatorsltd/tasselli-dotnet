# RFC 0022: Mailboxes connected by consent

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-24
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/70
- Tracking issue: [#71](https://github.com/fabricatorsltd/tasselli-dotnet/issues/71)
- Supersedes: None
- Superseded by: None

## Summary

A person connects their own mailbox, Microsoft 365 or Gmail, by signing in at
the provider and giving consent. Tasselli runs that flow, seals the refresh
token, renews it on several nodes, notices when the consent ends and removes it
on request. Gmail becomes a connected mailbox for sending, next to SMTP and
Microsoft Graph, and uses the same source of tokens.

The host keeps the list of mailboxes, the screens, the routes and the decision
of who may connect or use one. Everything is opt-in.

## Motivation

RFC 0019 covers applications that send with their own identity. It left out the
mailbox of a person who consents, and Gmail:

- **Consent.** The Graph transport accepts `MailAuthentication.DelegatedOAuth`, but
  the host has to write the redirect, the callback, the storage and the renewal.
- **Gmail.** `MailProvider` has no member for it, and `Tasselli.Mailing.Google`
  sends only from the one mailbox of `GoogleSystemMailTransport`.
- **Queued mail.** The outbox treats an ended consent like any refused sign-in.
  With the default options it tries six times in about 15 minutes. Then the item
  is `Failed` and its content is deleted. A Google password changed on a Friday
  evening loses the mail of the weekend.

### What the providers do

Read in the official documentation on 2026-12-24, and on 2026-12-26 for large messages.

| | Microsoft 365 | Google |
| --- | --- | --- |
| Refresh token | [90 days for a web application, replaced at every use; the old one is not revoked by that use](https://learn.microsoft.com/entra/identity-platform/refresh-tokens) | Kept; the documented answer to a renewal has no new one |
| Ends without the person asking | Expiry, an administrator who revokes the sessions, a password reset in the Microsoft 365 admin center, a sign-in rule that wants the person again. A password changed by the person does not end it for a web application | [Six months without use, a password change when the token has Gmail scopes, a restriction by the administrator, a 101st token for the same account and client, which ends the oldest, and seven days when the project is in "Testing"](https://developers.google.com/identity/protocols/oauth2#expiration) |
| Revocation by the application | None for one consent (RFC 0009). [Deleting the grant](https://learn.microsoft.com/graph/api/oauth2permissiongrant-delete) needs a permission over all grants that an administrator approves | [One call, which ends every scope of every client of the same Google Cloud project](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke) |

## Guide-level explanation

### Register

```csharp
// In every process that sends mail, also a worker without a web server.
builder.Services.AddTasselliMailboxProviders(
    new OidcProvider("microsoft-mail", OidcProviderProfile.Microsoft,
        microsoftClientId, publicOrigin, "organizations"),
    new OidcProvider("google-mail", OidcProviderProfile.Google, googleClientId, publicOrigin));
builder.Services.AddTasselliOidcClientSecrets(builder.Configuration.GetSection("Oidc"));
builder.Services.AddTasselliMailboxTokens();
builder.Services.AddTasselliMailboxGrants<AppDb>(); // optional: storage with EF Core
builder.Services.AddTasselliGraphMail();
builder.Services.AddTasselliConnectedGmail();

// Only where people connect.
builder.Services.AddTasselliOneTimeIntentStore<AppDb>();
builder.Services.AddTasselliMailboxConsent<ConnectMailbox>();
```

A worker needs the ASP.NET Core runtime too, because the package with the
providers refers to it (question 13).

Mailboxes need a client of their own at each provider, and at Google a Cloud
project of their own, or disconnecting a mailbox would also end the consent given at
sign-in.

### Connect

```csharp
app.MapPost("/mailboxes/{id}/connect", async (string id, bool? small, HttpContext http,
    Mailboxes mailboxes, IMailboxGrantStore grants, MailboxConsentFlow flow, CancellationToken ct) =>
{
    Mailbox mailbox = await mailboxes.RequireOwnAsync(id, ct); // the host's rule
    MailboxGrant? before = await grants.FindAsync(mailbox.Id, null, ct);
    await flow.BeginAsync(http, new MailboxConsentRequest(
        mailbox.ProviderId, mailbox.Id, DatabaseIndex: null, mailbox.Revision,
        MailCapability.Send, "/settings/mailboxes")
    {
        // The choice of the person, then what the mailbox had, then the default.
        LargeMessages = small is null ? before?.LargeMessages ?? true : !small.Value,
    });
});
app.MapPost("/mailboxes/finish", (HttpContext http, MailboxConsentFlow flow, CancellationToken ct) =>
    flow.FinishAsync(http, ct));
```

The page calls the first route with `fetch`. `BeginAsync` answers 200 with
`{ "authorizationUrl": "..." }` and the cookies of the flow, and the page goes to that
address. The person chooses the account at the provider and agrees. The page they
return to finds `?mailbox=finish` and posts to the second route. The host then saves
its own row and the consent in one transaction:

```csharp
public sealed class ConnectMailbox(IDbContextFactory<AppDb> databases, IMailboxGrantWriter grants)
    : IMailboxConsentCompletion
{
    public async Task CompleteAsync(MailboxConsent consent, CancellationToken ct)
    {
        await using AppDb db = await databases.CreateDbContextAsync(ct);
        Mailbox mailbox = await db.Mailboxes.SingleAsync(m =>
            m.Id == consent.ConnectionId && m.OwnerId == consent.Subject.UserId
            && m.Revision == consent.ConnectionRevision, ct); // a concurrency token
        mailbox.Connected(consent.Provider, consent.MailboxId, consent.Address); // raises the revision
        await grants.SaveAsync(consent, db, ct);
        await db.SaveChangesAsync(ct);
    }
}
```

From here on the mailbox is an ordinary `MailConnection` with `DelegatedOAuth`.

### When the organization does not allow it

By default a Microsoft mailbox can send large messages, such as a quote with its
drawings. For this Microsoft wants `Mail.ReadWrite`, and in many organizations only an
administrator can approve it. The person then sees a page of Microsoft that says so, and
may never come back to the host. So the page of the host always shows two buttons while
a Microsoft mailbox is not connected or its consent has ended:

- **Connect**, the default;
- **Connect for small messages only**, the same route with `?small=true`, for a person
  whose organization refused or who does not want to give the larger permission.

The other way is the administrator: once they approve, the person presses the first
button again.

### Reconnect and disconnect

When a consent ends, queued mail waits. The host tells the person, who connects again
and must choose the same account. The route above asks for what the mailbox had, so a
person who chose the small permission does not meet the larger one. Changing to it is a
button of its own, with `?small=false`. To disconnect, the host disables its row and
calls `grants.DisconnectAsync(id, db)` in the same transaction.

For Microsoft the page must say that the permission, by default over all mail of the
mailbox, stays in force at Microsoft until the person or an administrator removes it
there.

## Reference-level explanation

### Who does what

| Tasselli | Host |
| --- | --- |
| The redirect, the callback, the finish and their checks | The two routes, and who may use them |
| The sealed refresh token and its renewal | The table of mailboxes, with owner, revision and enabled state |
| Two optional tables, `mailbox_grants` and `mailbox_revocations`, next to `one_time_intents` | The migration, or a store of its own |
| Holding queued mail for a while | Telling the person, and all texts and screens |
| Revocation at the provider | The client at each provider, its secret and its verification |

`IMailConnectionAuthority` still decides at every send whether the mailbox may be
used. A stored consent alone sends nothing. **It must keep returning a mailbox whose
consent ended.** Otherwise the send fails with `Unavailable` before the token source
is asked, and the mail is not held.

No new package and no provider SDK. The contracts go in `Tasselli.Application`,
the flow and the renewal in `Tasselli.Authentication.OpenIdConnect`, the token
source in `Tasselli.Mailing`, the Gmail transport in `Tasselli.Mailing.Google`, and
the EF Core store in `Tasselli.Infrastructure`. `AddTasselliMailboxProviders` also
makes the providers known to `IProviderTokenRevocation`.

### What it reuses from RFC 0009

- **Reused:** `OidcProvider`; the ASP.NET handler for the redirect, PKCE, the state
  and the callback; the rules for ID tokens and Microsoft directories; the checks
  of the return path; `IOidcClientSecretSource`, `ProviderAccountKey` and
  `IProviderTokenRevocation`.
- **New: redeeming the code** at the finish, with the check of the ID token and the
  nonce. RFC 0009 has this only for native apps with Google and Apple.
- **Not `IOidcLoginCompletion`.** A host that handles "login, otherwise link"
  would attach the mailbox as a way to sign in.
- **Not `IProviderTokenSink`.** Its errors never fail a sign-in, so the person would
  read "connected" with nothing stored.
- **Not `provider_grants`.** It never gives a token back, lives in the account
  database, and has one row where two connections can share an account.

A mailbox provider has its own scheme and callback,
`/auth/oidc/callback/{id}`, and can never sign anyone in. Start fails when it has
the id or client id of a sign-in provider (question 5), or sets scopes, token retention,
native clients or reauthentication. Apple is refused.

### The flow

```csharp
namespace Tasselli.Application.Mailing;

public sealed record MailboxConsentRequest(
    string ProviderId, string ConnectionId, short? DatabaseIndex, long ConnectionRevision,
    MailCapability Capabilities, string ReturnPath)
{
    public string? LoginHint { get; init; }

    /// <summary>
    /// Asks Microsoft for Mail.ReadWrite too, which a mail over about 2 MB needs. False asks for
    /// Mail.Send alone. Changes nothing at Google.
    /// </summary>
    public bool LargeMessages { get; init; } = true;
}

public sealed record MailboxConsent(
    string ConnectionId, short? DatabaseIndex, long ConnectionRevision, AuthenticationSubject Subject,
    ProviderAccountKey Account, MailProvider Provider, string MailboxId, string Address,
    MailCapability Capabilities, DateTimeOffset StartedAt, MailboxGrant Grant);

public interface IMailboxConsentCompletion
{
    /// <summary>
    /// Check again that the subject may connect this mailbox and that the revision is unchanged,
    /// then save the connection and the grant together. A throw ends the flow with nothing saved.
    /// </summary>
    Task CompleteAsync(MailboxConsent consent, CancellationToken cancellationToken);
}
```

1. **Begin.** The rules of a sign-in: a `POST` with JSON from an allowed origin and
   a local return path without a query. It also needs a signed-in person from
   `IStrongAuthenticationAuthority`, which start requires, and a recent sign-in by the
   step-up rule of the host (question 11). It refuses an impersonation session, as
   linking does.
2. **State.** Connection id, database index, connection revision, capabilities,
   `LargeMessages`, subject, session binding, nonce and return path travel in the
   state of the ASP.NET handler. It is encrypted, lasts 10 minutes and is tied to a
   cookie of that browser. None of these values is read from the query.
   `IOneTimeIntentStore` gets a row with the id of the flow, the subject, the hash of
   a secret kept in the state and, as credential version, the security version of the
   signed-in person. The row lasts 15 minutes, as long as the state and the cookie of
   the finish together.
3. **Redirect.** The person always chooses the account (`prompt=select_account`).
   Google also gets `access_type=offline` and `prompt=consent`, without which a
   returning person brings no refresh token. `LoginHint` fills in an address at
   Google and proves nothing. Microsoft does not accept it beside `select_account`, so it
   is left out there.
4. **Callback.** Checks the state, its cookie and `iss`. Google announces `iss`, so
   an answer of Google with a code and without it is [refused
   too](https://www.rfc-editor.org/rfc/rfc9207#section-2.4). A refusal without it reads
   `denied`: Google leaves it out there. The code is not used yet.
   It is sealed with the PKCE verifier and the state in a cookie like the
   continuation cookie of sign-in, in parts if it is too large for one.
5. **Finish.** The page renews its session if needed and posts. The rules of begin
   apply again, except the recent sign-in, and the subject and the session must be
   those of the state. Then the row of step 2 is consumed, which works for one caller
   only, and from here a browser that goes away no longer stops the flow. If a check
   fails, the code is never redeemed, so no token exists. The code is never sent
   twice, for which a provider may [revoke the
   tokens](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2) of the first call.
6. **Code.** Redeemed with the PKCE verifier, and the ID token validated with the
   nonce. A refresh token must be present, and every scope needed must be granted:
   Google lets the person [leave some
   out](https://developers.google.com/identity/protocols/oauth2/resources/granular-permissions).
   A scope that was not asked for is no error, because Microsoft can return one that
   was approved before. A connection that already has a consent accepts only the same
   account (question 10): issuer and `sub` for Google, `tid` and `oid` for Microsoft.
7. **Completion.** The host checks again and saves. The revision stops a second flow
   for the same mailbox, for example from another tab. Tasselli then reads the grant
   back, so a completion that forgot it is a failure.

**Why the session is checked at the finish.** ASP.NET runs the callback before it
sets the user of the request, and only the page can renew the access cookie, which
lasts five minutes by default. The finish has to follow at once: a code of Microsoft
[lasts about a
minute](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow).

The callback returns to the local path with `?mailbox=` and `finish`, `denied` or
`failed`. A callback that is not tied to this browser gets the answer of a rejected
sign-in. The finish answers `connected`, `missing-permission`, `other-account`,
`other-mailbox`, `no-access` (both in the implementation notes), `try-again`, `repeated` or `failed`, and deletes its cookie. `repeated` means that the
row was already consumed (`ConsumedAt` is set), or that there is no cookie, as after a
reload; an expired or revoked row is `failed`. On `repeated` the page shows the mailbox
as the server has it, and reads it again for some seconds, because the first post may
still run. A flow that fails after step 6 drops the token and does not revoke it
(question 9).

### Address and mailbox

| | Microsoft 365 | Gmail |
| --- | --- | --- |
| `MailboxId` | `oid` of the ID token | The address |
| `Address` | `mail` of `GET /me`, whose `id` must equal `oid` | `email` of the ID token, with `email_verified` |
| Why | Microsoft calls the [`email` claim](https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference) changeable and not guaranteed | Reading the Gmail profile or the list of aliases needs a restricted scope |

- Every send names the mailbox in the path, never `/me`, so that a token of another
  account never sends from its own mailbox by mistake.
- `AllowedSenders` starts with this one address.
- **The address is a label, not proof.** The administrator of a foreign directory
  writes `mail` there. A host must not use it to find an account, admit someone
  to a company or confirm a domain.
- Microsoft work and school accounts only: `common` and `consumers` fail at start.
  Personal accounts are not supported (question 6).

### Scopes

| Capability | Microsoft Graph | Google | Who must agree |
| --- | --- | --- | --- |
| Always | `openid profile offline_access User.Read` | `openid email` | The person |
| `Send`, the default | `Mail.Send Mail.ReadWrite` | `gmail.send` | Microsoft: often an administrator. Google: the person, unless the organization restricts it |
| `Send` with `LargeMessages = false` | `Mail.Send` | `gmail.send` | The person, unless the organization restricts it |
| `Read` | `Mail.Read` | Refused for now; it would be `gmail.readonly` | Microsoft: often an administrator. Google: the person, after the assessment described below (question 7) |
| A shared mailbox | `Mail.Send.Shared`, `Mail.ReadWrite.Shared`, `Mail.Read.Shared` in place of the above | Refused | Often an administrator |

- **`Mail.ReadWrite` often needs an administrator.** The [default policy of a new
  Microsoft
  tenant](https://learn.microsoft.com/entra/identity/enterprise-apps/manage-app-consent-policies#microsoft-recommended-current-settings)
  lets a person approve `Mail.Send` but not `Mail.Read` or `Mail.ReadWrite`.
- **Reading** is for Microsoft only (question 7): `BeginAsync` refuses it for Google,
  which has no reader. `ListFolders` needs the scope of `Read` and goes with it, or alone.
  `LargeMessages` counts only with `Send`, so a consent that only reads never asks for
  `Mail.ReadWrite`.
- **Ask for the whole set each time.** A later flow asks for everything the mailbox
  needs and replaces the grant. Google's `include_granted_scopes` stays off,
  because it adds every scope the person ever gave to the project.
- **Gmail through SMTP or IMAP** needs `https://mail.google.com/`, which can also
  [delete all mail](https://developers.google.com/workspace/gmail/api/auth/scopes).
  Tasselli uses the Gmail API.

### Large messages

A Microsoft mailbox sends a mail in one request of at most 4,000,000 bytes, which leaves
about 2.1 MiB for files and images. Quotes and invoices exceed that. A larger mail goes
out as a draft with uploaded files, the existing flow of `GraphMailOptions.LargeMessages`,
and [the upload needs
`Mail.ReadWrite`](https://learn.microsoft.com/graph/outlook-large-attachments#permissions).
So a consent asks for it by default (question 12).

**How large.** Up to the limits of the host, by default 6 MiB of attachments
(`MailAttachmentOptions.MaximumTotalBytes`) and 10 MiB for the whole mail
(`GraphMailOptions.MaximumMimeBytes`). A host raises both to send more, up to the limit
of the mailbox, [35 MB unless the administrator changed
it](https://learn.microsoft.com/office365/servicedescriptions/exchange-online-service-description/exchange-online-limits#message-limits).
Above 8 MiB for one mail, queued files go by reference.

**Files just under 3 MiB.** Today a file between about 2,999,000 bytes and 3 MiB is refused
before any request, because it does not fit the direct request and Microsoft wants [3 MB for
an upload](https://learn.microsoft.com/graph/outlook-large-attachments#errors). The transport
will try the upload for it too, and turn the documented refusal,
`ErrorAttachmentSizeShouldNotBeLessThanMinimumSize`, into `MessageTooLarge` after it has
removed the draft.

**From the consent to the transport.** The grant records `LargeMessages` as it was asked
for. The transport asks the token source, through a new member of
`IMailAccessTokenSource` with a default body, so that no existing source changes:

```csharp
/// <summary>Whether this connection may send large messages; null leaves it to the transport's options.</summary>
Task<bool?> AllowsLargeMessagesAsync(MailConnection connection, CancellationToken cancellationToken) =>
    Task.FromResult<bool?>(null);
```

| Answer | Mail over the request limit |
| --- | --- |
| `null`: app-only connections, the sources that hosts have today, no grant | `GraphMailOptions.LargeMessages` decides, off by default, as today |
| `true` | Sent as a draft, also with the option off |
| `false` | `MessageTooLarge`, also with the option on |

The source of `AddTasselliMailboxTokens` answers from the grant and passes the question on
for connections that are not its own, as the source of RFC 0019 does. The transport asks
only for a mail over the limit and before it wants a token, so the order of today stays.
The host has nothing to copy and cannot forget it. With `AddTasselliMailboxTokens`, start
refuses a `GraphMailOptions.MaximumRequestBytes` below 4,000,000, as it does today with the
option on.

**A mail too large for a small mailbox** fails with `MessageTooLarge`, and with
`ProviderRequest` in its `SizeViolation`, before any token or request. It is not tried
again and not held, also when the consent has ended, because waiting changes nothing. To
know beforehand, the host reads `MailboxGrant.LargeMessages` and compares the files and
images of the mail with 2 MiB. Above it, the page offers the person to connect again with
the larger permission. A mail that has already failed is not sent afterwards: the host
queues it again.

**When the administrator has to approve.** Microsoft [tells the person to ask an
administrator](https://learn.microsoft.com/entra/identity-platform/application-consent-experience),
or lets them send a request if the organization has turned that on. What comes back to
the callback, if anything, is not verified. The host has saved nothing: the mailbox stays
as it was, and the two buttons are still there. The second try is a new flow with
`LargeMessages = false`. Tasselli never goes down to the small permission by itself,
because the host would then promise large messages that fail. For the administrator to
approve it for everyone, the registration of the application has to [list
`Mail.ReadWrite`](https://learn.microsoft.com/entra/identity-platform/application-consent-experience)
too.

**From small to large** is a new flow with the default, for the same account. It
replaces the grant when it succeeds. If the person leaves or the organization refuses,
the old grant stays and goes on sending small messages.

**From large to small** is a new flow with `LargeMessages = false`. From then on Tasselli
asks for `Mail.Send` only and never takes the draft route, but this does not reduce the
consent at Microsoft: a refresh token is [valid for all permissions already
approved](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow#refresh-the-access-token).
To take the permission away, the person or an administrator removes the application's
consent at Microsoft, and the person connects again with the small one. If a
large message had failed and its draft could not be removed, the draft now stays in Drafts,
because only the draft route looks for it.

**Gmail** needs nothing more. `gmail.send` is enough for [the method that
sends](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/send),
which takes up to 36,700,160 bytes (`maxSize` in the [description of the
API](https://gmail.googleapis.com/$discovery/rest?version=v1)). A personal account has [25 MB
of attachments](https://support.google.com/mail/answer/6584). `LargeMessages` is recorded
and has no effect.

**Text for the page of the host**, next to the first button for Microsoft:

> Microsoft will ask you to let this application read and change all mail in your
> mailbox. Microsoft requires this to send messages with more than about 2 MB of files. The
> application uses it to prepare those messages in Drafts and to check that they were not
> already sent. If you or your organization do not want this, choose "Connect for small
> messages only".

What this text says about the use is true of Tasselli. A host that does more with the
permission has to say so.

### Storage

```csharp
namespace Tasselli.Application.Mailing;

public sealed record MailboxGrant(
    string ConnectionId, short? DatabaseIndex, long Version, string ProviderId, string? SubjectKey,
    MailCapability Capabilities, bool LargeMessages, DateTimeOffset RenewedAt, DateTimeOffset? EndedAt,
    string? ProtectedPayload);

public interface IMailboxGrantStore
{
    Task<MailboxGrant?> FindAsync(string connectionId, short? databaseIndex, CancellationToken cancellationToken);

    /// <summary>False when the stored version is no longer that of the grant.</summary>
    Task<bool> TryRenewAsync(
        MailboxGrant grant, string protectedPayload, DateTimeOffset renewedAt, CancellationToken cancellationToken);
    Task<bool> TryEndAsync(MailboxGrant grant, DateTimeOffset endedAt, CancellationToken cancellationToken);
}
```

- **A port, with an optional EF Core store.** A host that already has a vault
  implements the port. The pass and the erasure described below belong to the EF
  Core store, so this host runs its own under the same rules, with
  `MailboxGrants.RenewAsync(grant)` and `RevokeAsync(grant)`, which open the seal.
- **Sealed by Tasselli.** The payload holds the refresh token, the client id, the scopes
  asked for and the provider account. `ISecretProtector` seals it for one database index
  and connection id, so a copied row does not open elsewhere. Outside the seal there are
  only hashes of the account and of the person, keyed as in RFC 0009. Access tokens stay
  in memory.
- **One row for each connection, in its database.** `IMailboxGrantWriter`, the EF
  Core part, adds its changes to the context of the caller, as `IMailOutboxWriter`
  does, so they share the transaction of the host.

**With a database for each tenant**, the callback names no tenant, because a
provider accepts only fixed addresses. The index comes from the encrypted state,
where the authorized route of the tenant put it, and the completion checks the
membership again. The pass and the erasure go through every database of
`ITenantDatabaseRouter`, like the outbox.

### Tokens

`AddTasselliMailboxTokens()` answers `IMailAccessTokenSource` for `DelegatedOAuth`
with the audiences `MicrosoftGraph` and `Gmail`. Everything else goes to the
source registered before.

- **Scopes.** A renewal asks for the scopes of the grant and nothing more. If an
  administrator takes one of them away, the consent ends and the person connects again,
  with the small permission if needed.
- **Cache.** The rules of RFC 0019. The code moves to `Tasselli.Mailing`, and each
  source has an instance of its own, so that one never uses up the limit of the other.
  `GraphConnectionTokenCache`, with `Forget`, and `GraphConnectionTokenOptions` stay
  public where they are, in front of theirs.
- **Together with app-only tokens.** The two registrations work in either order. For
  this the start check of RFC 0019, which accepts only its own source, changes.
- **Refused tokens.** After a 401 the Graph transport tells the token source, through
  an interface internal to its package. It becomes public in `Tasselli.Mailing`, each
  source passes the call on, and the Gmail transport uses it too.
- **Revision and version.** The host raises the revision when a person connects or
  disconnects. The grant has a version of its own, raised at every write, so that a
  renewal does not invalidate every snapshot.
- **Several nodes, no lock.** Two nodes may renew at once, because Google keeps the
  token and Microsoft leaves the old one valid. A node stores a new token only if the
  version is still the one it read; otherwise it uses its access token and drops the
  refresh token. When the token did not change, only the time is stored, at most once
  a day.
- **`invalid_grant`.** The node reads the grant again. If the version moved, it
  tries once more with the new token. If not, it marks that version as ended, so a
  reconnection in the meantime is never overwritten.

| Answer to a renewal | Failure | Consent |
| --- | --- | --- |
| `invalid_grant`, `interaction_required`, `consent_required`, and `admin_policy_enforced` of Google | `AuthenticationRequired`, held | Ended |
| `invalid_client`, any other refusal, or a grant of another client id (not sent) | `InvalidConfiguration` | Unchanged |
| Nothing is sent: no grant | `AuthenticationRequired`, not held | None |
| A request to wait | `Throttled` | Unchanged |
| Network, timeout, 5xx, or a payload that cannot be opened | `Unavailable` | Unchanged |

RFC 0019 maps `invalid_client` to `AuthenticationRequired`, because there the
credential belongs to the connection. Here it belongs to the host.

### Queued mail

- **Consent ended.** The source sets the new `MailSubmissionException.Hold`. The
  default classifier then gives a verdict that spends no attempt, and the item is
  tried again every 15 minutes without a call to the provider. Only the first of
  these tries writes to the delivery log; the last reason in the row tells it from the
  others.
- **For how long (question 2).** Three days from the end of the consent, by default.
  After that the item fails as today, and so does mail queued later. `HoldQueuedMail`
  changes the limit; zero turns it off.
- **No column is added.** The time comes from the grant, and the dispatcher can
  already return an item without spending an attempt. A host's own classifier that
  ignores `Hold` works as before.
- **A node that dies during a held try** leaves an unknown outcome, as in any send,
  because the token is asked for when the item is already marked as submitting.
- **Disconnected.** Nothing is held. The mail ends as `Failed`, as today, unless the
  host cancels it first.
- **A wrong or expired client secret** is not held (question 8), but the mailboxes
  stay connected.
- **Never from another mailbox.** There is no fallback to the system sender, and old
  mail is refused if another account is connected later.

### Disconnect and background pass

`DisconnectAsync(connectionId, context, revokeAtProvider: true)` deletes the grant in
the transaction of the host and leaves a row in `mailbox_revocations`, with the token
sealed for that row. With `false` it leaves none. From the commit on, no node renews
the token. A pass, every 5 minutes on each node, calls `IProviderTokenRevocation` for
the rows older than 15 minutes, the longest a flow can last: 10 for the state and 5
for the cookie of the finish.

| Outcome | Row |
| --- | --- |
| `Revoked`, `AlreadyInvalid` | Finished |
| `Unsupported`, always for Microsoft | Finished; the observer learns that nothing was revoked |
| `Rejected`, `Unavailable` | Tried again with the schedule of RFC 0009, 12 times over about a day, then finished and reported as abandoned |

A row that is finished stays for 15 minutes more without its token, so that an older
flow still finds it, and is deleted then.

- **The last consent of an account (question 1).** Google ends every consent of the
  account at once. The pass therefore revokes only when no live consent in the
  database has the same account, and otherwise deletes the row. Someone who removes a
  mailbox and adds it under a new id, in either order, keeps the new consent. The
  hash covers issuer and subject but not the provider id, because two clients can
  share a project. With two projects a revocation may be skipped.
- **The claim.** Before it looks for live consents, the pass claims the row for two
  minutes, in a field of its own. The call starts within 30 seconds of the claim or
  not at all, and is cut off 30 seconds later. The answer ends the claim, or it runs
  out if the node dies. In both cases its end counts as the time of the call.
- **A completion** deletes the waiting rows of its account in its own transaction. If
  one is claimed, or was called after the flow began, nothing is saved and the finish
  answers `try-again`. A flow begun after the claim ended works, so a person waits at
  most two minutes for each call.
- **Why 15 minutes.** A completion does not see a disconnect that commits while it
  runs. When the row is due, that completion has ended and the pass sees its consent,
  without a lock row for each account. The price: access at Google ends up to 20
  minutes after the disconnect.
- **Microsoft** revokes nothing, so its rows never block a completion and are taken by
  the next pass without the wait.
- **Other databases** are not compared. A revocation in one tenant ends the consents
  of the same Google account in the others, also new ones, and their mail is held.
- **Idle consents (question 3).** The pass renews a grant that was not renewed for 30
  days, if the authority still returns the connection. `RenewIdleAfter` changes or
  disables this.

### Erasure, audit and metrics

- **Erasure (question 4).** A participant ends every consent the subject gave, also for
  a mailbox shared by a company: the consent was that person's. It leaves the same rows,
  with the same wait, and reports `Partial` with a rerun until they hold no token. Every
  row of `mailbox_revocations`, also one left by a disconnect or a recovery, has the
  keyed hash of its subject while it holds a token, and the participant finds it by
  that. A consent that someone else gave for the same Google account survives in that
  database and ends in the others. In `mailbox_grants` an ended row without token,
  account or subject stays, with its `LargeMessages`, so that queued mail is held until
  someone connects the mailbox again, with any account. The repeated call revokes the
  rows of the subject that are due by itself, with the same claim, and does not count on
  the pass.
- **Audit.** The host audits connect and disconnect in its own transactions. What
  happens with nobody present (ended, revoked, not supported, abandoned) reaches
  `IMailboxGrantObserver` with the context of that transaction.
- **Counters** by provider and outcome, for flows, renewals, ended consents and
  revocations. No address, account, connection or token in a log, metric or error.

### After a restore

RFC 0021 wants a recovery step, or a reason, for every table and worker. The EF Core store
brings two steps. `tasselli.mailbox-grants.keys` reads the newest sealed rows of both
tables, up to 100, as the other key steps do. `tasselli.mailbox-grants`, in the stage
`Outgoing`, works on both tables and answers for the pass.

| What went back | In production |
| --- | --- |
| A consent disconnected after the restore point, on a host with a history | It is live again, and at Microsoft its token still works. A new event of `IRecoveryHistory`, `MailboxDisconnected(string ConnectionId)`, names it. The step does what the disconnect did: it deletes the grant and leaves its row in `mailbox_revocations`. An event from just before the restore point can end a consent given right after it; the person connects again |
| The same, on a host `WithoutHistory` | Nobody can say which ones. Every consent stays, nothing goes to `mailbox_revocations`, and the report counts them. See below |
| A change from large to small | The larger grant is live again. The host writes `MailboxDisconnected` for this change too, so the grant is deleted and the person chooses again; until then the mail of that mailbox fails and is not held. Without a history the larger grant stays, and the report says so |
| A token replaced since | Nothing to do. Google keeps the token, and Microsoft does not revoke the old one when it is used. One that has expired ends at its next renewal |
| A consent that ended since | It ends again at its next renewal, and the three days start then |
| A consent given since | Its token is lost. A mailbox with an older consent goes on with that one. Without one the person connects again; until then the lost consent stays at the provider, unless it is removed there, and the report says so |
| A revocation already done | It stays and is done again, which answers `AlreadyInvalid` |
| A revocation that a later completion had deleted | It is done now, and ends that later consent too, whose token was lost anyway. The rule of the last consent protects the ones in the database |
| Mail held for an ended consent | It is due within 15 minutes, so the step `tasselli.mail` usually turns it into `UnknownOutcome` like all other mail that was due; what is due later stays `Pending`, which is safe. The person connects first, then an operator requeues it, within the 7 days of RFC 0021: the three days count from the stored end and can be over |
| A flow in progress | `tasselli.one-time-intents` deletes its row, so its finish fails |

- **Why consents stay without a history.** Ending all of them would make everyone connect
  again for the few who had disconnected. API keys and
  passwords are treated the same way: the old ones work again, and the report says so. The
  price is real. The row of the host went back too, so a mailbox that a person had
  disconnected sends again as soon as the host starts, also the mail that was due later.
  At Google a completed revocation makes the token fail at its next renewal. At Microsoft
  nothing was revoked, the token works, and the pass keeps renewing it.
- **Erased people.** Without a history no erasure is repeated, so their mailboxes are
  connected again too. The first line of the report, which already warns of erased people,
  says this too.
- **The report** counts the consents that stay, for each provider, those ended by the
  history, those already ended, those that cannot be read and the rows that wait for a
  revocation. A grant that has to end but cannot be read is deleted without a revocation.
  While any step was done without a history it also says:

  > Mailboxes disconnected after the restore point are connected again and can send, and
  > those changed to small messages have the larger permission again. Before you start
  > the processes, compare the host's list of mailboxes with what you know, and disable
  > and disconnect those that should not be there. At Microsoft the old token still works.

- **A later attempt with a history** ends exactly the consents it names, because the first
  one ended none.
- **The history has to know the disconnects.** A host that connects mailboxes and has a
  history writes each disconnect, and each change from large to small, to it, outside the
  database, and returns `MailboxDisconnected`. If it does not, the mailbox comes back
  connected as without a history, but the recovery cannot notice. The guide says so.
- **The row of the host** went back too. The host repeats its own disconnects in a step of
  its own.
- **A copy** deletes both tables without a call to the provider and without opening a seal.
  A row that stayed would let a test host end the consents of production. The mailboxes
  then have no grant, and their mail fails.
- **Erasures.** The recovery starts no worker, which is why the repeated call above
  revokes by itself. The run waits for it once, about 20 minutes.
  `AcceptIncompleteErasures`, which today accepts only the provider grants, accepts this
  store too when only the provider did not answer.
- **RFC 0021 changes with it:** its table of steps, its list of events, the text on
  `AcceptIncompleteErasures` and the check behind it, which names only the provider grants.
- **A host with its own `IMailboxGrantStore`** writes its own step with the same rules.
- A host with a database for each tenant has no recovery yet, as RFC 0021 says.

### Gmail as a connected mailbox

`AddTasselliConnectedGmail()` registers an `IMailConnectionTransport` for
`MailProvider.Gmail`, with the composer, limits, attachments and failures of the
system sender. It asks the authority before the token and again before it sends. A
host with its own token source can use it without the rest of this RFC.

Reading (question 7) uses the contracts of RFC 0020. The Graph reader uses these tokens,
for the folders in `MailConnection.ReadableFolders`. Gmail needs a reader over the Gmail API with
the same contracts.

**Delegation for a whole Workspace** is a separate case: an administrator allows a
service account to act for any user, and no person consents. It would be
`ApplicationOAuth` on the same transport, with a port like
`IGraphConnectionCredentials`. As in RFC 0019, the host would have to prove who
controls the domain. Until that is designed, it fails with `InvalidConfiguration`.

### Verification by Google

Each host has its own Google project and carries this cost itself.

- `gmail.send` is a sensitive scope. The review [can
  take up to 10 days](https://developers.google.com/identity/protocols/oauth2/production-readiness/sensitive-scope-verification).
- `gmail.readonly` is a restricted scope. The review can take weeks, and an
  application that handles the data on a server needs a [security assessment every
  year](https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification).
- Without a review, a warning is shown and [100 users in
  total](https://support.google.com/cloud/answer/7454865) can agree. In "Testing",
  each consent lasts seven days.
- An application used only inside the organization that owns the project needs
  no review.

At Microsoft, a new application of an unverified publisher can [need an
administrator](https://learn.microsoft.com/entra/identity/enterprise-apps/configure-risk-based-step-up-consent)
in the directories of customers.

### Compatibility

- **Two public enums gain a member**, added at the end so that stored numbers keep
  their meaning: `MailProvider.Gmail` and `MailTokenAudience.Gmail`. Only a host that
  creates such a connection meets them. A `switch` expression without a default gets a
  compiler warning, as RFC 0009 accepted for `ExternalClientAuthentication`.
- `MailSubmissionException.Hold` and `MailFailureVerdict.SpendsAttempt`, true by default, are
  new properties. No constructor changes. `WithTransport` copies the exception field by
  field and has to copy `Hold`.
- `IMailAccessTokenSource.AllowsLargeMessagesAsync` has a default body. A source without it
  keeps the behavior of `GraphMailOptions.LargeMessages`, whose default stays off.
- **Hosts with `GraphMailOptions.LargeMessages` on** see one change, for a file just under
  3 MiB, which always fails today. It now needs a token and a draft before it is sent or
  refused, so a token that fails is tried again, and the draft shows in Drafts for a
  moment, or longer if its removal fails.
- The public types of `AddTasselliGraphConnectionTokens`, released in 0.39.0, keep
  their package, names, defaults and behavior. Only the start check changes: it also
  accepts the source of mailboxes in front of its own.
- A host that calls none of the new registrations sees no new table, route,
  background work or behavior, apart from the file just under 3 MiB above. No existing
  table changes.
- `MailboxDisconnected` is a new `RecoveryEvent`. Only a host that connects mailboxes has
  to return it.

### Test plan

- Flow, against a loopback provider: a callback in another browser; a finish by
  another person, in another session, in an impersonation session, twice at once or
  after a reload, with at most one call to the token endpoint; a second tab, a wrong
  or missing `iss`, a wrong nonce, a scope left out, another account.
- Tokens: two nodes renewing at once, a renewal that crosses a reconnection or a
  disconnect, every row of the failure table, a row copied elsewhere, both sources in
  both orders, a 401 of Graph and of Gmail.
- Queue: a reconnection before and after the limit, a host's own classifier, `Hold`
  after `WithTransport`.
- Store, on the three databases and with several tenants: the same account under a
  new id, before and after the disconnect; a completion before, during and after the
  call of a revocation; a disconnect during a completion; a node that dies with a
  claim; two Google providers with one account; an erasure while a provider is down.
- Large messages: the scopes asked for with and without the default; `Mail.ReadWrite`
  missing from the answer; each answer of the token source with the option on and off; a
  source without the new member, with no token asked for before the refusal; a mail over
  the limit from a small mailbox, with no token, no second try and no hold, also with an
  ended consent; a file just under 3 MiB, accepted and refused, with the draft removed;
  small to large and back, also refused halfway; a small mailbox that connects again,
  also after an erasure; Gmail with both values.
- Recovery, in `Tasselli.Recovery.Tests`: every row of the table above, with and without
  a history; without one, all consents kept, no new revocation and no call; a first
  attempt without a history and a second with it, which ends only the named ones; a run
  stopped and resumed; a copy that makes no call and needs no key; an erasure that
  revokes with no worker running, and one whose provider is down.
  `RecoveryCoverageTests` gets the two tables, the pass and the two steps, which it also
  looks for in the table of RFC 0021.
- Nothing registered: no service, route or model change.

By hand. The answers found so far are in
[the guide](../content/connecting-mailboxes.md#what-has-not-been-tried):

| Question | Why it matters |
| --- | --- |
| Sending with a delegated token through `/users/{oid}/sendMail` | Microsoft documents the path; nobody has tried it here |
| Revoking one client at Google ends the consent of another client in the project | Documented; the tests of RFC 0009 used one web client |
| How long a revocation at Google takes | It "[might take some time](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke)", which could end a consent given just after it |
| The size of the finish cookie with a Microsoft code | A browser drops a cookie over about 4 KB, and servers limit the size of all headers |
| The finish within the life of a Microsoft code, on a slow page | Otherwise people see `failed` and start again |
| A Google account without Gmail | Consent may succeed and only the first send fail |
| What each provider returns when an administrator must approve | Decides whether `denied` needs a finer value. At Microsoft this is likely to be common |
| Whether a token asked for with `Mail.Send` alone still carries a `Mail.ReadWrite` approved before | Microsoft does not say so clearly. The text assumes that it does |
| A large message with a delegated token of the mailbox's own user | The draft flow was built against a fake server |
| An upload of a file between 2,999,000 bytes and 3 MiB | Microsoft writes "3 MB". If it is accepted, the gap for files just under 3 MiB closes |
| A renamed Google address | The old one in the path should be refused or still work |

### Delivery plan

1. The Gmail transport and the two enum members, which can ship alone.
2. Together: the renewal, the token source, the port and the hold in the outbox; the
   flow; the large messages; the EF Core store, the pass, the erasure and the recovery
   steps, with the changes to RFC 0021.
3. The guide, with the registration at both providers.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Flow finished by someone else | An attacker makes a victim's browser finish the attacker's flow, or sends the provider's link to a victim | The cookie of the flow at the callback, subject and session at the finish, all before the code is used |
| Swapped address or connection | The browser changes one of them | The address comes from the provider, the connection from the encrypted state |
| Injected code, mixed-up provider | A code or an answer of another flow or provider | PKCE, nonce, one callback for each provider, issuer check, as [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) asks |
| Open redirect | A crafted return path | The local path rules of sign-in; the result is a fixed word |
| Another tenant's token | Two databases hold the same connection id | The index is in the state, the cache key and the seal, and the transport compares it |
| Stolen database | A dump with refresh tokens | Sealed payloads; of the account only the keyed hash is outside |
| Mail from the wrong person | A reconnection chooses another account | Refused while a consent exists, ended or not. After a disconnect or an erasure the host decides |
| Use after disconnect | A node still holds an access token | The authority refuses before each send |
| More access than sending needs | The default consent at Microsoft covers all mail | See below; `LargeMessages = false` asks for `Mail.Send` alone |
| A disconnected mailbox comes back | A restore brings back its token | With a history the recovery step ends it. Without one it stays live, and the report says so |

- **An unauthenticated caller** learns nothing and writes nothing: begin and finish
  need a session, and a callback without its cookie gets the generic refusal. The host
  removes the rows of begin with `AddTasselliIdentityCleanup` or its own purge.
- **The default exposes the whole mailbox at Microsoft.** `Mail.ReadWrite` lets an
  application [create, read, update and delete
  mail](https://learn.microsoft.com/graph/permissions-reference#mailreadwrite). Tasselli
  uses it to create, fill and delete the drafts of its own messages and to look for their
  `Message-ID` in Drafts and Sent Items. It opens no other message, and a reader needs the
  capability `Read` and `ReadableFolders` as well. This limits Tasselli, not the token:
  whoever steals a token, or the refresh token with its key, can read and change
  everything in that mailbox, where `Mail.Send` alone would let them only send. The host
  tells the person before the consent, and offers the small permission.
- **Not protected.** Whoever controls the host process can use every connected mailbox,
  by default also to read and change its mail at Microsoft. An access token already issued
  lives for about an hour. Disconnecting removes the token from the host, but the consent
  stays at Microsoft. After a restore without a history, a mailbox disconnected since the
  restore point is connected again until an operator disconnects it.

## Drawbacks

- More for the host: a second client at each provider, a second project at Google, two
  routes, two new tables, and `one_time_intents` where it is missing.
- More to maintain: a code redemption, a background pass and the rules of two
  providers.
- The default asks Microsoft for more than most messages need, and in many organizations
  the first try stops at the administrator.
- Held mail can arrive days late. For some mail that is worse than a failure.

## Rationale and alternatives

- **`Mail.Send` alone by default.** Fewer rights and fewer administrators, but the first
  quote over 2 MB fails, when the person who could agree is not there.
- **`LargeMessages` on `MailConnection`, or as a `MailCapability`.** Each host would have to
  copy the value from the grant, and one that forgets loses large messages without an error
  at start.
- **The intent store of sign-in.** It would hold the whole flow, but needs a new
  purpose in every store written by a host. The state carries the flow, and
  `IOneTimeIntentStore` takes any purpose and only marks it as used.
- **A lock across nodes for each renewal.** Needed only if a used token stopped
  working, which neither provider documents.
- **MSAL and the Google SDK.** Two dependencies for a few requests.
- **Binding Google's refresh token to a key (DPoP).** Google recommends it, but
  the key would sit next to the seal, on the same server.

If nothing changes, each host writes all of this itself, and mail queued while a
consent has ended is lost.

## Prior art

- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700), current practice for OAuth
  security, and [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), PKCE.

## Unresolved questions

All questions are answered, the last ones on 2026-12-26: question 12 with another
default than the one first recommended, all others with the recommendation below. The
checks by hand in the test plan are done during the implementation and before the release.

1. **Revoke at Google when the last connection of an account goes**, although that
   ends its connections in other databases, also those made later, for about a day
   while a failed call is tried again? Recommended: yes, with the switch for each
   call. The person asked for the access to end.
2. **How long does mail wait** after a consent ends? Answered: three days, which covers
   a weekend.
3. **Renew idle consents?** Recommended: yes, after 30 days, or a mailbox used once a
   quarter loses its Microsoft consent.
4. **Erasing the person who connected a shared mailbox.** Recommended: end the
   consent. Someone else connects it again, and until then mail is held.
5. **Same client for sign-in and mail.** Recommended: refuse it at start. At Google
   one revocation would end both, and people who only sign in should not be asked for
   their mail.
6. **Personal Microsoft accounts.** Answered: not supported.
7. **What ships first.** Answered: sending for both providers. Reading waits for the Graph
   reader of RFC 0020 and, at Google, for a host that wants to pay for the assessment.
8. **Hold mail when the client secret of the host is wrong or expired?**
   Recommended: no. Such mail fails after about 15 minutes, like app-only Graph mail,
   and no end of a consent tells when the three days began.
9. **Revoke after a failed flow?** Without it, Google keeps a consent whose token
   nobody has. Recommended: no, because it could end connections in other databases.
   The page can say where to remove the access by hand.
10. **Same account when reconnecting?** Answered: yes, only the same one, so that a
    mailbox never changes owner unnoticed. To change account, the person disconnects
    first.
11. **Require a recent sign-in to connect?** A stolen session could otherwise connect
    the mailbox of the attacker and collect what the application sends from it.
    Recommended: yes, by default, with the step-up rule the host already has.
12. **Large messages from consented mailboxes?** Answered: yes, by default, because quotes
    and invoices must not fail. `Mail.ReadWrite` lets the application read and change all
    mail, and often needs an administrator, so a host or a person can choose `Mail.Send`
    alone.
13. **The ASP.NET Core runtime in workers?** Recommended: accept it. The alternative is
    one more package, only for the providers and the renewal.

## Future possibilities

- Reading Gmail, with a reader over its API and the assessment by Google.
- A certificate in place of the client secret for Microsoft.

## Implementation notes

Where the code goes beyond the text above, or differs from it:

- **A consent for less than the connection says.** The reader asks
  `IMailAccessTokenSource.AllowsAsync` before the token, and on false fails with
  `AuthenticationRequired` without ending the consent. For sending, the access token
  remembers what its consent covers, so a send reads the store no more often than before.
- **Shared mailboxes.** `MailboxConsentRequest.SharedMailbox` travels in the state. The
  account stays the person who agrees. With `Read` or `LargeMessages` the finish opens the
  inbox once: 403 and 404 answer `no-access`, no answer, 408, 429 and 5xx `try-again`, as for
  the address of the account. The right
  to send cannot be checked. The token source refuses a connection that names another
  mailbox, because the token opens every shared mailbox of the person.
- **Taking reading away** is for the history of a recovery the same as a change from large to
  small: the host writes `MailboxDisconnected`.
- **The mailbox of a consent does not change.** The shared address is in the sealed payload,
  left out for the person's own mailbox, so grants stored before still open and there is no
  new column. A flow for another mailbox answers `other-mailbox` until the disconnect.
- **The renewal of unused consents** asks the authority with a capability the consent has:
  `Send`, else `Read`, else `ListFolders`.
- **The key of the account hashes** is a row of `mailbox_grants`, sealed like a consent. It
  is made on a connection of its own and never replaced, and without it nobody can connect.
  On SQLite the first `SaveAsync` therefore comes before the first write of the host.
- **A stored consent that cannot be read** answers `failed` until the mailbox is
  disconnected, because nobody can say whose it was.
- **A token counts as unreadable** only when its key is lost or the value is damaged. It then
  ends without a revocation, with a warning and the `abandoned` count. A key store that does
  not answer, or a key ring without keys, is an outage: the disconnect throws and nothing is
  deleted. In a recovery, `AcceptUnreadableKeys` makes the second case count as lost keys.
- **`SaveAsync`** throws `InvalidOperationException` when the mailbox has a consent of another
  account that was not disconnected: two flows for one mailbox can both start without one.
- **A mailbox client id** cannot be that of a native client of a sign-in provider either.
- **The erasure participant** is at the `Notifications` stage, which runs again after the
  identity stage, so it also ends a consent saved during the run.
- **The finish** has one minute after its row is consumed. Without a signed-in person, or from
  another site, it leaves the cookie, so the page can renew the session and post again.
- **`try-again`** is how a store refuses a completion: it throws the public
  `MailboxConsentConflictException`.
- **A completion** deletes only the revocation rows that were never called. One already called
  is finished without its token and kept, so that an older flow still finds it.
- **Which answer ends a consent.** The four codes of the failure table do so only in a 4xx
  other than 408 and 429, so an outage that repeats one of them ends nothing.
- **The wait of queued mail** is 15 minutes or `MailOutboxOptions.MaxRetryAfter`, the shorter.
  `attempt=kept` in `LastError` marks it.
- **A cached access token** outlives an erasure, or an end seen by another node, for up to about
  an hour. The host raises the revision of the mailbox.
- **The observer** hears nothing when a revocation is skipped because another live consent in
  the database has the same account. This holds for Microsoft too. It gets
  `RevocationAbandoned` also for a token that can never be read. On a disconnect that comes
  with the context of the host, before the host saves. A recovery does not call it.
- **Unused consents.** One that cannot be renewed, or whose mailbox the authority does not
  return, rests for an hour, doubling up to a day, on each node. The revocations and the
  renewals of one pass each stop after 5 minutes.
- **A resumed recovery** counts in `ended` only what that run ended. What the interrupted one
  had ended appears as `unknown`.
