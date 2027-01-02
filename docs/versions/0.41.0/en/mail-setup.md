# Configure outgoing email

Choose SMTP, Microsoft Graph or the Gmail API, protect runtime secrets and preserve the difference
between provider acceptance and delivery. Tasselli supplies sending adapters
and a mail outbox with retry, a delivery log and redacted
previews; campaigns, mailing lists, pacing and recipient consent belong to the
application.

## Select the connection model

| Situation | Path | What you supply |
| --- | --- | --- |
| One deployment-owned SMTP sender | `AddTasselliMail` and `IMailTransport` | Trusted host SMTP settings and authorized system-mail use |
| Customers configure their own SMTP | `AddTasselliConnectedSmtp` and `IConnectedMailTransport` | Current connection authority and runtime settings source |
| Microsoft 365 mailbox or shared mailbox | `AddTasselliGraphMail` and `IConnectedMailTransport` | Exact selected mailbox, approved OAuth grant and token source |
| Gmail mailbox of a person or a customer | `AddTasselliConnectedGmail` and `IConnectedMailTransport` | Exact selected mailbox, an OAuth grant with `gmail.send` and a token source, or [consent through Tasselli](/tasselli-dotnet/0.41.0/en/connecting-mailboxes) |
| One Microsoft 365 system mailbox | `AddTasselliGraphSystemMail` and `IMailTransport` | Entra app certificate, Exchange RBAC scope and allowed senders |
| One Google Workspace system mailbox | `AddTasselliGoogleSystemMail` and `IMailTransport` | Service account key, `gmail.send` domain-wide delegation and allowed senders |
| HTML/text from reviewed data | Optional Scriban adapter | Reviewed template, JSON data and rendering budget |

A relay is not a requirement for Microsoft 365: use Graph with the mailbox's
approved application/delegated permissions. A user login through Microsoft OIDC
does not automatically grant access to their mail. Gmail/Workspace sending via
SMTP OAuth needs the product's corresponding Google grant/token implementation.
App-only system senders for one Microsoft 365 or Google Workspace
mailbox; [transactional mail](/tasselli-dotnet/0.41.0/en/transactional-mail) covers DNS and tenant setup.

## Store configuration, not live clients

For runtime connections, persist the protocol, mailbox, allowed sender aliases,
ownership, enabled state and revision. Protect passwords/refresh tokens using
[secret protection and an EF key ring](/tasselli-dotnet/0.41.0/en/secret-protection). Keep keys readable
across replicas and restarts, with the chosen application discriminator and key
encryption policy.

Do not serialize an authenticated MailKit client or keep a mutable tenant SMTP
profile in a singleton. `ISmtpConnectionSettingsSource` returns the trusted
snapshot for the selected connection; it can change without restarting the host.
Use the [runtime SMTP verification](/tasselli-dotnet/0.41.0/en/secret-protection) service to check a saved
or proposed profile before application use. Verification is not an email delivery
receipt or permission to expose the password in a response.

When your customers type the server themselves, do two things:

- **Say where connections may go.** Set `ConnectedSmtpOptions.AllowAddress`. We
  advise it for every host whose customers name a server; without it every address
  is allowed, those of your own network included. See
  [SMTP servers that customers name](/tasselli-dotnet/0.41.0/en/connected-mail#smtp-servers-that-customers-name).
  The IMAP reader allows public addresses only, unless you replace
  [its rule](/tasselli-dotnet/0.41.0/en/reading-mailboxes#addresses-the-reader-may-connect-to).
- **Tie the password to its server.** Store it as the next section shows.

### Store the password of a connection

`SealMailPassword` protects a password together with the host, port and user name it
was typed for, and `OpenMailPassword` gives it back for those only. Both extend
`ISecretProtector`, need no new column and serve SMTP and IMAP alike.

```csharp
using Tasselli.Mailing.MailKit;

// When a person saves the connection.
if (!string.IsNullOrEmpty(form.Password))
{
    row.Password = protector.SealMailPassword(
        scope, form.Host, form.Port, form.UserName, form.Password);
}
else if (!SameServer(row, form))
{
    return AskForThePasswordAgain();
}

// In your ISmtpConnectionSettingsSource or IImapConnectionSettingsSource.
string password = protector.OpenMailPassword(
    scope, row.Host, row.Port, row.UserName, row.Password);
```

`scope` is the [scope of the secret](/tasselli-dotnet/0.41.0/en/secret-protection#protect-records-with-explicit-scope)
and `SameServer` your comparison of the three values. If the row names another server
than the password, `OpenMailPassword` fails with `InvalidConfiguration` and no
connection is opened: ask for the password again. Three rules keep this true:

- Change every place that reads the password: one that still uses `Unprotect` gets a
  value that is not the password alone.
- When the password field was left empty, never open the stored value to seal it
  again for the new server.
- A value stored with `Protect` names no server and still opens for any. Seal these
  once, each for the server its row has now, before you rely on it. The sealed value
  is about 120 characters longer, so check the length of the column.

With OAuth there is no stored password, but the server receives the access token.
Take the host of an OAuth connection from your own configuration, not from the person.

## Register authority and sending

Register only the adapters needed by the host. The product supplies
`IMailConnectionAuthority`: resolve the connection under the current caller, then
revalidate its complete snapshot, revision and current grants immediately before
network submission. An opaque connection ID is a selector, not authorization.

OAuth connections also need `IMailAccessTokenSource`. For Microsoft 365 mailboxes an
application sends from with its own identity, `AddTasselliGraphConnectionTokens`
[supplies it](/tasselli-dotnet/0.41.0/en/connected-mail#app-only-graph-tokens-for-each-connection). For the mailbox of a
person who consents, Tasselli runs the consent and supplies the token: see
[connect a mailbox by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes). A token lease must match
the connection/revision/audience and remain valid for the submission window.
With a source of your own, protect persisted refresh tokens, serialize refresh across
replicas and handle revoked grants explicitly. Tasselli does not supply a consent
UI, an MSAL token cache or a silent fallback from OAuth to a password. These boundaries avoid hiding
token-loss bugs inside the sender.

Read the exact [connection and token contract](/tasselli-dotnet/0.41.0/en/connected-mail#product-authority-and-credentials)
before implementing these ports. Scoped authorities must remain scoped in workers
as well as HTTP hosts.

## Choose TLS and size policy deliberately

Required STARTTLS is the normal SMTP default. If an internal certificate fails
only revocation lookup, the explicit revocation-only policy is narrower than
accepting every certificate. Insecure certificate acceptance and cleartext relay
transport are different opt-ins; neither triggers an opportunistic downgrade.
See [certificate policy](/tasselli-dotnet/0.41.0/en/connected-mail#smtp-certificate-policy) and
[compatibility options](/tasselli-dotnet/0.41.0/en/host-compatibility).

Rendering budgets count source/model/output characters and execution work. MIME
limits count the final message, including headers, encoding and multipart bytes.
The provider can impose a lower limit: SMTP's advertised SIZE and Graph's encoded
request ceiling are checked separately. Raising a render limit does not raise a
provider quota. Oversize messages are rejected, not split or truncated automatically.
Use the [size-policy reference](/tasselli-dotnet/0.41.0/en/connected-mail#rendering-and-message-size-policy)
when selecting host and per-connection limits.

## Attach files

A mail carries up to 10 bounded attachments, by value or as a
reference to a record revision your product stores, from an allowlist of media
types (PDF, XML, plain text, CSV, PNG, JPEG, plus the types you add). The
attachments count toward the MIME limits above, so raise `MaximumMimeBytes`
together with `MailAttachmentOptions.MaximumTotalBytes` (`AddTasselliMailAttachments`
fails the start when the second does not fit the first). A Microsoft Graph mail
over the 4,000,000-byte request ceiling needs the opt-in `LargeMessages` flow, or
for a mailbox [connected by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes#large-and-small-messages)
a consent that allows it, and the `Mail.ReadWrite` permission, scoped to the sending mailboxes. The content of
an attachment stays your responsibility: see
[attachments](/tasselli-dotnet/0.41.0/en/connected-mail#attachments) and
[large mail over Graph](/tasselli-dotnet/0.41.0/en/connected-mail#large-mail-over-microsoft-graph).

## Submit from a durable product workflow

Persist the business change and outbox intent atomically. A worker then leases the
item, resolves current authority, renders if needed and submits outside that database
transaction. Persist the outcome before advancing the queue.
`AddTasselliMailOutbox` and `AddTasselliMailOutboxDispatcher` do this for
you; see [the outbox](/tasselli-dotnet/0.41.0/en/background-work#persist-before-delivery). With one
database per tenant, `AddTasselliTenantMailOutboxDispatcher` sends the outbox of
every tenant database (see
[tenant dispatcher](/tasselli-dotnet/0.41.0/en/background-work#dispatch-the-outbox-of-every-tenant-database)),
and a connection authority then receives the database index of each connection.

SMTP acceptance or Graph HTTP 202 means accepted for processing, not delivered to
an inbox. A disconnect after submission may be `UnknownOutcome`; preserve that
uncertainty instead of blindly resending. Follow Retry-After and your own
reconciliation/idempotency policy. A stable MessageId supports correlation but is
not a provider-guaranteed deduplication key.

Reading a mailbox is separate from sending. Tasselli has readers
for Microsoft 365 and for IMAP, with attachments; the import job and the message store
belong to your application. See
[read a connected mailbox](/tasselli-dotnet/0.41.0/en/reading-mailboxes). A successful send does not show
that a mailbox can be read.

Next: [full mail contract](/tasselli-dotnet/0.41.0/en/connected-mail), [background execution](/tasselli-dotnet/0.41.0/en/background-work),
[MailKit API](/tasselli-dotnet/0.41.0/en/api.tasselli.mailing.mailkit) or
[Graph API](/tasselli-dotnet/0.41.0/en/api.tasselli.mailing.microsoftgraph).
