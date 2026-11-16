# Connected SMTP and Microsoft Graph mail

## SMTP certificate policy

SMTP supports a per-connection certificate policy for development and internal
servers, including hosts outside loopback. The default remains strict validation.

| `SmtpOptions.CertificateValidation` | Behavior |
| --- | --- |
| `Strict` | Validate the certificate, hostname, chain and revocation status |
| `SkipRevocationCheck` | Disable revocation checking; retain hostname, trust and validity checks |
| `InsecureAcceptAny` | Accept any presented server certificate, including self-signed, expired or mismatched names |

```csharp
services.AddFabricatorsMail(options =>
{
    options.Host = "smtp.internal.example";
    options.Port = 587;
    options.Security = SmtpSecurity.StartTls;
    options.CertificateValidation = SmtpCertificateValidation.SkipRevocationCheck;
});
```

For an untrusted/self-signed certificate, select `InsecureAcceptAny` explicitly
instead. Encryption is still required by `StartTls`/`Tls`; certificate identity
checking is what this option relaxes. It does not enable cleartext transport.
`SkipRevocationCheck` is the narrower setting when only `RevocationStatusUnknown`
prevents an otherwise valid chain from being accepted.

Connected mail copies this policy from the trusted
`ISmtpConnectionSettingsSource` snapshot. Products own authorization to configure
it; it is not an argument supplied by an email sender or an untrusted API caller.
The setting belongs to one SMTP client and does not change process-global TLS,
other mail profiles, Graph or OIDC. Unknown enum values fail configuration.

Real loopback TLS acceptance tests cover STARTTLS and implicit TLS with an expired,
wrong-host, self-signed certificate: strict/revocation-only reject before SMTP
authentication; explicit insecure mode submits mail; a later strict connection
still rejects it. An SMTP server without STARTTLS cannot trigger a downgrade.

Status: supplied in **0.8.0**. The published 0.7.1
packages retain their original APIs. This increment supplies sending and future
reading contracts; it does not implement incoming synchronization, attachments,
webhooks, OAuth consent UI or product credential persistence.

## Packages and compatibility

- `Fabricators.Application` owns provider-free connection, token-source, submission
  and future reader ports. Existing OutgoingMail/MailSubmission constructors and
  deconstruction shapes remain unchanged. Optional Cc/Bcc/ReplyTo, InReplyTo and
  References use init properties. OutgoingMail.ToString is redacted.
- `Fabricators.Mailing` supplies dispatch and common bounded MIME composition,
  reusing MimeKit 4.16 already present through MailKit. It has no EF/web dependency.
- `Fabricators.Mailing.MailKit` retains the configured IMailTransport and adds a
  connection-bound SMTP provider, including password, anonymous and SASL XOAUTH2.
- `Fabricators.Mailing.MicrosoftGraph` adds Graph MIME submission using .NET HTTP
  primitives and the same composer; it does not pull in the SMTP adapter or Graph SDK.

Current submission bounds are 50 total To/Cc/Bcc recipients, 10 ReplyTo addresses,
50 References, 200 characters per message/thread ID, 500 subject characters and
1 MiB per text/HTML body. Header/address controls and default immutable collections
are rejected before external submission. No arbitrary headers or attachments are accepted.
SMTP keeps blind recipients in its envelope without exposing a Bcc wire header;
Graph receives the Bcc MIME header for its own recipient processing. Bcc is not
included in incoming/public projections. Exact mailbox addresses in AllowedSenders
are compared ordinally after MIME address parsing; supply canonical approved aliases.

## Product authority and credentials

Register `AddFabricatorsConnectedSmtp` and/or `AddFabricatorsGraphMail`, then resolve
`IConnectedMailTransport` inside the product's authorized execution scope. Its
SubmitAsync receives an opaque connection selector and an OutgoingMail request.
Unknown/denied selectors return Unavailable. Duplicate provider registration fails
instead of choosing an arbitrary provider.

The host must supply `IMailConnectionAuthority`. ResolveAsync binds the caller and
capability to current connection data. EnsureCurrentAsync must revalidate **all**
snapshot fields, revision, enabled state and current caller grants immediately before
network submission. Checking an ID without validating a forged mailbox/sender/grant
snapshot does not satisfy this contract. Neither client input nor the DTO is proof.
No allow-all authority or credential implementation is shipped.

Connection protocol, service/user ownership and delegated/application authorization
are independent fields. Graph requires an OAuth mode and a trusted selected mailbox.
It does not automatically send from /me or infer a mailbox from product login.
The current adapter selects /users/{mailbox}/sendMail, including for delegated grants;
the configured provider grant must authorize that exact mailbox and sender alias.
Keep identity login scopes/grants separate from mailbox authorization.

SMTP needs `ISmtpConnectionSettingsSource`, which returns runtime settings bound to
the exact connection snapshot. Password mode requires username/password; anonymous
mode rejects configured password credentials. OAuth mode uses a separate OAuthUsername
and `IMailAccessTokenSource`; password authentication is never a silent fallback.
The old deployment-level AddFabricatorsMail/IMailTransport path remains available
for already authorized system-mail callers.

Graph requires `IMailAccessTokenSource`; SMTP requires it only for OAuth. It must
acquire/cache tokens through the host's trusted OAuth implementation, serialize refresh,
protect persistence, recheck scopes/audience and fence disconnects. Foundation does
not implement MSAL acquisition, a refresh-token database or a consent callback here.
MailAccessToken is runtime-only, redacts ToString, and does not serialize its bearer
value. Its lease is bound to connection ID, revision, audience and an expiry at least
30 seconds away. Do not accept a lease or connection snapshot from a public API.

The Graph adapter is scoped, so user/tenant authorities and token sources cannot
become singleton-captured state. Its pooled socket handler carries no default bearer
header or cookies; authorization is assigned per request. Resolve service ports from
a scope, including in background workers, and dispose scopes/transports correctly.

## Endpoint, TLS and error behavior

GraphMailOptions defaults to `https://graph.microsoft.com/v1.0/`, with a bounded
10-second timeout. Arbitrary remote origins, URI credentials/query/fragment and
other paths are rejected. Only an explicit numeric HTTP loopback override supports
controlled fixtures. National-cloud endpoints are not implemented by this profile.
Redirects are disabled. Errors never include provider bodies, bearer values or raw
SMTP replies. Standard TLS certificate validation is the default.

SMTP retains required STARTTLS/implicit TLS and numeric-loopback-only plaintext
options. The product host must reject test-only plaintext overrides in real deployments,
as an example host already does. No certificate bypass or opportunistic downgrade is added.

Both adapters return MailSubmission only after SMTP acceptance or Graph HTTP 202.
The logical MessageId is not a delivery receipt, provider object ID or deduplication
key. Graph's optional ProviderRequestId is request correlation only.

Connected transports classify failure as Unavailable, InvalidConfiguration,
AuthenticationRequired, AccessDenied, Throttled, Rejected or UnknownOutcome.
Graph 401/403/429 preserve authentication/authorization/throttling distinctions;
ordinary 4xx rejection is explicit, while 408/5xx and network failure after entering
submission remain conservatively uncertain. Retry-After supports delta/date forms,
bounded to 0–24 hours. No status causes an automatic retry or reauthentication replay.
SMTP command rejection has a known negative outcome; a dropped response after DATA
is UnknownOutcome. Cancellation after external submission starts also cannot prove
that no message was sent. Preserve that outcome with a non-cancelled cleanup workflow.

Rechecking grants cannot atomically cancel already in-flight SMTP/Graph processing.
Products must own durable outbox intents, audit, retry/reconciliation and disclosure
of ambiguous outcomes. SMTP/Graph cannot join the product DB transaction or promise
exactly-once delivery. No network call is performed merely by service registration.

## Reader contracts only

`IMailboxReader`, folder/message DTOs, provider item keys and page/cursor records are
provided without a default reader implementation. There is no background poller,
message store, cursor advancement, attachment downloader or webhook subscription.
Future readers must authorize Read/folder scope, bound page size and bytes, avoid
implicit read/move/delete mutations and validate continuation origins before using
credentials. Persist imported data/receipts before advancing NextPage or Checkpoint.

Graph keys must request immutable IDs; IMAP keys need UIDVALIDITY in Epoch plus UID
in ProviderItemId, with mailbox/folder scoping. InternetMessageId is descriptive,
not a deduplication authority. Bodies/HTML/attachments remain untrusted. Cursor and
incoming-message ToString output is redacted; products still protect storage/DTO access.

## Verification boundaries

Real loopback SMTP tests cover old API compatibility, rich envelopes, password and
XOAUTH2, rejection and response loss. Graph tests use actual HTTP requests and MIME
parsing for delegated/application modes, authority/token isolation, revocation before
I/O, redirects, status classification, throttling and ambiguous cancellation/disconnect.
Independent packed consumers compile/run the new provider and provider-free reader
contracts. Existing session/MFA/PostgreSQL suites remain required regression gates.
No live mailbox/provider registration or delivery-to-recipient claim is made.

Protocol references: [Graph sendMail](https://learn.microsoft.com/en-us/graph/api/user-sendmail?view=graph-rest-1.0)
and [Graph throttling](https://learn.microsoft.com/en-us/graph/throttling).
