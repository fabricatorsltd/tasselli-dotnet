# Connected SMTP and Microsoft Graph mail

Start with [configure outgoing email](/dotnet-foundation/0.26.0/en/mail-setup) for the integration sequence.
This page is the detailed connection, token and delivery contract for 0.20.0.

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
- Since 0.22.0, `Fabricators.Mailing.Google` adds an app-only Gmail API sender for one
  Google Workspace mailbox through a delegated service account, with the same composer
  and token cache and no Google SDK. See [transactional mail](/dotnet-foundation/0.26.0/en/transactional-mail).

Current submission bounds are 50 total To/Cc/Bcc recipients, 10 ReplyTo addresses,
50 References, 200 characters per message/thread ID and 500 subject characters.
The published 0.16.0 adapter also limits each text/HTML body to 1 Mi characters;
version 0.17.0 replaces that bound with the byte policy below.
Header/address controls and default immutable collections
are rejected before external submission. No arbitrary headers or attachments are accepted;
the only extra body parts are the bounded [inline images](/dotnet-foundation/0.26.0/en/connected-mail#inline-images).
SMTP keeps blind recipients in its envelope without exposing a Bcc wire header;
Graph receives the Bcc MIME header for its own recipient processing. Bcc is not
included in incoming/public projections. Since 0.22.0, AllowedSenders entries are
compared with the full parsed From address ignoring case (previously ordinal), and a
From or recipient with an obsolete source route (`<@host:user@domain>`) is rejected.
Display names and Reply-To are not checked against AllowedSenders.

## Rendering and message size policy

Status: **supplied in 0.17.0**, not included in 0.16.0.
Rendering is optional and independent of sending. `TemplateRenderOptions`
controls source, JSON model and output **characters**, plus loop iterations.
Defaults remain 65,536 / 1,048,576 / 1,048,576 characters and 10,000 iterations.
Trusted hosts may raise or lower these positive `int` budgets without the former
fixed upper ceilings. The renderer snapshots them when created; no request may
select its own budgets. These are resource guards, not email provider limits.

Both `SmtpOptions.MaximumMimeBytes` and `GraphMailOptions.MaximumMimeBytes`
default to **10,485,760 bytes (10 MiB)**. They count the complete serialized MIME:
headers, UTF-8/transfer encoding, multipart boundaries, bodies and CRLFs.
The transport counts without buffering the whole message, before submitting it.
`MailMessageComposer.Create` only composes MIME; it does not enforce transport
policy. The transport's final representation is the source of truth, not the
body's character count or the renderer's output budget.

```csharp
services.AddFabricatorsTemplates(
    configure: _ => { },
    configureRendering: options =>
    {
        options.MaximumModelCharacters = 8 * 1024 * 1024;
        options.MaximumOutputCharacters = 4 * 1024 * 1024;
    });
services.AddFabricatorsMail(options =>
{
    options.Host = "smtp.example.test";
    options.MaximumMimeBytes = 20L * 1024 * 1024;
});
```

`MailConnection.MaximumMimeBytes` is an optional trusted connection bound. It can
only tighten the transport's configured limit, never raise it. It is part of the
authority/revision snapshot and must be revalidated like every other field.
Connected SMTP obtains fresh trusted `SmtpOptions` per operation without restarting;
Graph transport options are snapshotted per transport instance. Changing a runtime
connection policy requires updating its authoritative revision.

SMTP enforces the smallest of host, connection and positive server-advertised
`SIZE`, using capabilities available after TLS/authentication. It measures the
MailKit-prepared representation before `MAIL FROM`, including when the server
omits `SIZE` or advertises zero. SMTP dot-stuffing/terminator are protocol framing,
not part of the MIME SIZE count. The server may enforce a stricter unadvertised
mailbox policy; a rejection remains authoritative and causes no automatic retry.

Graph sends the complete MIME as Base64 in a `text/plain` HTTP request.
`GraphMailOptions.MaximumRequestBytes` defaults to **4,000,000 bytes** and may
only be lowered: this adapter conservatively bounds the documented 4 MB Graph
write-request ceiling. It separately checks `4 * ceil(mimeBytes / 3)` before
requesting a token or sending HTTP. Raising the MIME budget cannot bypass this
provider bound. A Graph HTTP 413 is classified as `MessageTooLarge`; it does not
imply a discoverable numeric mailbox limit. Provider acceptance is still subject
to mailbox/tenant policy; Foundation does not infer quota changes or delivery.

Local size rejection is `MailSubmissionException` with
`Failure = MailFailure.MessageTooLarge` and `SizeViolation`: limit kind, maximum
bytes and observed minimum bytes. Counting can stop at the first excess, so the
last value is a lower bound, not necessarily the entire message length. No body,
credentials, addresses or provider response are included. Equality is accepted;
zero/negative configured limits fail validation. Neither transport automatically
splits, truncates, retries, changes providers or sends an alternate message.

Foundation supplies sending tools. Consumer applications own campaigns, lists,
consent, unsubscribe links/text, recipient eligibility, queue persistence, pacing,
provider throughput quotas and retry/reconciliation. No queue or pacing service
is added. The existing explicitly invoked `TemplateBatchComposer` remains a
composition helper for consumers that choose it; sending never invokes it.

Provider references: [Graph request size limits](https://learn.microsoft.com/en-us/graph/use-the-api)
and [Graph MIME submission](https://learn.microsoft.com/en-us/graph/outlook-send-mime-message).

## Inline images

Available since **0.22.0**. `OutgoingMail.InlineImages` is an init-only
`ImmutableArray<MailInlineImage>` that defaults to empty. Existing constructors,
deconstruction and the redacted `ToString` are unchanged, and mail without images
keeps its previous MIME structure. `MailInlineImage` carries a Content-ID, a media
type, the content bytes and an optional `FileName`; its `ToString` is redacted too.

```csharp
var mail = new OutgoingMail(
    messageId,
    "noreply@example.com",
    [recipient],
    subject,
    text,
    "<img src=\"cid:logo\" alt=\"Example\">")
{
    InlineImages = [new("logo", "image/png", logoBytes) { FileName = "logo.png" }],
};
```

`MailMessageComposer.Create` validates every image before any token request or
network call and throws `ArgumentException` when a rule fails:

- inline images require `HtmlBody`; the HTML must contain `cid:<Content-ID>` for
  every image. The `cid:` scheme matches in any case, the ID itself exactly, and
  not as part of a longer ID. An unreferenced image is rejected, because some
  clients show it as an attachment;
- the Content-ID uses ASCII letters, digits, `.`, `-`, `_` and at most one `@`, is
  at most 128 characters, does not contain `..`, does not start or end with `.` or
  `@` and has no `.` next to `@`. It is unique within the message ignoring case.
  Write it without angle brackets; the composer adds them;
- `MediaType` is exactly `image/png`, `image/jpeg` or `image/gif`, and the
  content must start with the matching PNG, JPEG or GIF signature;
- a message carries at most 10 images, each at most 1 MiB and together at most
  4 MiB of raw content. That is the composer bound; the transport limit below
  can be lower. `FileName` is optional, at most 100 characters of ASCII
  letters, digits, `.`, `-` and `_`, and does not start with `.`.

With both bodies the structure is `multipart/alternative` containing the text part
and a `multipart/related` part whose root is the HTML, followed by one base64 part
per image with `Content-Disposition: inline`. SMTP, connected SMTP, connected Graph
and the app-only Graph sender all compose through the same method.

The images count toward the MIME byte policy above: base64 with CRLF line breaks
adds about 37%, and the Graph request base64-encodes the whole MIME again, so raw
image bytes grow about 1.8 times against the 4,000,000-byte Graph request bound.
A message over a MIME or request limit fails with `MessageTooLarge` before a
token is requested. What fits in practice:

| Transport | Bound that applies | Raw inline images |
| --- | --- | --- |
| SMTP and connected SMTP | `MaximumMimeBytes`, 10 MiB by default | the full 4 MiB |
| Gmail system sender | `Gmail.MaximumMimeBytes`, 10 MiB by default | the full 4 MiB |
| Graph, connected or app-only | 4,000,000-byte request | about 2.1 MiB (2,190,000 bytes), less the bodies and headers |

The Graph figure is `4,000,000 / (4/3 * 78/76 * 4/3)`. Keep Graph mails with
images well under 2 MiB, or link larger images instead of embedding them.

`MailInlineImage.Content` is an `ImmutableArray<byte>`, which System.Text.Json
serializes as an array of numbers, and an explicit `null` for `InlineImages`
produces a default array that fails the send. An outbox that persists
`OutgoingMail` should store image bytes as base64 or as references to stored
assets, and rebuild the images before sending.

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
for already authorized system-mail callers. The
[app-only Microsoft Graph sender](/dotnet-foundation/0.26.0/en/connected-mail#app-only-microsoft-graph-sender) can replace it.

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

## App-only Microsoft Graph sender

Available since **0.22.0**. `AddFoundationGraphSystemMail` registers a Graph
`IMailTransport` for host-owned system mail, such as transactional messages, as an
alternative to SMTP from `AddFabricatorsMail`. Register one of the two: each
call throws `InvalidOperationException` when an `IMailTransport` is already
registered, in either order. Foundation does not switch transports from
configuration: the host chooses the registration in code, typically from its own
setting, and loads the certificate itself.

The sender is bound to one mailbox, `MailboxId`, and calls
`/users/{MailboxId}/sendMail`. `From` must parse to an address listed in
`AllowedSenders`, compared on the full address ignoring case; otherwise the send
fails with `AccessDenied` before a token request or any HTTP call. The display name
and Reply-To are not checked. List only the mailbox's own primary address or its
aliases: any other address depends on SendAs rights in Exchange and is rejected
there. It uses the same MIME composition, size checks, redirect and cookie policy,
request-id correlation and status classification as `GraphMailTransport`.
Sovereign clouds are not supported.

### Authorization modes

The sender requests an app-only token for `https://graph.microsoft.com/.default`
and does not inspect which grant authorizes it, so the tenant can use either mode.
The [transactional mail guide](/dotnet-foundation/0.26.0/en/transactional-mail#choose-an-authorization-mode)
has the step-by-step setup and the move from Mode B to Mode A.

| | Mode A, restricted (recommended) | Mode B, tenant-wide |
| --- | --- | --- |
| Grant | Exchange RBAC for Applications role `Application Mail.Send` over a management scope or administrative unit | Microsoft Graph `Mail.Send` application permission with admin consent in Entra |
| Scope | Mailboxes in the scope | Every mailbox in the tenant; only Foundation's `MailboxId` and `AllowedSenders` limit the sender |
| Setup effort | Entra app plus Exchange Online PowerShell | Entra admin center only |
| Blast radius if the certificate leaks | The scoped mailbox | Any mailbox in the tenant |
| Propagation time | 30 minutes to 2 hours of Exchange caching | Not documented by Microsoft |

Do not combine them: Entra and RBAC for Applications permissions add up, so an
Entra `Mail.Send` grant removes the scoping of Mode A. Mode B suits a tenant
dedicated to the application's mail or a quick start that later moves to Mode A.
The legacy Application Access Policy can still restrict Mode B.

### Entra app registration

1. Register a single-tenant application in Microsoft Entra ID and note its
   application (client) ID and the directory (tenant) ID.
2. Mode A: the role assignment below grants `Mail.Send` for the scoped mailbox,
   so do not add the Microsoft Graph `Mail.Send` application permission in Entra,
   and remove it if it was granted: an Entra grant is tenant-wide and adds to the
   scoped role. Mode B: add `Mail.Send` as an application permission and grant
   admin consent; optionally restrict it with the legacy Application Access
   Policy.
3. Add a certificate credential (preferred) or a client secret.

### Restrict the app to one mailbox

This is Mode A, the recommended route: Exchange RBAC for Applications. In Exchange Online
PowerShell, use the object ID of the enterprise application (service principal),
not of the app registration:

```powershell
Connect-ExchangeOnline
New-ServicePrincipal -AppId <client-id> -ObjectId <service-principal-object-id> -DisplayName "Example system mail"
New-ManagementScope -Name "Example noreply" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'noreply@example.com'"
New-ManagementRoleAssignment -App <client-id> -Role "Application Mail.Send" -CustomResourceScope "Example noreply"
Test-ServicePrincipalAuthorization -Identity <client-id> -Resource noreply@example.com
```

The legacy route restricts a Mode B grant with an Application Access Policy over a
mail-enabled security group that contains only the mailbox:

```powershell
New-ApplicationAccessPolicy -AppId <client-id> -PolicyScopeGroupId noreply-senders@example.com -AccessRight RestrictAccess -Description "Example system mail"
Test-ApplicationAccessPolicy -AppId <client-id> -Identity noreply@example.com
```

RBAC for Applications changes take between 30 minutes and 2 hours to take effect
because Exchange caches them; `Test-ServicePrincipalAuthorization` bypasses that
cache, so it can report access before sending works. Foundation does not call these
cmdlets or verify the tenant configuration.

### Certificate credential

The token source sends a signed JWT client assertion to
`https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` with the scope
`https://graph.microsoft.com/.default`. The header carries `alg` (`PS256` by
default, `RS256` through `AssertionAlgorithm`), `typ` and `x5t#S256`, the base64url
SHA-256 thumbprint of the certificate. Microsoft documents `x5t#S256` with PS256;
RS256 is offered for compatibility and has not been verified against a live
tenant by Foundation. The claims are `aud` set to the token
endpoint, `iss` and `sub` set to the client ID, a random `jti`, `nbf`, `iat` and
an `exp` five minutes later.

Use an RSA certificate of at least 2048 bits. Upload only the public part (`.cer`)
to the app registration and load the private key in the host from a protected
store, for example `X509CertificateLoader.LoadPkcs12FromFile`. The token source
keeps the certificate object it was configured with, so it must stay undisposed
for the life of the service provider, and rotating it requires a restart. A
key that cannot sign with the configured padding fails options validation at
startup; a key disposed later fails with `InvalidConfiguration` before any request.
`ClientSecret` is the alternative credential; exactly one of the two must be set.

### Configuration

```csharp
X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12FromFile(
    certificatePath,
    certificatePassword);
builder.Services.AddFoundationGraphSystemMail(options =>
{
    options.MailboxId = "noreply@example.com";
    options.AllowedSenders.Add("noreply@example.com");
    options.Application.TenantId = "example.com";
    options.Application.ClientId = "<client-id>";
    options.Application.ClientCertificate = certificate;
});
```

`TenantId` is the directory GUID or a verified domain name; `common`,
`organizations` and `consumers` are rejected. The authority is fixed to
`https://login.microsoftonline.com/` and `options.Graph` is the same
`GraphMailOptions` profile as connected Graph, fixed to
`https://graph.microsoft.com/v1.0/`. Both accept a numeric HTTP loopback address
only with their own `AllowUnencryptedLoopback` for controlled fixtures. Options
are validated on start.

### Token cache and outcomes

`GraphApplicationTokenSource` is a singleton (an existing registration is kept).
It caches the token and starts a refresh `RefreshBeforeExpiry` (default five
minutes, at most half the lifetime) before expiry. While the cached token has more
than one minute left, callers keep receiving it and the refresh runs in the
background; if that refresh fails, the unexpired token remains in use. Concurrent
callers share one in-flight token request and its result, success or failure, and
cancelling a caller stops only its own wait. A `Throttled` or `Unavailable` failure
with Retry-After blocks token requests until that time, capped at 10 minutes;
callers then get a new exception with the remaining delay and no request is sent.
When Graph answers 401, the system sender drops the token it used so the next send
requests a new one.
Secrets, assertions and tokens never appear in exceptions or `ToString`, and the
package does not log. Token failures happen before any mail is submitted:

| Token endpoint result | `MailFailure` |
| --- | --- |
| `invalid_client` | `AuthenticationRequired` |
| `unauthorized_client`, `invalid_scope` and other 4xx | `InvalidConfiguration` |
| 429 | `Throttled`, with `RetryAfter` |
| 408, 5xx, network failure or timeout | `Unavailable`, with `RetryAfter` when sent |

The OAuth `error` value is kept in `ProviderErrorCode`; `error_description` is
discarded. Graph `sendMail` results map as follows:

| Graph result | `MailFailure` |
| --- | --- |
| 202 | accepted, `MailSubmission` |
| 401 | `AuthenticationRequired` |
| 403 | `AccessDenied` |
| 413 | `MessageTooLarge` |
| 429 | `Throttled`, with `RetryAfter` |
| other 4xx except 408 | `Rejected` |
| 503 | `Unavailable`, with `RetryAfter` |
| name resolution or TLS handshake failure | `Unavailable` |
| 408, 504, other 5xx, connection failure or timeout | `UnknownOutcome`, with `RetryAfter` when sent |

A 504 is a gateway timeout: Graph may already have accepted the message, so it stays
`UnknownOutcome` rather than transient, unlike 429 and 503. A 503 and failures that
occur before a connection exists mean nothing was submitted.

For 4xx responses, `ProviderErrorCode` carries the Graph `error.code` read from at
most 16 KiB of JSON, kept only when it is 1 to 64 ASCII letters, digits, `.`, `-`
or `_`. The rest of the body is never returned. Connected Graph submissions fill
the same property. `UnknownOutcome` may still have been delivered, so reconcile
before retrying it; nothing is retried automatically.

## Endpoint, TLS and error behavior

GraphMailOptions defaults to `https://graph.microsoft.com/v1.0/`, with a bounded
10-second timeout. Arbitrary remote origins, URI credentials/query/fragment and
other paths are rejected. Only an explicit numeric HTTP loopback override supports
controlled fixtures. National-cloud endpoints are not implemented by this profile.
Redirects are disabled. Errors never include provider bodies, bearer values or raw
SMTP replies. Standard TLS certificate validation is the default.

Required STARTTLS and implicit TLS do not downgrade automatically. Cleartext to a
named relay requires the explicit UnencryptedTrustedRelay policy; credentials
over cleartext require their own explicit opt-in. Numeric loopback has a separate
test mode. Per-connection certificate relaxation is available as documented above;
it does not disable validation globally. See [host compatibility](/dotnet-foundation/0.26.0/en/host-compatibility).

Both adapters return MailSubmission only after SMTP acceptance or Graph HTTP 202.
The logical MessageId is not a delivery receipt, provider object ID or deduplication
key. Graph's optional ProviderRequestId is request correlation only.

Connected transports classify failure as Unavailable, InvalidConfiguration,
AuthenticationRequired, AccessDenied, Throttled, Rejected or UnknownOutcome.
Version 0.17.0 adds the explicit `MessageTooLarge` outcome described above.
Graph 401/403/429 preserve authentication/authorization/throttling distinctions;
ordinary 4xx rejection is explicit, while 408, 504, other 5xx and connection failure
after entering submission remain conservatively uncertain. Since 0.22.0, Graph 503,
name resolution and TLS handshake failures are `Unavailable`. Retry-After supports delta/date forms,
bounded to 0–24 hours. No status causes an automatic retry or reauthentication replay.
SMTP command rejection has a known negative outcome; a dropped response after DATA
is UnknownOutcome. Cancellation after external submission starts also cannot prove
that no message was sent. Preserve that outcome with a non-cancelled cleanup workflow.

Rechecking grants cannot atomically cancel already in-flight SMTP/Graph processing.
SMTP/Graph cannot join the product DB transaction or promise exactly-once delivery.
Since 0.24.0 the Foundation outbox persists intents, retries known failures, keeps
unknown outcomes unknown unless the host opts into a resend, and logs every attempt;
see [the outbox](/dotnet-foundation/0.26.0/en/background-work#persist-before-delivery). Products still own
audit, reconciliation and disclosure of ambiguous outcomes. No network call is
performed merely by service registration.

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
