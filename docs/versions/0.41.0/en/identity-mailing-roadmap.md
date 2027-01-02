# Identity providers and connected mailboxes

Available in this release. Tasselli supplies
[connected sending](/tasselli-dotnet/0.41.0/en/connected-mail) and [reading](/tasselli-dotnet/0.41.0/en/reading-mailboxes). The [OIDC bridge](/tasselli-dotnet/0.41.0/en/oidc-login) supports the flows described for the selected version; product admission
and other OAuth acquisition remain separate work; the consent of
a person's mailbox is [supplied](/tasselli-dotnet/0.41.0/en/connecting-mailboxes).
No real provider or mailbox configuration is performed.

## Current reusable implementation

Tasselli supplies Argon2id through Infrastructure, strong-authentication/MFA
ceremonies, opaque browser/native sessions, transactional EF mappings, MailKit
submission and Scriban rendering. Product hosts supply the identity directory,
trusted authority/principal resolution, migrations and real authorization policy.

The legacy mail port retains one configured SMTP transport. Connection-bound
SMTP/Graph dispatch, Cc/Bcc and reply/thread metadata are also supplied.
Readers for Microsoft 365 and IMAP open messages and their attachments, and the grants
of [mailboxes connected by consent](/tasselli-dotnet/0.41.0/en/connecting-mailboxes) can be stored and renewed.

## Tasselli responsibilities

| Area | Reusable extension | Product-owned boundary |
| --- | --- | --- |
| OIDC | ASP.NET Core bridge for Google and Apple, official Microsoft validation for explicit directories and multitenant aliases, and mandatory bounded intent/completion ports | User creation/linking, admitted tenants, primary-proof/MFA mapping, native handoff and allowed deployments |
| Password hashing | Argon2id password hashing supplied through Infrastructure; opt-in protected storage, enumeration-safe verification, attempt limits, import and a reset service ([passwords](/tasselli-dotnet/0.41.0/en/passwords)) | Login lookup, login and reset routes, reset mail delivery and account lifecycle |
| Mail connections | Provider-neutral references, capabilities, grant/token lifecycle and protected-store ports | Ownership, current authorization, credential persistence, consent and disconnect workflow |
| Sending | Connection-bound SMTP submission, separately selected Microsoft Graph and Gmail adapters, and a durable outbox with retry and a delivery log | Sender admission, system versus customer connection selection, observer actions on failed and unknown mail |
| Reading | Bounded folder/message/continuation/checkpoint contracts, with separately selected Microsoft Graph and IMAP readers | Durable ingestion, shared mail storage, app projections, leases, retention and privacy |

The current implementation supplies SMTP, Graph and Gmail sending and Graph and IMAP
reading. The job that imports the messages, their storage and the change notifications
of a provider remain the work of the product. New code reuses the existing MimeKit dependency
and .NET HTTP primitives; it introduces no Graph SDK or new OAuth library.

## Identity and mailbox authorization are separate

Signing in through Microsoft authenticates the product user. It does not grant
Graph Mail.Send or Mail.Read, select a mailbox, or authorize a background worker.
Use separate purpose-bound OAuth intents/grants for mailbox access. A product
session token must never be sent to Graph as a Graph access token. Logging out or
unlinking an identity and disconnecting a mailbox have different effects.

Provider profiles require controlled issuer, audience, signature, state, nonce,
callback and client binding. Google keys identity by stable subject, not email.
Apple requires a server-side signed client secret and specific form-post/first-login
handling. The maintained Apple code-flow profile uses form POST without PKCE.
Where the selected release supports native SDK exchange, it uses a separate server
challenge and explicit nonce convention.
Do not silently weaken a generic PKCE or nonce requirement.
Microsoft needs explicit account-type/tenant-aware issuer handling. Provider-specific
fixtures are not live-provider acceptance. Preserve signed proof versus descriptive
profile data, and never auto-link identities through a matching email address.

Service/shared versus user-owned connections and SMTP/Graph/IMAP are independent
dimensions. Distinguish delegated grants from organizational application access.
Products bind the external organization/mailbox to an authorized connection and
revalidate state/grants per operation. Do not turn a From address into permission
to send as any mailbox. Shared sending needs the applicable Exchange rights.
Exchange application RBAC scopes access, but unscoped Entra grants are additive.

Token and refresh storage needs purpose/connection binding, encryption, CAS/refresh
serialization and disconnect fencing. Products own the actual store and migrations.
No secret belongs in ToString, URLs, errors, traces or public DTOs. Client-supplied
IDs, folders or continuation URLs must not redirect credentials to arbitrary hosts.

## Sending and integrating incoming mail

Keep old constructors/ports compatible or introduce an explicitly versioned richer
request. Declare capability/bounds for recipients, reply/thread headers and attachments.
Separate local operation IDs, RFC Message-ID and provider object/request IDs.
Graph sendMail's HTTP 202 has no response body and establishes acceptance only.
Do not manufacture a delivery receipt or provider ID. Timeouts can have UnknownOutcome;
blind retries and Message-ID do not establish exactly-once delivery. A transport
cannot commit atomically with a product database transaction.

For incoming Graph data, request mailbox-scoped immutable IDs and track folder delta,
continuations, deletions/moves and expired state. Some delegated shared-mailbox grants
cannot create change subscriptions. Treat notifications as wakeups; reconciliation,
subscription renewal and durable checkpoints remain explicit. IMAP keys need folder,
UIDVALIDITY and UID, not Internet Message-ID alone. Reading must not silently change
remote read/move/delete state. Persist ingestion receipts before advancing checkpoints.

Inbound HTML/MIME and attachments remain untrusted bounded data. Do not execute them,
fetch remote images or render raw markup. Shared ingestion and separate authorized app
projections avoid independent apps moving or importing the same remote message blindly.

## Required evidence

- Existing SMTP/session/MFA consumers stay green through independent packaged tests.
- Loopback SMTP, Graph HTTP and token endpoints verify actual request/response handling,
  send acceptance, 401/403/429/5xx, Retry-After, missing permissions and ambiguous outcomes.
- OIDC fixtures exercise valid/invalid signatures, issuer/audience/nonce/state, replay,
  client binding, callback modes and assurance without real provider configuration.
- Products prove PostgreSQL identity/token uniqueness, audit/outbox rollback, concurrent
  refresh/disconnect, reset/link races and recoverable revocation with live admission checks.
- Reading implementations separately prove cursor/UID reset, replay, concurrent ingestion,
  missed notifications, untrusted continuations, malformed MIME and bounded attachments.

## Primary references checked 2026-11-15

- [Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect).
- [Apple authentication](https://developer.apple.com/documentation/signinwithapple/authenticating-users-with-sign-in-with-apple)
  and [discovery](https://appleid.apple.com/.well-known/openid-configuration).
- [Microsoft identity claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).
- [Graph sendMail](https://learn.microsoft.com/en-us/graph/api/user-sendmail?view=graph-rest-1.0)
  and [Exchange application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac).
- [Immutable IDs](https://learn.microsoft.com/en-us/graph/outlook-immutable-id),
  [delta](https://learn.microsoft.com/en-us/graph/delta-query-messages) and
  [shared notification constraints](https://learn.microsoft.com/en-us/graph/outlook-change-notifications-overview).
