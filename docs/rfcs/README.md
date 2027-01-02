# Tasselli RFCs

An RFC (request for comments) is a design document for a change that affects
people who build on Tasselli. It is written and reviewed before the code, so
the design can change while that is still cheap.

## When you need an RFC

Write an RFC before you implement any of these:

- new public API surface: types, members, options, endpoints or packages;
- wire or protocol changes: HTTP routes, headers, cookies, status codes,
  error codes, `/state` members or anything the Kit reads;
- security model changes: authentication, assurance, sessions, tenancy,
  secrets, audit or detection;
- breaking changes of any kind.

Bug fixes, documentation, tests, internal refactors and new guides for
existing behavior do not need one. If you are unsure, ask in
[Q&A](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/categories/q-a).

## How a change goes through

1. **Idea.** Open a discussion in the
   [Ideas](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/categories/ideas)
   category. Describe the problem, the use case, the rough idea and its
   security impact. The direction is decided there, before anyone writes an
   RFC.
2. **RFC.** If the maintainers accept the direction, open a pull request that
   adds `docs/rfcs/NNNN-short-slug.md`, copied from the
   [template](0000-template.md), and a row in the index below. Link the
   discussion in the header. Line-by-line review happens on the pull request;
   change the file as the design changes, instead of answering only in the
   thread. The pull request title follows the commit format, for example
   `docs: propose rfc 0003 session binding`.
3. **Acceptance.** A maintainer who accepts the RFC sets `Status: Accepted` in
   the file and in the index below, either in the RFC pull request before it
   merges or in a later acceptance pull request. An RFC merged without that
   change stays Proposed.
4. **Implementation.** A tracking issue is opened for the work and linked from
   the RFC header.

Ideas the maintainers decline stay as closed discussions, with no RFC file.
Maintainers may open an RFC pull request directly, but still link a discussion
or an issue that records why. The header's Discussion field holds that link,
or "None (moved from docs/engineering)" for an RFC that predates this
process.

Sections may be incomplete while an RFC is Proposed; every one must be filled
in before it is accepted. Security considerations is mandatory: describe the
threats the change introduces or removes and how each one is handled. If
another section does not apply, write "None" and say why.

## Statuses

| Status | Meaning |
| --- | --- |
| Proposed | Under review, not yet accepted: the RFC pull request is open, or the RFC merged without being accepted. The design may still change. |
| Accepted | A maintainer accepted the design. Implementation can start. |
| Implemented | The change shipped. The header names the release. |
| Withdrawn | The author or the maintainers dropped the RFC. The file stays. |
| Superseded | A newer RFC replaces this one; the header links it. The file stays. |

An RFC file is never deleted. A newer RFC that replaces one names it under
"Supersedes", and the older one names the newer under "Superseded by".

## Numbering

RFCs are numbered with four digits in the order they are proposed, starting
at 0001. The file name is the number and a short slug, for example
`0003-session-binding.md`. Number 0000 is the [template](0000-template.md).

## From accepted to implemented

Implementation pull requests link the RFC and its tracking issue. Each
`CHANGELOG.md` entry for the change names the RFC, for example "(RFC 0002)".
When the last part ships, the same pull request sets the status to
Implemented and the target version to the release that shipped it. If the
implementation had to differ from the RFC, update the RFC in that pull request
and say what changed.

## Index

RFCs 0001 and 0002 moved here from `docs/engineering`. A moved RFC stays
Proposed until a change accepts it.

| RFC | Title | Status | Target version |
| --- | --- | --- | --- |
| [0001](0001-action-confirmation.md) | Confirm an action and reauthenticate its user | Implemented | 0.34.0 |
| [0002](0002-conditional-access.md) | Conditional access with network zones | Implemented | 0.34.0 |
| [0003](0003-document-presence.md) | Document presence | Implemented | 0.35.0 |
| [0004](0004-mail-attachments-tenant-outbox.md) | Mail attachments and a tenant outbox dispatcher | Implemented | 0.35.0 |
| [0005](0005-observability-options.md) | Observability options | Implemented | 0.35.0 |
| [0006](0006-device-key-factor.md) | Device key factor for native apps | Implemented | 0.35.0 |
| [0007](0007-search-and-usage-memory.md) | Search and usage memory | Implemented | 0.37.0 |
| [0008](0008-app-attested-passkeys.md) | App-attested passkeys | Proposed | Not scheduled |
| [0009](0009-provider-tokens.md) | Provider token retention and revocation | Implemented | 0.36.0 |
| [0010](0010-fresh-factor-for-account-changes.md) | Fresh factor for password change and factor management | Implemented | 0.36.0 |
| [0011](0011-device-key-qr-approval.md) | QR approval with the device key | Implemented | 0.39.0 |
| [0012](0012-webhook-signing-and-guarded-http.md) | Webhook signing and a guarded outbound HTTP client | Implemented | 0.36.0 |
| [0013](0013-outbound-webhooks.md) | Outbound webhooks | Implemented | 0.37.0 |
| [0014](0014-inbound-webhook-verification.md) | Inbound webhook verification | Implemented | 0.37.0 |
| [0015](0015-webhook-delivery-control.md) | Webhook delivery control | Implemented | 0.38.0 |
| [0016](0016-argon2id-libsodium.md) | Argon2id through libsodium | Implemented | 0.38.0 |
| [0017](0017-tenant-isolation.md) | Tenant isolation | Implemented | 0.40.0 |
| [0018](0018-framework-free-kit-core.md) | A framework-free core for the Kit | Accepted | Not scheduled |
| [0019](0019-mail-for-many-mailboxes.md) | Mail for many mailboxes | Implemented | 0.39.0 |
| [0020](0020-reading-mailboxes.md) | Reading connected mailboxes | Implemented | 0.40.0 |
| [0021](0021-recovery-after-a-restore.md) | Recovery after a restore | Implemented | 0.40.0 |
| [0022](0022-mailboxes-connected-by-consent.md) | Mailboxes connected by consent | Implemented | 0.40.0 |
| [0023](0023-workflows.md) | Workflows drawn at run time | Implemented | 0.40.0 |
| [0024](0024-provider-connection-test.md) | Test the connection of a sign-in provider | Implemented | 0.40.0 |
| [0025](0025-signed-service-calls.md) | Signed calls between services | Implemented | 0.40.0 |
| [0026](0026-audit-status-webhook-groups-queued-traces.md) | Audit status, webhook groups and queued traces | Implemented | 0.40.0 |
| [0027](0027-look-at-a-registration.md) | Look at a registration before the sign-up | Implemented | 0.40.0 |
| [0028](0028-files-through-the-bff.md) | Files through the BFF | Implemented | 0.40.0 |
| [0029](0029-small-kit-additions.md) | Seven small Kit additions | Implemented | 0.40.0 |
| [0030](0030-mail-login-link-and-audit-additions.md) | Small additions to connected mail, the login link and audit verification | Implemented | 0.40.0 |
| [0031](0031-own-provider-callback.md) | An own return address for each sign-in provider | Implemented | 0.40.0 |
| [0032](0032-audit-verification-in-the-background.md) | Audit verification in the background | Implemented | 0.40.0 |
