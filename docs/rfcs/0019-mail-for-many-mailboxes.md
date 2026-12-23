# RFC 0019: Mail for many mailboxes

- Status: Implemented
- Target version: 0.39.0
- Created: 2026-12-22
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/50
- Tracking issue: [#52](https://github.com/fabricatorsltd/tasselli-dotnet/issues/52)
- Supersedes: None
- Superseded by: None

## Summary

Three additions for a host that sends mail for many customers:

1. a ready source of app-only Microsoft Graph tokens for each connection;
2. a check of a Graph connection that sends nothing and says what it checked;
3. an extra value, the *variant*, that a host gives when it renders a mail
   template. Tasselli passes it to the host's own texts and puts it in the cache
   key. What it stands for is up to the host.

All three are opt-in. None changes a table. The first two concern applications
that send with their own identity. A mailbox that a person connects by signing in
and giving consent is out of scope.

## Motivation

A business application often lets each customer connect a Microsoft 365
mailbox. The connected transport of Tasselli can send from it
today, but the host has to write the rest:

- **Tokens.** `GraphMailTransport` asks `IMailAccessTokenSource` for a token, and
  Tasselli ships no implementation. `GraphApplicationTokenSource` obtains and
  renews one, for a single tenant and application fixed in its options. Each
  host writes the same cache, with the same risks: a token of one tenant's
  connection used for another, or one that survives a disconnected mailbox.
- **Check.** `IMailConnectionVerifier` exists for SMTP only. For Graph, the only
  way to test a connection is to send a mail.
- **Texts.** A host may want different words for the same mail, by brand, sales
  channel, kind of customer or anything else. It can implement
  `IMailTemplateStore`, but the store only receives the app, the key and the
  locales, so it cannot know which words are meant.

## Guide-level explanation

### Tokens

```csharp
builder.Services.AddTasselliGraphConnectionTokens<MailboxCredentials>();

public sealed class MailboxCredentials(ICredentialVault vault) : IGraphConnectionCredentials
{
    public async Task<GraphApplicationCredential?> OpenAsync(MailConnection connection, CancellationToken ct)
    {
        var stored = await vault.FindAsync(connection.DatabaseIndex, connection.Id, connection.Revision, ct);
        return stored is null ? null : GraphApplicationCredential.FromCertificate(
            stored.DirectoryId, stored.ClientId, stored.LoadCertificate());
    }
}
```

The host says which application a connection uses. That can be one application
per customer or one application that many customers approved. Tasselli requests
the token, keeps it in memory and renews it.

With one shared application, the directory id must come from an administrator's
sign-in that the host validated, and never from text a customer typed. See
Security considerations.

### Check

```csharp
builder.Services.AddTasselliGraphConnectionVerifier();

MailConnectionVerification result = await verifier.VerifyAsync(connectionId, databaseIndex, ct);
if (result.Scope == MailVerificationScope.Credentials)
{
    // Microsoft accepted the application. Whether it may send from this mailbox is not known yet.
}
```

An application that may only send has no way to ask Graph about the mailbox
without sending. The result says so, and a host must not show the mailbox as
ready because of it.

### Variant

```csharp
builder.Services.AddTasselliMailTemplateVariants<OwnTexts>();

LocalizedMail mail = await templates.RenderAsync(
    "app", "invoice", "it", data, new MailTemplateVariant("3:blue:12"), ct);
```

`OwnTexts` is the host's code and reads the host's table. When it has no text for
the value, the common template is used. Here the host chose to put the tenant
database, a brand and the version of that brand's texts in the value. Tasselli
does not read any of it.

## Reference-level explanation

### Tokens per connection

```csharp
namespace Tasselli.Mailing.MicrosoftGraph;

public interface IGraphConnectionCredentials
{
    /// <summary>Null when the connection has no usable credential. Tasselli disposes the result.</summary>
    Task<GraphApplicationCredential?> OpenAsync(MailConnection connection, CancellationToken cancellationToken);
}

public sealed class GraphApplicationCredential : IDisposable
{
    public static GraphApplicationCredential FromCertificate(
        string tenantId, string clientId, X509Certificate2 certificate,
        GraphClientAssertionAlgorithm algorithm = GraphClientAssertionAlgorithm.Ps256);
    public static GraphApplicationCredential FromSecret(string tenantId, string clientId, string secret);
}
```

- **Which connections.** The new source answers for the provider and audience
  `MicrosoftGraph` with `MailAuthentication.ApplicationOAuth`. Every other
  request goes to the source the host registered before, resolved in the caller's
  scope with its own lifetime. Without one, it fails with
  `AuthenticationRequired`, as SMTP OAuth does today.
- **Registration.** The source is scoped, as the Graph transport expects, in
  front of a singleton cache. The host's own source must be registered first. A
  start check fails when another `IMailAccessTokenSource` replaced this one.
- **Key.** The cache key is the database index, the connection id and the
  connection revision. The host must raise the revision when the credential, the
  directory or the application changes, and never lower it.
- **New revision.** The first request with a higher revision drops the entry of
  the lower one. A lower revision than the one held fails with
  `InvalidConfiguration` and sends no request: the snapshot is out of date.
- **Disabled connection.** The transport already asks the authority before the
  token and again before it sends. `GraphConnectionTokenCache` adds
  `Forget(databaseIndex, connectionId)`, for a host that wants the token out of
  memory at once. On other nodes it leaves with its expiry.
- **Late results.** A token request that `Forget` or a higher revision overtook
  never stores its token. Its waiters fail with `Unavailable`, so the outbox
  tries again with a current snapshot.
- **Refused token.** When Graph answers 401, the transport drops that exact
  token, as the system sender does. This is an internal contract between the two;
  a source written by a host does not change.
- **One request at a time.** Calls for the same key share one token request. It
  runs in a service scope of its own, because it must outlive the caller that
  started it. The host's port must therefore use `connection.DatabaseIndex` and
  never the current user or tenant.
- **One deadline**, 10 seconds by default, covers the host's port and the token
  request together.
- **Bounds.** At most 1,000 connections by default, from 1 to 100,000. The least
  recently used entry leaves first, never one with a request in progress. When
  every entry has one, a new key fails with `Throttled`.
- **Certificates.** `FromCertificate` only takes ownership of the certificate. It
  is disposed after the token request, also when validation fails or the port
  answers after the deadline. The host passes a new instance each time, never
  one it shares.
- **Validation** runs in Tasselli after `OpenAsync` returned, never in the
  factories, so an invalid credential is not mistaken for an error of the port.
  It is the one of `GraphApplicationTokenOptions`: a directory id or
  a verified domain, never `common`; an RSA key of at least 2048 bits. The
  authority host and the loopback switch for tests are host options, not part of
  the credential, so stored data cannot send a client assertion elsewhere.
- **Failures.** All of them are `MailSubmissionException`, because the outbox
  reads any other error at this point as a mail that may have left. That holds
  for a wait that is cancelled as well: the mail was not sent, so it becomes
  `Unavailable`. Whatever the port throws is replaced, so it can never report an
  unknown outcome.

| Cause | Failure |
| --- | --- |
| The port throws or the deadline passes | `Unavailable` |
| No credential, or Entra ID refuses it | `AuthenticationRequired` |
| An invalid credential, certificate, directory or application | `InvalidConfiguration` |
| Entra ID asks to wait | `Throttled`, for that connection only |

`GraphConnectionTokenOptions` holds the authority host, the limit, the deadline,
the renewal margin and the loopback switch.

Two connections with the same application and directory get a token each. The
tokens are equal in rights, but sharing them would tie the life of one connection
to the other.

### Check of a Graph connection

```csharp
public enum MailVerificationScope { Unspecified, Credentials }

public sealed record MailConnectionVerification(...)
{
    public MailVerificationScope Scope { get; init; }
}
```

`AddTasselliGraphConnectionVerifier()` is a call of its own, because two
verifiers for one provider make every check fail, SMTP included. A start check
resolves the verifiers in a scope and fails when more than one answers for
`MicrosoftGraph`, whatever the registration order. It also fails without
`AddTasselliGraphConnectionTokens`, which the verifier needs. The verifier checks the
connection with the authority, as the SMTP one does, then requests a new token
without using the cache. After a success it drops the token cached on that node,
so a permission granted meanwhile applies to the next send there. Requests in
progress are not affected.

| Result | Meaning |
| --- | --- |
| Success, always with `Credentials` | Entra ID issued a Graph token to the application |
| `AuthenticationRequired` | The certificate or secret is missing or was refused |
| `InvalidConfiguration` | Unknown directory or application, an invalid credential, or a connection that is not app-only |
| `AccessDenied` | The connection has no `VerifyConnection` capability |
| `Throttled`, `Unavailable` | Nothing is known: try again later. `Unavailable` also covers an unknown connection, as today |

- **What it cannot say.** Exchange Online can limit an application to some
  mailboxes, and that rule is not in the token. The verifier does not read the
  token's claims: Microsoft treats an access token as opaque for the client, and
  an absent permission there does not prove a refusal. A refusal by the mailbox
  therefore appears at the first real send.
- **How to close the gap.** The host sends a test mail that the person asked
  for. An administrator can also run `Test-ServicePrincipalAuthorization`, with
  two limits the guide states: it tests only the grants made in Exchange, and it
  can answer yes before sending works.
- **SMTP.** The SMTP verifier answers `Credentials` when it authenticated, and
  `Unspecified` for an anonymous connection. The login may belong to a relay, so
  it proves nothing about the mailbox.
- `Unspecified` is the default, so a verifier written by a host keeps compiling
  and claims nothing.

### Template variant

```csharp
public sealed record MailTemplateVariant
{
    public MailTemplateVariant(string value); // 1 to 128 printable ASCII characters
    public string Value { get; }
}

public interface IMailTemplateVariants
{
    /// <summary>The texts this value has among the given locales; empty when it has none.</summary>
    Task<IReadOnlyList<MailTemplate>> ReadAsync(
        string appId, string key, IReadOnlyList<string> locales,
        MailTemplateVariant variant, CancellationToken cancellationToken);
}
```

- **Tasselli never interprets the value.** It has no table, screen, permission
  or list for variants. The host stores the texts, decides who may edit them and
  handles conflicts between edits.
- **Cache.** With an `ICacheService`, the answer of `ReadAsync`, an empty one
  included, is kept under a hash of the variant, app, key and locales, each with
  its length. `MailTemplateVariantOptions` has its own `Cache` switch and
  `CacheDuration`, one hour by default, whatever store holds the common
  templates. A cache that fails or is slow costs a call of the port. Reading and
  writing are separate calls, so a cache that serves old entries after an error
  cannot hide an error of the port.
- **The value decides what is shared and what is fresh.** Two renders with the
  same value may get the same texts. The host must therefore put in it whatever
  tells its texts apart, the tenant database included when it has several. A host
  that also adds a version sees an edit on the next render; without one, an edit
  can take as long as `CacheDuration`. The guide shows both.
- **Order.** For each locale of the fallback chain, first the variant, then the
  common template. A person who reads Italian gets the common Italian text
  before the variant's English one.
- **Layouts** follow the same order with the same variant, so a variant can have
  its own frame around a common text.
- **Checks.** A returned text must have the app and key asked for, one of the
  locales, valid content and a revision of 1 to 64 characters. Anything else
  fails the render and is not kept.
- **Failures.** An error of the host's code fails the render, and so does a
  variant without a registered `IMailTemplateVariants`. Falling back to the
  common text would send the wrong words without a sign. In the outbox, only
  database, timeout and I/O errors are tried again, as for any render; the guide
  says so.
- **Overloads.** `ResolveAsync`, both `RenderAsync` and `ApplyLayoutAsync` get
  one with the variant and a required cancellation token, so no existing call
  becomes ambiguous. Existing signatures and constructors stay, and a call
  without a variant never reaches the host's port.

**The outbox.** An item already carries `Context`, a value of the host that
Tasselli stores and does not read. The default renderer asks an optional port
for the variant:

```csharp
public interface IMailOutboxVariantResolver
{
    MailTemplateVariant? Resolve(MailOutboxEntry entry);
}
```

Without the port, mail renders as today. The entry has the `DatabaseIndex`, which
belongs in the value on a host with several databases. The same entry must give
the same variant on every node. Previews render through the same path after the
send, so they show the same words unless the text was edited in between.

### Compatibility

- Every new member is an addition. No table, migration or default changes.
- `IMailTemplateStore` and the stored templates stay as they are, revisions
  included.
- A host with its own `IMailAccessTokenSource` keeps it. After it opts in to the
  new source, app-only Graph connections no longer reach its own.

### Test plan

- Tokens: two databases with the same connection id, a new revision and `Forget`
  during a request, a 401 from Graph, parallel sends, eviction at the limit, a
  cancelled first caller, a port that throws or hangs, a credential disposed
  after success and failure, a host source before and after the registration.
- Outbox: every failure of the table leaves the item retryable or failed, never
  with an unknown outcome.
- Check: every row of its table against a loopback token endpoint, no call to
  Graph in any case, and a second Graph verifier registered before and after.
- Variant: order across locales, layout from the variant with a common text and
  the reverse, two databases with different values and equal revisions, a new
  version in the value after an edit, an error of the host's code, a missing
  port, the outbox and its previews with and without the resolver.
- By hand, on a real Microsoft 365 tenant, with an application that an
  administrator allowed on two named mailboxes in Exchange. Done on 2026-12-22 with the token source of 0.37.0:

| Step | Result |
| --- | --- |
| Token for the application | Issued, and it carries no `roles` claim |
| Unknown directory, by id or by domain | 400 `invalid_request`: `InvalidConfiguration` |
| Unknown application | 400 `unauthorized_client`: `InvalidConfiguration` |
| Certificate that is not registered | 401 `invalid_client`: `AuthenticationRequired` |
| Send from the allowed mailbox | Accepted |
| Send from another mailbox of the tenant | 403 `ErrorAccessDenied`: `AccessDenied` |

Entra ID issued a token for both sends, and nothing before the send told the two
mailboxes apart. This confirms what the check may claim. The test covers an
application that belongs to the tenant itself. It says nothing about an
application that several tenants approve, nor about a person who signs in and
consents to sending from their own mailbox, which this RFC does not cover.

### Delivery plan

1. Tokens per connection.
2. The check, which uses the token request of part 1.
3. The variant, independent of the other two.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Token of another tenant | Two databases hold the same connection id | The database index is part of the key, and the transport compares it with the token |
| Directory of someone else | With one shared application, a customer enters the directory id and mailbox of another customer that approved it. Entra ID issues a valid token | The host binds the directory to the customer through a validated sign-in of an administrator of that directory. The `tenant` value of the consent redirect passes through the browser and proves nothing alone. Tasselli cannot see the difference, and a successful check proves no ownership |
| Use after disconnect | A mailbox is disabled while its token is valid | The authority is asked before the token and again before the send; a new revision never uses the old token |
| Stolen credential | Memory or log of the host | Credentials live for one request and never appear in `ToString`, logs or errors |
| Credential sent elsewhere | A customer enters a crafted directory name | The name is validated and the host is fixed |
| False readiness | An operator trusts the check and mail is refused later | The result names what was checked |
| Text of someone else | Two tenants use the same value and share a cache | The value is part of a hashed key, and the contract requires it to tell the host's tenants apart |
| Template injection | A customer edits a template | Unchanged: templates are reviewed input. A host that lets customers edit them must apply the limits of the template guide |

- **Failure mode.** Without a credential, or with a full cache, the mail is not
  sent and the outbox applies its retry rules.
- **What it does not protect.** An application allowed to send for the whole
  directory can send from every mailbox in it. A limit set in Exchange works only
  when the application has no `Mail.Send` grant for the whole directory in Entra
  ID, because the two add up. The older application access policies are the
  exception.

## Drawbacks

- A cache of tokens for many connections is more code to keep correct.
- A check that cannot confirm the mailbox may disappoint. A stronger answer
  would need wider permissions.
- A host that forgets its tenant in the value mixes texts. The name of the type,
  the guide and its example all say so, but no check can.

## Rationale and alternatives

- **A column in the table of Tasselli**, such as a company id. It would fix one
  idea of why texts differ and add to the key of the table for every host.
  Ownership, editing and permissions belong to the product.
- **Only a cache key, without a port.** The common templates are cached by a hash
  of their content, so they cannot mix today. What is missing is a way for the
  value to reach the host's code.
- **A port that lists revisions first**, so that an edit always applies at once.
  It is a second call on every render, and a version in the value does the same.
- **A probe that sends an invalid mail** and reads the error. Microsoft does not
  document which check comes first, so the answer could change without notice.
- **`Mail.ReadBasic` for the check.** It would show that the application can read
  the mailbox, not that it may send from it, and it is a permission to read that
  the application does not need.
- **MSAL.** It covers the token request, but not the revision, the limit or the
  database index, and Tasselli already has the request.

If nothing changes, each host writes the token cache again.

## Prior art

- [MSAL.NET token cache guidance](https://learn.microsoft.com/entra/msal/dotnet/how-to/token-cache-serialization)
  asks multi-tenant services to separate and bound their caches.
- [Application RBAC in Exchange Online](https://learn.microsoft.com/exchange/permissions-exo/application-rbac)
  describes the limit by mailbox and the command that tests it.
- `VaryByCustom` in ASP.NET output caching is the same idea as the variant: a
  value of the application that becomes part of the key.

## Unresolved questions

Accepted on 2026-12-22 with the recommendation of each question below. An entry
with a token of 2,000 characters takes about 12 KB, so the default limit of
question 2 stays. The test of question 3 is still to do, and the guide says so.

1. **Order of variant and locale.** Recommended: the reader's language first, as
   above.
2. **Default limit of 1,000 connections.** Recommended: confirm it with a
   measurement of the memory per entry.
3. **Shared application.** Recommended: repeat the manual test with one
   application that two tenants approved, before the guide describes that case.

## Future possibilities

- Delegated mailboxes with consent, renewal and disconnect, in an RFC of its own.
- Gmail as a connected mailbox, with the same source of tokens.
- Readers for Graph and IMAP. A check of a mailbox that can be read could say more
  than `Credentials`.
- Layout images that depend on the variant.
