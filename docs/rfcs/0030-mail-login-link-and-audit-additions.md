# RFC 0030: Small additions to connected mail, the login link and audit verification

- Status: Implemented
- Target version: 0.40.0
- Created: 2026-12-25
- Discussion: None yet
- Tracking issue: None
- Supersedes: None
- Superseded by: None

## Summary

Four small additions, independent of each other. The text describes them as they are
implemented.

| Addition | What the host turns on | A host that does nothing |
| --- | --- | --- |
| 1. The host chooses the addresses that connected SMTP may reach | `ConnectedSmtpOptions.AllowAddress` | Same behaviour. Code that constructs `ConnectedSmtpTransport` must be recompiled |
| 2. The email login link carries the stored address of the account | `AccountResolution.Address`, in its own `ResolveLoginAsync` | Same behaviour. A mailer that reads `Login` gets a compiler warning |
| 3. An audit verification counts the entries that wait for their seal | Nothing, it is always on | **The result can change**: see [Compatibility](#compatibility) |
| 4. The verification of an audit export counts the revealed values | Nothing, it is always on | One more number in the report. **The text output of `tasselli-audit` can change** |

There is no new package, table, column or route.

## Motivation

1. **Connected SMTP.** When a customer types the server of a mailbox, the host connects
   to an address it did not choose. The host can check the name in its
   `ISmtpConnectionSettingsSource`, but the name is resolved again when the connection
   opens, so that check does not decide where it goes. Giving the address in place of
   the name does not help: TLS then has no name to check.
2. **The login link.** The link goes to the address the product stores, never to the
   text typed in the request. `EmailLoginLink` carries only the typed text, so each
   mailer has to look the address up. When an account has several addresses, only the
   resolver knows which one matched.
3. **Entries that wait.** An audit entry waits for its seal, usually a few seconds and
   up to 60 in a quiet tenant database. The gauge `tasselli.audit.oldest_pending_age`
   shows the longest wait. The report of one chain should say it too.
4. **Revealed values.** An export made with `IncludeProtectedValues` shows decrypted
   values, while the chain covers their ciphertext. The guide and the text output of
   `tasselli-audit` say so. The report and `--json` should too, for programs that read
   them.

## Guide-level explanation

### 1. Choose the addresses of connected SMTP

```csharp
services.AddTasselliConnectedSmtp(options =>
    options.AllowAddress = GuardedHttpClientFactory.IsPublicAddress);
```

The call takes the place of `AddTasselliConnectedSmtp()`; do not keep both.
`IsPublicAddress` is the address rule of the guarded HTTP client
([RFC 0012](0012-webhook-signing-and-guarded-http.md)). A host whose customers use an
internal relay names it as an exception:

```csharp
IPAddress[] relays = [IPAddress.Parse("10.20.0.25")];
services.AddTasselliConnectedSmtp(options =>
    options.AllowAddress = address =>
        GuardedHttpClientFactory.IsPublicAddress(address)
        || relays.Contains(address));
```

The rule holds for every mail and every connection check. A refused server fails with
`InvalidConfiguration`.

### 2. Send the login link to the stored address

The resolver gives the address that matched, and the mailer sends there:

```csharp
// In ResolveLoginAsync of the account resolver
new AccountResolution(
    subject,
    user.Suspended ? AccountResolutionStatus.Blocked : AccountResolutionStatus.Active)
{
    Address = user.Email,
}

// In the mailer
string address = link.Address
    ?? await users.EmailOfAsync(link.Subject.UserId, cancellationToken);
```

The default `ResolveLoginAsync` gives no address, so the host has to override it, together
with `ResolveSubjectAsync`. A resolver that overrides only one of them fails at start, or
at first use when it is registered through a factory.

### 3. Watch the entries that wait

```csharp
if (report.Issues.Any(issue => issue.Kind != AuditVerificationIssueKind.Unauthenticated))
{
    logger.LogError("Audit chain {ChainId} has issues.", report.ChainId);
}
else if (report.WaitingSince < DateTimeOffset.UtcNow - TimeSpan.FromMinutes(5))
{
    logger.LogError("Entries unsealed since {Since}.", report.WaitingSince);
}
```

In a chain in use some entries are always about to be sealed, so do not alert on
`IsValid`. For a result that does not depend on the moment, end the range at a
checkpoint with `ToSequence`. The sample leaves out a chain without entries and an
`UnsignedTail` that grows beyond the checkpoint interval; the audit guide covers both.

### 4. See how many values an export reveals

`report.RevealedValues`, or `revealedValues` in `tasselli-audit --json`, is how many
decrypted values the file shows. The chain does not prove them. A system that holds
the key can compare them with the ciphertext: the audit guide has the code.

## Reference-level explanation

### 1. `AllowAddress`

In `Tasselli.Mailing.MailKit`:

```csharp
public sealed class ConnectedSmtpOptions
{
    public Func<IPAddress, bool>? AllowAddress { get; set; } // null allows every address
}

public static IServiceCollection AddTasselliConnectedSmtp(
    this IServiceCollection services,
    Action<ConnectedSmtpOptions> configure
);

public sealed class ConnectedSmtpTransport(
    ISmtpConnectionSettingsSource settings,
    IMailConnectionAuthority authority,
    TimeProvider clock,
    IMailAccessTokenSource? tokens = null,
    MailAttachmentPolicy? attachmentPolicy = null,
    IMailAttachmentSource? attachmentSource = null,
    IOptions<ConnectedSmtpOptions>? options = null // new
) : IMailConnectionTransport, IMailConnectionVerifier;
```

With the rule set:

- **Resolution.** The server is resolved once, and every address found has to pass the
  rule. An IPv4-mapped IPv6 address is asked as IPv4.
- **Refusal.** One address that is not allowed refuses the server, and so does an
  exception in the rule. The failure is `MailFailure.InvalidConfiguration`, before any
  connection. A name that does not resolve and a server that does not answer stay
  `Unavailable`.
- **Connection.** The socket goes to an address the rule allowed. TLS still checks the
  certificate against the name.
- **Time.** The resolution, the rule and the connection share one
  `SmtpOptions.TimeoutMilliseconds`, also when the rule blocks.
- **Certificate.** Nothing is downloaded to check it. Revocation is not checked, even with
  `Strict`, and the server must send its intermediate certificates. With `Strict` or
  `SkipRevocationCheck`, a server that leaves them out is refused with `Unavailable` and
  the cause `Tls`.

The server of `AddTasselliMail` comes from the host's own configuration and does not
follow the rule.

Code: `ConnectedSmtpTransport.cs`, `MailAddressRule.cs`, `SmtpMailTransport.cs` and
`SizeCheckedSmtpClient.cs`.

### 2. `Address`

In `Tasselli.Application.Security.Passwords`:

```csharp
public sealed record AccountResolution(
    AuthenticationSubject Subject,
    AccountResolutionStatus Status
)
{
    public string? Address { get; init; } // new; other members are unchanged
}

public sealed record EmailLoginLink(
    AuthenticationSubject Subject,
    [property: Obsolete(
        "The typed text proves no address. Send to Address, or look it up by Subject."
    )]
        string Login,
    string Token,
    DateTimeOffset ExpiresAt
)
{
    public string? Address { get; init; } // new; other members are unchanged
}
```

- **Rule.** The address has 1 to 256 characters, is not blank and has no control
  characters. With any other value no link is stored or sent. The request answers as for
  every login, and `tasselli.email_link.delivery_failures` counts it.
- **Not kept.** Tasselli stores the address neither with the link nor with the login, and
  never logs it. `LoginContinuation.Resolution` drops it when it is set, so a store
  written by a host does not receive it either.
- **Only the email login link uses it.** Every other sign-in ignores it.

Code: `PasswordContracts.cs`, `LoginContinuationContracts.cs` and
`EmailLinkLoginService.cs`.

### 3. `Waiting` and `WaitingSince`

In `Tasselli.Auditing`:

```csharp
public sealed record AuditVerificationReport(/* unchanged */)
{
    public long? Waiting { get; init; }
    public DateTimeOffset? WaitingSince { get; init; }
}
```

- **What is counted.** The entries of the whole chain that are queued without a seal,
  whatever the range of the verification. `WaitingSince` is when the oldest of them was
  recorded, or null. `tasselli.audit.orphan_entries` has the orphaned ones.
- **Result.** With `Waiting` above 0, a verification without `ToSequence` reports
  `Unauthenticated`, once. With `ToSequence` the count changes nothing in the result.
- **Order.** The count is read before the head of the chain. An entry sealed during the
  verification stays in the count, and is also checked if the walk has not passed the end.
- **When it is null.** An exported file holds sealed entries only, and an
  `IAuditChainSource` written by a host has no way to tell. The result then does not
  change. No public interface gains a member.
- **Telemetry.** `Unauthenticated` is not an integrity issue, so
  `tasselli.audit.verification_failures` does not count it. The span
  `tasselli.audit.verify` does: `tasselli.audit.issues` includes it, and
  `tasselli.audit.first_issue` names it when there is no other issue.

`POST {prefix}/{stream}/verify` returns the whole report, so its answer gains `waiting`
and `waitingSince`.

Code: `AuditChainVerifier.cs`, `AuditPendingSource.cs`, `EfRecordsChainSource.cs` and
`EfAccessChainSource.cs`.

### 4. `RevealedValues`

```csharp
public sealed record AuditVerificationReport(/* unchanged */)
{
    public long RevealedValues { get; init; }
}
```

- The old and the new value of a field count as two. The number is 0 for a verification
  from the database.
- It is not an issue and does not change the result or the exit code of the tool.
- `tasselli-audit --json` prints `revealedValues`. The text output names revealed values
  only when there is at least one.
- The format of an export does not change. The answer of the verify route gains
  `revealedValues`, always 0 there.

Code: `AuditBundleCover.cs`, `AuditChainVerifier.cs` and `AuditRunner.cs`.

### Compatibility

No addition changes the schema, a stored format or the format of an export.

**Addition 3 changes a result.** A host that verifies a chain from the database without
`ToSequence`, in its own job or through the verify route, gets `Unauthenticated` and
`IsValid` false while entries of that chain wait. That was already the answer when sealed
entries followed the last checkpoint. It is new for:

- a verification right after a checkpoint, in a chain that is being written;
- the `access` stream over the verify route, where the step-up of the caller is itself an
  entry, and so is the `Audit.Verified` event of the call before;
- a chain retired to its end, or a range that starts right after a checkpoint, with
  entries that wait;
- a closed legacy chain with queued entries. These are never sealed, so this result is
  permanent.

A report with other issues can also have `Unauthenticated` beside them now. The result
does not change for a range with `ToSequence`, an exported file, a source written by the
host, or the retention of Tasselli, which always sets `ToSequence`.

**Addition 4 changes the text output of `tasselli-audit`.** The line "Revealed values:
present" appeared for any entry with a `revealed` member, also an empty one. It now needs
at least one value.

**Upgrade notes.**

1. *Connected SMTP.* Recompile code that constructs `ConnectedSmtpTransport`; it has no
   rule until it passes the options. Before you set the rule, check that the servers
   already in use send their intermediate certificates.
2. *Login link.* A mailer that reads `EmailLoginLink.Login` gets the warning `CS0618`, an
   error where warnings are errors. Send to `link.Address` or, when it is null, to the
   address you store for `link.Subject`. `var (_, login, _, _) = link` gives no warning:
   look for it by hand.
3. *Audit verification.* A job that alerts on `IsValid` has to end the range at a
   checkpoint with `ToSequence`, or alert on the integrity issues, on `UnsignedTail` and
   on an old `WaitingSince`. An alert on the tags of the span needs the same care.
4. *Database user.* One of your own that only verifies needs `SELECT` on `audit_pending`,
   or `access_pending` for the access chain, with or without `ToSequence`: otherwise the
   verification fails. The documented grants already give it to the application and to
   retention. On SQL Server without `READ_COMMITTED_SNAPSHOT`, which Tasselli asks for on
   every database, a verification can wait for uncommitted inserts in that table.
5. *Audit export.* A program that reads the JSON of the tool or of the verify route with
   a strict schema has to accept the new members. A script that looks for "Revealed
   values" in the text output should read `revealedValues` of `--json`.

### Test plan

1. A refused server receives no connection, for a mail and for a check; one refused
   address refuses the name; the name is resolved once; TLS checks the name; a rule or a
   resolver that does not answer ends with the timeout; without the rule, and for system
   mail, nothing changes.
2. The link carries the address of the resolver; an invalid address stores and sends no
   link and is counted; the stored login has no address; a mailer that reads `Login`
   still gets the typed text.
3. The count and the date for both streams, on SQLite, PostgreSQL and SQL Server; a range
   with `ToSequence`; an entry sealed during the verification; a source of a host and an
   exported file, which give null.
4. The count with old and new values, with none, and in the output of the tool.

Not tried: the address rule on Windows and against a mail server on the internet.

### Delivery plan

The four additions ship in one release, with the guides and the changelog.

## Security considerations

| Topic | Control |
| --- | --- |
| A customer names a server on the internal network | With the rule, the connection goes only to an address the host allowed. One refused address refuses the name |
| The name changes its address after the check | It is resolved once, and the socket goes to the address that was checked |
| The rule throws or hangs | An exception refuses the server; after the timeout the mail fails, though a rule that hangs may keep running |
| The typed login is not the stored address | The recipient comes from the host's own data, through `Address` or a lookup by `Subject` |
| An invalid address tells a visitor that the account exists | The request answers as for every login and keeps its minimum duration |
| A reader trusts an audit result too far | `Waiting` says how many entries have no seal yet, `RevealedValues` how many values the chain does not prove |

- **The rule is off by default.** A host that lets customers name a server should set it,
  and also limit the network of the nodes that send connected mail. Show the customer one
  answer for every failure, and keep the details in your own logs.
- **What the rule costs.** A revoked certificate is not noticed while the rule is set.
- **What the counts are.** `Waiting` and `RevealedValues` are information for the reader.
  No signature covers them. Under row-level security `Waiting` counts the rows that the
  database user may see. When the database cannot give the count, the verification fails.
- **Who sees them.** The verify route keeps its permission, and the new members are
  numbers and a date, without the content of an entry.

## Drawbacks

- The address rule gives up the revocation check, and refuses a mail server that is set
  up without its intermediate certificates.
- `Obsolete` stops the build of a host that treats warnings as errors.
- A job that relied on `IsValid` for a chain in use has to change.
- A verification from the database makes one more query.

## Rationale and alternatives

**1. Connected SMTP**

- *A field in `SmtpConnectionSettings`.* It would travel with the data of each connection,
  where it can be forgotten. The rule belongs to the registration of the host.
- *A switch "public addresses only".* It cannot express a relay on a private network.
- *On for every host.* It would stop those with an internal mail server.
- *Only a firewall.* Still recommended, but not every host controls its network.

**2. Login link**

- *The stored address inside `Login`.* A mailer could not tell which of the two it got.
- *Remove `Login`.* It breaks every mailer that reads it. A warning gives time to change.
- *No warning.* A host that does not read the notes would never learn about `Address`.

**3. Entries that wait**

- *Only the two numbers, with the same result.* `Unauthenticated` already means that no
  signature covers the end of the chain. Entries that wait are part of that end, so the
  same word applies.
- *A new kind of issue.* Every program that filters `Unauthenticated` would have to learn
  it.
- *Count every entry without a seal.* It would read the whole chain each time.

**4. Revealed values**

- *Give the key to the verifier.* A system that holds it can already compare the values
  with `AuditPayload.Reveal`.
- *A salted hash for each value.* Anyone could check a value without the key, but it needs
  a new content format and larger entries, and covers new entries only.
- *Sign the whole file.* The process that exports would need a private key, which a host
  can keep today with the sealer alone. A host can sign the file it hands over with a tool
  of its own.

## Prior art

The address rule follows the guarded HTTP client of
[RFC 0012](0012-webhook-signing-and-guarded-http.md). No outside product was compared.

## Unresolved questions

None.

## Future possibilities

- Remove `EmailLoginLink.Login` in a later release.
- A hash for each revealed value, if readers need to check it without the key.
