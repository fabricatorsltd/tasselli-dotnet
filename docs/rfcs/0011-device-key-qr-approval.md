# RFC 0011: QR approval with the device key

- Status: Implemented
- Target version: 0.39.0
- Created: 2026-12-17
- Discussion: [#13](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/13)
- Tracking issue: [#48](https://github.com/fabricatorsltd/tasselli-dotnet/issues/48)
- Supersedes: None
- Superseded by: None

## Summary

A person whose second factor is an RFC 0006 device key can finish a browser
sign-in, step-up or action confirmation from the native app that holds the
key, without WebAuthn:

1. The browser shows a QR code and a two-digit number.
2. The app scans the code, shows what is being approved, takes the number
   and signs a fixed message with the device key.
3. The browser polls and then receives the usual login answer or step-up
   proof on its own request.

The approval is MultiFactor, never phishing resistant. It is the fallback
for the gaps of [RFC 0008](0008-app-attested-passkeys.md): Firefox on
Linux, no Bluetooth, device management that blocks passkey providers,
Android devices without Google Play services or with OEM gaps, and a
future iOS block of device-bound provider credentials. It also works for
hosts that do not adopt RFC 0008. It needs
[RFC 0010](0010-fresh-factor-for-account-changes.md) in `FreshFactor` mode,
so that a relayed approval cannot change the password or the factors.

A new method, `DeviceKeyApproval`, is off by default. A host enables it,
and `MfaPolicy.AllowedFactors` allows it per subject or tenant. The
approximate location comes from an optional host port and ships last.

## Motivation

RFC 0006 made the device key count only on the native client that enrolled
it. RFC 0006 names the cost in its drawbacks: a dead end on the web.

- Under required MFA, a person whose only allowed factor is a device key gets
  a SetupRequired session or `Authentication.MfaSetupRequired` on the web,
  with `factorElsewhere: true` (`LoginFlowService.cs:2582-2604`,
  `AuthenticationPolicyEvaluator.cs:548-586`).
- Without required MFA, the same person cannot pass a web endpoint or action
  that declares MultiFactor: the action challenge lists no method the browser
  can use (`ActionConfirmationFilter.cs:1130-1160`).

RFC 0008 answers this with a passkey and standard hybrid, which is
phishing resistant, but hybrid does not reach every browser and device. A
person in one of those gaps needs another way, and a host that cannot ship
a passkey provider needs a way at all. The familiar "scan this QR code with
your phone" sheet is WebAuthn hybrid and cannot use a device key: the key
is not a WebAuthn credential.

## Guide-level explanation

### Terms

- **Approval:** a short-lived, single-use request that a browser creates
  and a native app of the same subject approves with its RFC 0006 device
  key. Method name `deviceKeyApproval`.
- **Requester:** the browser that created the approval, identified by its
  session binding (the `__Host-tasselli-client` cookie context,
  `SessionHttpTransport.cs:124-137`).
- **Approver:** a native session of the same subject, on a client listed in
  `DeviceKeyOptions.Clients`, holding a device key of that client.
- **Approval link:** an https URL the host owns, with the approval id in the
  fragment. The browser shows it as a QR code, and on a phone as a link.
- **Number:** two digits, 10 to 99, that the browser shows and the person
  types in the app.
- **Approximate location:** country, region and city of the requester's IP
  address, with an uncertainty radius, from an optional host port. Never a
  position the browser reports.

### Register it

```csharp
builder.Services.AddStrongAuthentication(options =>
{
    options.Methods |= StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;
});
builder.Services.AddTasselliIdentity(options =>
{
    options.StepUpMethods |= StrongAuthenticationMethods.DeviceKeyApproval;
    options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;
    options.AccountChange.Mode = AccountChangeMode.FreshFactor;  // RFC 0010, required
});
builder.Services.AddTasselliDeviceKeys(options => { /* RFC 0006 */ });
builder.Services.AddTasselliDeviceKeyApprovals(options =>
{
    options.Link = "https://app.example.com/approve";  // the host serves it
});
// Optional, and last to ship: where the browser request came from.
builder.Services.AddSingleton<IApproximateLocationResolver, MyGeoIpResolver>();
```

A host that registers nothing sees no change. If a subject's
`AllowedFactors` leaves out `DeviceKeyApproval` (the default policy, or a
tenant rule of an `IIdentityPolicyProvider`), that subject keeps the RFC
0006 behavior, `factorElsewhere` included.

A host registers one authority: `StrongAuthenticationOptions.Authority`
takes a single value per registration. So the per-host registration is the
per-authority opt-in.

With RFC 0008 also registered, the fallback is offered beside `passkey` in
the same method lists. It is never offered when the requested level is
PhishingResistant.

### Sign-in

1. The person enters their password in the browser. The login answers
   `SecondFactorRequired` with `methods` that include `deviceKeyApproval`
   and `recovery`.
2. The browser calls the approval begin route and shows the QR code, the
   number and a countdown. It polls the completion route every two seconds.
3. The person opens the app, signed in as themselves, taps "Approve a
   sign-in" and scans the code. The app shows: "Sign in to app.example.com,
   near Milan, Lombardy, Italy (within 50 km), 10:04". It asks for the
   number, then shows the biometric prompt.
4. The next poll returns the login answer, and the browser is signed in at
   MultiFactor.

### Step-up, action confirmation and account changes

Inside a browser session, `deviceKeyApproval` appears among the methods of
any endpoint or RFC 0001 action that asks MultiFactor. The browser begins
an approval and passes one of two optional values:

- the action challenge, when there is one;
- RFC 0010's `purpose: "accountChange"`, for an account change.

The browser shows the code and polls. The poll returns a step-up proof,
which the browser sends in `X-Tasselli-Step-Up` as for any other method.
The app names what is being approved:

- for an action, "Approve: project.delete on app.example.com";
- for an account change, "Change the password or sign-in methods of your
  account on app.example.com", in a distinct style.

### What the person sees

In the browser:

- a QR code and a large two-digit number;
- "Waiting for your phone", then "Continue on your phone" once the app
  has opened the code;
- a button for a new code;
- on a phone, "Open in the app" instead of the QR code.

In the app:

- the product name and web origin;
- what is being approved;
- the approximate location and the time;
- a field for the number;
- "Approve", and a prominent "This wasn't me".

## Reference-level explanation

Not implemented. Everything below is new unless a path is cited as
existing. Line references are to the 0.35.0 release.

Out of scope (see [Future possibilities](#future-possibilities)):

- push approval;
- a reference authenticator app;
- approval of one native client by another;
- passwordless sign-in.

### Current source boundaries

  `Recovery = 4`, `Primary = 8`, `DeviceKey = 16`
  (`src/Tasselli.Application/Security/StrongAuthentication/AuthenticationModels.cs:8-18`).
- Device key: the message writer (`src/Tasselli.Authentication/DeviceKeyEncoding.cs:17-121`)
  writes nine fixed lines under `tasselli-device-key/1`. Step-up begin and
  completion, with action binding through `OpenActionAsync`, are in
  `src/Tasselli.Authentication/DeviceKeyFactor.cs:165-300` and `:1021`. The
  routes refuse any session that is not a listed native client before the
  body is read
  (`src/Tasselli.Authentication.AspNetCore/DeviceKeyEndpoints.cs:178-196`).
- Client scoping: `AuthenticationFactorState.HasFactorFor(clientId)` counts a
  device key only for its own client
  (`src/Tasselli.Authentication/AuthenticationPolicyEvaluator.cs:10-36`).
  `Evaluate` derives the step-up level and methods from it (`:198-260`);
  `FactorElsewhereAsync` sets the hint (`:548-586`). The action challenge
  lists `deviceKey` only for the owning client
  (`src/Tasselli.Authentication.AspNetCore/ActionConfirmationFilter.cs:1130-1160`).
- Login: a continuation is bound to the binding hash of the client that
  started it and allows 5 attempts
  (`src/Tasselli.Application/Security/StrongAuthentication/LoginContinuationContracts.cs:31-56`,
  `src/Tasselli.Authentication/LoginFlowService.cs:2196-2224`). Its lifetime
  is 5 minutes by default, at most `StepUpMaximumAge`
  (`src/Tasselli.Authentication/TasselliIdentityOptions.cs:182-213`). The
  device key second factor reserves the attempt at begin and is mapped for
  the native profile only (`LoginFlowService.cs:549-627`,
  `src/Tasselli.Authentication.AspNetCore/LoginEndpoints.cs:483-583`). A
  subject with no factor usable on this client gets a SetupRequired session
  or `MfaSetupRequired` (`LoginFlowService.cs:2582-2604`).
- Factor management: `ManagementAsync` accepts the session's own assurance
  when it is fresh (`src/Tasselli.Authentication/StrongAuthenticationService.cs:2000-2075`,
  `Manages` at `:2106`, `Fresh` at `:2565`). A fresh MultiFactor session can
  enroll, remove or regenerate without another prompt.
- Proofs: completions are minted by `TicketAsync`
  (`StrongAuthenticationService.cs:1804`), bound to the session binding and
  security version; `AuthenticationCompletion.ActionChallengeId` binds a
  proof to one action (`AuthenticationModels.cs:233`).
- Challenges: one row per challenge in `authentication_challenges` with
  `Version`, `Attempts`, `ClaimHash`, `ConsumedUtcTicks` and a protected
  payload (`src/Tasselli.Authentication.EntityFrameworkCore/AuthenticationRecords.cs:34-44`),
  consumed by version-guarded updates
  (`EfStrongAuthenticationStore.cs:427-460`, `:612-640`). Nothing purges
  expired rows. Subject erasure scans and deletes the subject's challenges
  (`EfSubjectErasure.cs:458-477`). Defaults: `VerificationLifetime` 3
  minutes, `MaximumAttempts` 5
  (`src/Tasselli.Authentication/StrongAuthenticationOptions.cs:12-16`).
- Client address: `GetClientIp` reads the socket peer or the address the
  BFF forwarded through the authenticated middleware, never a forwarding
  header (`src/Tasselli.Kernel.AspNetCore/ClientIpExtensions.cs:13-40`,
  `BffClientIpMiddleware.cs:13-17`). `ICountryResolver` is the existing
  host-supplied lookup, with no bundled database
  (`src/Tasselli.Authentication/Access/AccessPorts.cs:8-16`).
  `ClientReportedLocation` is a position the client reports, with consent
  fields (`SessionLoginInformation.cs:16-28`).
- Wire: no identity route streams. Server-sent events and WebSockets exist
  only in `Tasselli.Realtime.SignalR`, a separate package. `/state` needs a
  session, so a pending login has nothing to poll today.
- Detection: device key rules under `tasselli.device-key.*`
  (`src/Tasselli.Application/Security/Detection/SecurityRules.cs:140-151`);
  counters on the `Tasselli.Authentication` meter
  (`DeviceKeyTelemetry.cs:10-20`).


### Decisions

1. New method `DeviceKeyApproval = 32`, wire name `deviceKeyApproval`,
   registered by `AddTasselliDeviceKeyApprovals`.
   - It needs `AddTasselliDeviceKeys`, and RFC 0010 in `FreshFactor` mode;
     without it, start fails.
   - It is off by default, and allowed per subject or tenant when
     `MfaPolicy.AllowedFactors` includes it.
2. The requester is always a browser. The approver is a native session of
   the same subject on a listed device key client, signing with a key of
   that client. An approval is never a sign-in on its own.
3. The QR payload is a single https URL on a host-owned path, with the
   approval id in the fragment. Nothing the app displays comes from the QR.
4. A two-digit number, shown by the browser and typed in the app. The
   server checks it before it builds the message to sign, and never
   returns it to the app.
5. A new message domain, `tasselli-device-key-approval/1`, in the RFC 0006
   format family. Version 1 of RFC 0006 is unchanged.
6. The app only moves the approval to Approved. The browser's own poll
   redeems it, under the browser's binding, and the redemption consumes it.
7. Polling, with a `retryAfterSeconds` hint. No stream.
8. On the browser, the approval is offered wherever MultiFactor is already
   asked. The key counts for browser compliance (and so for login and the
   implied step-up level) only under required MFA. This is the one
   documented exception to RFC 0006's client rule.
9. Account changes are governed by RFC 0010. An approval proof is an
   account change proof only when begun with `accountChange`, and only at
   MultiFactor. This RFC adds only what the app shows for that purpose.
10. MultiFactor, never PhishingResistant, with or without attestation.
11. Location comes from an optional host port and ships last. It is
    resolved once at begin from the resolved client address, approximate,
    and fails open to "unavailable". It is dropped at every terminal state
    and never audited.
12. Approvals are challenge rows: no new table and no migration.

### Where an approval counts

RFC 0006's table gains a browser column. "Key" means a device key of a
client that `DeviceKeyOptions.Clients` lists; "allowed" means the subject's
`AllowedFactors` includes `DeviceKeyApproval`.

| Decision | Native, owning client | Browser, approval registered and allowed | Browser otherwise |
| --- | --- | --- | --- |
| Offered as a method where MultiFactor is asked (endpoint, action, RFC 0002 `RequireMultiFactor`) | `deviceKey` | `deviceKeyApproval` | none (RFC 0006) |
| MFA compliance under required MFA | counts | counts | does not count, `factorElsewhere` |
| Login second factor | as RFC 0006 | asked when required MFA or an access rule asks a factor; never otherwise | none |
| Implied step-up level (`HasFactorFor`) | MultiFactor | MultiFactor under required MFA only | unchanged |
| Factor management (enroll, remove, recovery codes) | counts | under RFC 0010, through an `accountChange` approval when it meets the change level | counts for bootstrap only (RFC 0006) |

Why not count it on every browser login. RFC 0006 forces recovery codes only
when the key is the subject's only factor under required MFA. A subject
outside required MFA may have no recovery codes; making every web sign-in
depend on the phone would lock them out of the web when they lose it, and
would turn "unlock with Face ID" in the app into web two-factor sign-in for
everyone who enabled it, without asking them. Under required MFA they are
already in a two-factor regime and hold recovery codes, so the exception
removes a dead end instead of adding a requirement.

Other native clients (a tablet of the same app without a key) are unchanged:
an approval requester is always a browser.

`AuthenticationFactorState` gains `HasApprovalFor(SessionProfile, policy)`;
`HasAllowedFactor` and `Evaluate` call it for browser sessions. The
evaluator reads key owners for browser sessions only when the policy allows
the approval and `DeviceKeyCount` is above zero, so other subjects cost no
payload read.

### Options and registration

```csharp
public sealed class DeviceKeyApprovalOptions
{
    public string Link { get; set; } = "";                       // https, no query or fragment
    public string? Origin { get; set; }                          // one of BrowserOrigins; null: the first
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(2);  // 1 to 5 minutes
    public int MaximumNumberAttempts { get; set; } = 3;          // 1 to 5
    public int RetryAfterSeconds { get; set; } = 2;              // 1 to 10
    public AttemptLimit BeginLimit { get; set; } =
        new(TimeSpan.FromHours(1), 20);                          // per subject
    public TimeSpan LocationTimeout { get; set; } = TimeSpan.FromSeconds(1); // 100 ms to 3 s
}
```

Start fails when `Methods` has `DeviceKeyApproval` without
`AddTasselliDeviceKeyApprovals` or the reverse, when device keys are not
registered, when `Link` is not an absolute https URL without user info,
query or fragment, when `Origin` is not in `SessionHttpOptions.BrowserOrigins`,
when no browser origin is configured, or when a value is out of bounds.
`StepUpMethods` and `AllowedFactors` may include `DeviceKeyApproval` only
when `Methods` does, and `AllowedFactors` only when `StepUpMethods` does.
`IdentityPolicyRules.Factors` admits it; the default
`AllowedFactors` stays `Totp | Passkey`.

`Origin` is what line 9 of the message and the app show. It is configured,
not read from the request: with the Kit the request comes from the BFF, and
a relayed browser is on the real origin anyway (see
[Security considerations](#security-considerations)).

### The approval

An approval is an `AuthenticationChallenge` with purpose
`DeviceKeyApproval` (a new `AuthenticationPurpose` value), method
`DeviceKeyApproval`, lifetime `Lifetime`, and this state in the protected
payload:

```csharp
internal sealed record DeviceKeyApprovalState(
    ApprovalPurpose Purpose,        // SignIn, StepUp, Action, Manage
    string RequesterBindingHash,    // Hash("device-key-requester:" + browser binding)
    string Number,                  // "10" to "99"
    Guid? ContinuationId,           // SignIn
    string? ActionChallengeId,      // Action
    string? Action,                 // Action
    ApproximateLocation? Location,  // removed at every terminal state
    ApprovalStatus Status)          // Pending, Opened, Approved, Refused, Consumed
{
    public string? ApproverBindingHash { get; init; }  // set at Opened
    public string? ApproverKeyId { get; init; }        // set at begin
    public int NumberAttempts { get; init; }
    public string? Message { get; init; }              // set at begin
}
```

The approval id is the challenge id: 43 base64url characters from
`AuthenticationRules.Token()`, 256 random bits. It is the only secret the QR
code carries. A separate secret beside a public id would add nothing: the
browser legitimately holds both, and everything else that sees the id
(the app, the BFF) sees it inside an authenticated request.

States move by version-guarded updates of the row, as consume already does:

| From | Event | To | Who |
| --- | --- | --- | --- |
| (none) | begin | Pending | browser |
| Pending | open by a native session of the subject | Opened | app |
| Opened | begin with the right number | Opened, message set | app |
| Opened | wrong number, attempts left | Opened | app |
| Opened | wrong number, last attempt | Refused (mismatch) | app |
| Opened | valid signature over the message | Approved | app |
| Pending, Opened | refuse | Refused (cancelled or notMe) | app |
| Pending, Opened | a new begin for the same continuation or session | Refused (replaced) | browser |
| Approved | poll from the requester | Consumed, result returned | browser |
| any live state | expiry | expired (row stays until the purge) | clock |

A terminal update (Refused, Consumed) also rewrites the payload without
`Location`. One approval is open per continuation and per browser session:
a new begin refuses the previous one in the same commit. A replaced approval
may still keep its location, protected, until the purge.

### The approval link

The QR code and the "Open in the app" link carry the same string:
`Link + "#" + approvalId`, for example

```text
https://app.example.com/approve#Q2hhbGxlbmdlLWlkLWV4YW1wbGUtMDEyMzQ1Njc4OTA
```

- The fragment is never sent to a server, so a link opened in a browser by
  mistake leaks nothing to logs. The host serves a static page at `Link`
  that says to open the code in the app, and associates the path with its
  app (Universal Links, Android App Links) so a tap on the same device opens
  the app.
- The app accepts a link only when it starts with the exact `Link` it was
  built for (the product app) or that it recorded for an account (a future
  multi-host app). It never contacts a host named only by a scanned code.
- Nothing displayed comes from the link. The app calls the open route and
  shows what the server answers, so a forged QR code can at most point at
  an approval id that is not the person's, which the server refuses.
- About 80 characters: a version 5 QR code at error correction level M.

### The number

At begin the server draws a uniform integer in [10, 99] from a CSPRNG and
returns it to the browser only. The app never receives it: the open route
omits it and the begin route checks the typed value before it builds the
message. Typing, not choosing from a list, so a person who does not look at
the browser cannot approve by tapping the first option.

What the number buys in a QR flow is modest, and the RFC says so. A person
who scans a code already proves the phone saw that screen, and a phishing
page shows the number next to its relayed QR code. The number forces the
person to look at the screen that asked, defends a code captured outside
that screen (a photo, a shared screen in a meeting), and makes a later push
or pull carrier safe with no wire change. It costs one two-digit entry.

### The signed message

Same family as RFC 0006: ASCII, one `name:value` per line, every line ending
with LF, fixed order, no other line, signed with ES256 in ASN.1 DER under the
RFC 0006 parsing rules. A new first line, not a new purpose of version 1:
version 1 has exactly nine lines, and a separate domain means an RFC 0006
verifier or client can never mistake one for the other. Twelve lines:

| Line | Value |
| --- | --- |
| 1 | `tasselli-device-key-approval/1` |
| 2 | `purpose:` `sign-in`, `step-up`, `action` or `account-change` |
| 3 | `client:` the approver's native client id |
| 4 | `key:` the approver's key id |
| 5 | `binding:` `Hash("device-key-binding:" + binding)` of the approver's native binding, as RFC 0006 line 5 |
| 6 | `approval:` the approval id, 43 characters |
| 7 | `expires:` the approval expiry, UTC, `yyyy-MM-ddTHH:mm:ssZ` |
| 8 | `requester:` `Hash("device-key-requester:" + binding)` of the browser binding, 64 lowercase hex |
| 9 | `origin:` `DeviceKeyApprovalOptions.Origin`, an https origin |
| 10 | `number:` the two digits the person typed |
| 11 | `action:` the RFC 0001 action for `action`, else `-` |
| 12 | `confirmation:` the 22-character action challenge id for `action`, else `-` |

The requester hash uses its own prefix so the value is useful for nothing
else, and the app cannot compute it (it never sees the browser binding); it
is there so a signature names the browser the server bound, not so the app
can check it. Location is not in the message: it is display, not binding,
and personal data does not belong in a signed artifact the client may keep.

Before it signs, the app checks: line 1, line 2 equals the purpose the open
route returned, line 3 and 4 are its own client and key, line 6 is the id it
scanned, line 9 equals the origin it showed, line 10 equals what the person
typed, and for `action` line 11 equals the action it showed. A client that
signs only messages that pass these checks never becomes a signing oracle.
The test suite gets a fixed vector like RFC 0006's, verified only.

### Routes

#### Browser

| Method and path | Body | Answer |
| --- | --- | --- |
| POST `/login/browser/second-factor/device-key-approval` | `{continuation}` | `{approvalId, link, number, expiresAt, retryAfterSeconds}` |
| POST `/login/browser/second-factor/device-key-approval/complete` | `{continuation, approvalId, requestId, loginInformation?}` | 202 `{status, retryAfterSeconds}`, or the login answer |
| POST `/step-up/device-key-approval` | `{actionChallengeId?, purpose?}` | `{approvalId, link, number, expiresAt, retryAfterSeconds}` |
| POST `/step-up/device-key-approval/complete` | `{approvalId}` | 202 `{status, retryAfterSeconds}`, or `{proof, assurance, expiresAt}` |

The login routes are mapped for the browser profile only and follow their
neighbours: `ClientForWrite`, `AnonymousAccess.RequireAsync`, 4 KB bodies,
the continuation opened against the request's binding. Begin requires
`deviceKeyApproval` among the continuation's methods, reserves a
continuation attempt with the approval id (as the device key begin does,
`LoginFlowService.cs:549-593`), refuses the previous approval of the
continuation, resolves the location, and creates the row. The approval
expires at the earlier of `Lifetime` and the continuation's expiry. Five
attempts per continuation therefore bound a login to five codes. A poll that
answers 202 neither spends an attempt nor releases the reservation; a
refused or expired approval leaves the attempt spent.

The step-up routes need a browser session (a native session answers 403
`Authentication.MethodUnavailable` before the body is read), refuse
impersonation (`ImpersonationActions.StepUp`) and allow `SetupKinds`, like
the passkey step-up. Begin runs the step-up policy and requires the method.
`actionChallengeId` loads the RFC 0001 challenge of this subject and session
as `OpenActionAsync` does. `purpose: "accountChange"` marks it for an RFC
0010 account change; it is the only accepted value and cannot be combined
with an action.

`status` in a 202 is `pending` or `opened`. Completion, on an Approved row
whose requester hash equals the request's binding:

- sign-in: first checks the continuation's `requestId` replay, so a retry
  with the same `requestId` after a lost answer gets the same session
  without touching the approval; then consumes the approval with a
  version-guarded update and completes the continuation exactly as a TOTP
  code does, with method `DeviceKeyApproval`. The session's
  `SessionAuthentication.Method` is `DeviceKeyApproval`.
- step-up: applies `StepUpAccess.RequireMintAsync`, consumes the approval and
  mints a completion through `TicketAsync` with method `DeviceKeyApproval`,
  assurance MultiFactor, `ActionChallengeId` for an action, and RFC 0010's
  `AuthenticationCompletion.AccountChange` for `accountChange`. A step-up
  poll has no `requestId`: if its answer is lost, the approval is spent and
  the browser starts a new one.

A poll with a binding other than the requester's answers 400
`Authentication.InvalidProof` and changes nothing. A poll on a Consumed
approval (a second tab, or a retry of a step-up poll whose answer was lost)
answers the same 400 `Authentication.InvalidProof`, as an already claimed
challenge. The Kit treats it as "start a new code", not as a refusal; only
`ApprovalRefused` is shown as one.

#### App

| Method and path | Body | Answer |
| --- | --- | --- |
| POST `/device-key-approvals/open` | `{approvalId}` | `{approvalId, purpose, origin, action, requestedAt, expiresAt, location}` |
| POST `/device-key-approvals/begin` | `{approvalId, keyId, number}` | `{message, expiresAt}` |
| POST `/device-key-approvals/complete` | `{approvalId, signature}` | 204 |
| POST `/device-key-approvals/refuse` | `{approvalId, reason}` | 204 |

All four need a session of a client in `DeviceKeyOptions.Clients`, checked
before the body as `RequireDeviceKeyClient` does, the native binding header,
`no-store`, 4 KB bodies, and refuse impersonation. Restricted sessions are
refused: an approval raises another session, so the approver must be a full
one. Session assurance does not matter; the signature is the factor.

- **open** reads the row, requires the session's subject (and authority and
  application) to equal the approval's, a live Pending row, or an Opened row
  whose approver binding is this session's. It sets Opened and the approver
  binding. Any other case answers 400 `Authentication.InvalidProof`, the
  same answer as an unknown id, so a code of another account teaches
  nothing. `location` is `{country, region, city, radiusKilometers,
  latitude, longitude}` or null; `requestedAt` is the begin time.
- **begin** requires the approver binding, a key of this client
  (`Authentication.MethodUnavailable` otherwise, with the RFC 0006 foreign
  key signal), and compares `number` in constant time. A mismatch spends a
  number attempt and answers 400 `Authentication.ApprovalMismatch`, or
  refuses the approval at the last attempt and answers 409
  `Authentication.ApprovalRefused`. A match stores the key id and the
  message and returns it.
- **complete** verifies the signature over the stored message against the
  key (a failure spends one of the row's `MaximumAttempts`, as for RFC
  0006), then sets Approved. Audited as `Authentication.DeviceKeyApproved`
  and sets the key's `LastUsedAt`.
- **refuse** takes `reason` `cancelled` or `notMe` and sets Refused. `notMe`
  is audited as `Authentication.DeviceKeyApprovalReported` and raises a
  signal.

### Account changes

A relayed approval gives the attacker's browser a fresh MultiFactor
session. Today a fresh session is enough to change the password and the
factors (`ManagementAsync`, `StrongAuthenticationService.cs:2000-2075`;
`PasswordCredentialService.cs:220-260`). RFC 0010 closes that for every
factor: in its `FreshFactor` mode only a purpose-bound account change proof
authorizes the change, and the session's login never does. This RFC
therefore requires `FreshFactor`: start fails when the options say
`Session`, and whenever approvals are registered the evaluator treats a
`Session` result of an `IIdentityPolicyProvider` as `FreshFactor`, so no
subject or tenant can opt out (RFC 0010, "Composition"). What it adds:

- the approval begin accepts `purpose: "accountChange"`, and the redeemed
  proof is an RFC 0010 account change proof at MultiFactor. It meets the
  MultiFactor change levels (enrollment, recovery codes, the password
  change, removing a MultiFactor factor). It cannot remove a passkey
  directly. Until RFC 0010's recent factor cooldown (24 hours by default)
  has passed, neither a passkey it enrolls nor any passkey enrolled through
  that one can remove the person's passkey;
- the message purpose line is `account-change`, and the app shows "Change
  the password or sign-in methods of your account on app.example.com" in a
  style distinct from a sign-in. A phishing page can still ask for a second
  scan; the distinct screen is the only extra tell.

### Assurance

An approval is MultiFactor: the server verifies possession of a private key
registered from a fresh session of a listed client, plus the primary that
admitted the browser. It is never PhishingResistant, and attestation does not
change that. WebAuthn binds an assertion to the origin the browser actually
talks to; here the browser and the phone are joined only by a code that the
person carries with their eyes, and a phishing proxy can show the real code.
Nothing in this design detects that the browser showing the code is not the
one the person thinks they are using. Passkeys remain the answer to real-time
phishing.

### Location port

```csharp
public interface IApproximateLocationResolver
{
    /// The approximate location of a public address, or null for none. An
    /// exception or a timeout is a failed resolution.
    ValueTask<ApproximateLocation?> ResolveAsync(
        IPAddress address, CancellationToken cancellationToken);
}

public sealed record ApproximateLocation(
    string Country,        // ISO 3166-1 alpha-2
    string? Region,        // display name, 1 to 64, AuthenticationRules.Text
    string? City,          // display name, 1 to 64
    int RadiusKilometers)  // 1 to 20000, from the database's accuracy field
{
    public double? Latitude { get; init; }   // the center of the area, for a map;
    public double? Longitude { get; init; }  // both or neither
}
```

- Called once, at begin, with `GetClientIp()` of the browser request. Not
  called, and the location is null, when there is no resolver, when the
  address is not a public unicast address (loopback, private, link-local,
  carrier-grade NAT ranges, documentation ranges), or when
  `BffClientIpFeature.ForwardingEnabled` is true and no authenticated address
  was forwarded. The last rule matters with the Kit: without the BFF
  forwarding, the address is the BFF's, and the app would show the data
  center as the browser's location.
- Fails open: an exception or a timeout after `LocationTimeout` gives null,
  increments a counter, and the approval goes on. Location is information
  for the person, not a control, and an outage of a lookup database must not
  lock anyone out.
- Coarsened before it is stored: the city is dropped above 100 km of
  radius, the region above 500 km. The app shows "near City, Region,
  Country (within N km)", or "Location unavailable".
- The center is optional, for an app that draws the area on a map. It is
  rounded to one decimal degree, about 11 km, and a location with a center
  has a radius of at least 11 km, so the circle never claims more than the
  center holds. Above 100 km of radius the center is dropped with the city,
  which it would give back; the app then shows words only.
- A value out of its bounds, or half a center, is a failed resolution: the
  whole answer is discarded.
- A browser-reported position (`ClientReportedLocation`) is never used: the
  requester controls it.

What it is worth. IP geolocation is right about the country most of the
time and about the city much less often. Mobile carriers, carrier-grade NAT
and corporate egress put people tens to hundreds of kilometers away; VPNs
and relay services show the exit. A true location is no proof, and a wrong
one is common enough that the person learns to ignore it. Its only security
value is as a weak tell against a relay from far away; an attacker who rents
an address near the victim removes it. The guide says this, and the app
copy says "approximate".

### Personal data and retention

The location is personal data about the requester, who is normally the
person, and about whoever else used their password. Tasselli:

- stores no IP address for an approval, only the coarsened location, inside
  the protected payload of the challenge row;
- removes it from the payload at every terminal state, and already when the
  app approves, since nothing shows it after that; a replaced approval may
  keep it, protected, until the purge; never returns it after
  expiry, and the standalone challenge purge deletes expired rows, and those
  that a newer security version ended, about an hour after expiry;
- shows it only to an approver session of the same subject, never to the
  browser;
- never writes it to the audit, logs, traces or metrics. The `notMe` signal
  carries the country code only, as RFC 0002 country signals do, in its
  detail: in the placement key it would merge the reports of several people
  into one alert;
- lets the host choose the database, its licence and its updates. The
  lawful basis and the notice are the host's; the guide names the
  legitimate-interest case for account security and the attribution most
  free databases require.

### Composition

- **RFC 0001.** The action challenge lists `deviceKeyApproval` under the
  rule above, never at PhishingResistant. `/action-confirmations/verify`
  accepts an approval proof only when bound to its challenge, as for device
  keys. `ActionConfirmationEndpoints.MethodName` maps it.
- **RFC 0002 remembered factors.** Never offered or issued after an
  approval, and a grant never stands in for one. The rationale is RFC
  0006's: a remembered browser after a phone approval would let one relayed
  approval last for the grant's lifetime.
- **RFC 0002 access rules.** A `RequireMultiFactor` outcome at login offers
  the approval on the browser for a subject whose key is allowed; a `Deny`
  still answers after the factor.
- **Zone step-up.** Unchanged.
- **Tenant MFA.** `RequireTasselliTenantMfaAsync` counts an allowed approval
  for a browser session's compliance under the tenant's policy; the session
  level is still checked.
- **Recovery.** Unchanged. RFC 0006 already issues recovery codes when the
  key is the only factor under required MFA, the only case where the approval
  becomes the browser's login factor; the login offers `recovery` beside
  it. A lost phone leaves the web with recovery codes, as before.
- **Revoke-all.** Ends sessions and refuses open approvals of the subject.
- **Impersonation.** Refused on every route.

### Wire changes

- Login `SecondFactorRequired.methods` and the action challenge `methods`
  may list `deviceKeyApproval`, browser only. `/state` `stepUp.methods` lists
  it on a browser session under the rule above, and `mfa.allowedFactors`
  may list it.
- `factorElsewhere` is no longer set where the approval is allowed: the
  factor is now usable here.
- `deviceKeyApproval` never reaches a native client, and `deviceKey` still
  never reaches a browser.
- New 202 answers on the two completion routes.

### Errors

New codes, mapped in the identity route table:

| Situation | Code | Status |
| --- | --- | --- |
| Feature off, method not allowed or not offered, wrong profile, no key of this client | `Authentication.MethodUnavailable` | 403 |
| Unknown, foreign, expired-at-open or already claimed approval; wrong requester binding; bad signature | `Authentication.InvalidProof` | 400 |
| Wrong number, attempts left | `Authentication.ApprovalMismatch` (new) | 400 |
| Refused in the app, by mismatch, or replaced by a newer code | `Authentication.ApprovalRefused` (new) | 409 |
| Expired while the browser polls | `Authentication.ApprovalExpired` (new) | 409 |
| Begin limit | `Authentication.AttemptsExceeded` | 429 |

The browser learns refused or expired, never the reason or anything about
the phone.

### Audit, detection and metrics

Audit codes: `Authentication.DeviceKeyApproved` (app completion),
`Authentication.DeviceKeyApprovalRefused` (refuse with `cancelled`, or
mismatch) and `Authentication.DeviceKeyApprovalReported` (`notMe`). The
browser's redemption is audited by the existing login and step-up rows with
method `DeviceKeyApproval`. Begin is not audited: it needs no factor and
would let a password holder fill the account's audit.

| Rule | Severity |
| --- | --- |
| `tasselli.device-key-approval.reported` (the person answered "This wasn't me") | High |
| `tasselli.device-key-approval.mismatch` (number attempts exhausted) | Medium |
| `tasselli.device-key-approval.foreign` (a code opened by a session of another subject) | Low |

`reported` means the password is very likely known to someone else; the
guide tells products to prompt a password change. Counters:
`tasselli.device_key_approval.requests{purpose}`,
`tasselli.device_key_approval.outcomes{purpose,outcome}` with outcome
`approved`, `redeemed`, `refused`, `reported`, `mismatch`, `expired`, and
`tasselli.device_key_approval.location{outcome}` with `resolved`, `none`,
`failed`, counted only with a resolver. No subject, key, approval id or location in tags or logs.

### Limits

- Begin: `BeginLimit` per subject (20 an hour) and the continuation's 5
  attempts at sign-in; one open approval per continuation or session.
- App: `MaximumNumberAttempts` per approval, `MaximumAttempts` for
  signatures, the host's HTTP limiter.
- Polls: a few key lookups each, the approval, the account and the pointer
  among them, answered with `retryAfterSeconds`; the host's
  HTTP limiter bounds them. A Kit that polls faster than the hint is a bug,
  not an attack surface beyond any authenticated read.

### Persistence and erasure

Approvals are challenge rows, so no table and no migration. Store
members on `IStrongAuthenticationStore`:

- `UpdateChallengeAsync(challenge, expectedVersion)`, a version-guarded
  payload rewrite for the state moves;
- `PurgeChallengesAsync`, from the standalone purge fix.

Expired approval rows are deleted by the standalone challenge purge fix,
which this RFC depends on; 0.35.0 never deletes expired challenge rows.

Subject erasure already deletes the subject's challenge rows
(`EfSubjectErasure.cs:458-477`), so it covers approvals and their location.

### Kit

The Kit is the SvelteKit companion; the browser side of this RFC lives
there. In the Kit repository (0.6.0):

- BFF: ceremony entries for the four browser routes beside the TOTP and
  passkey ones (`packages/tasselli-sveltekit-bff/src/ceremonies.ts:371-412`),
  with the 202 passed through. The approval id reaches the browser by
  design, since the QR code carries it; redeeming it needs the requester's
  binding, which the BFF holds. The
  continuation factor list (`:1059`) and the challenge method filter
  (`:1542-1545`) admit `deviceKeyApproval`.
- UI: the second-factor screen of `AuthFlow.svelte` and `StepUpDialog.svelte`
  show the QR code through the host's `QrRenderer`
  (`packages/tasselli-sveltekit-ui/src/context.ts:49-55`; the Kit ships no
  encoder, so no new dependency), the number in large type and in an
  `aria-live` region, the status (`pending`, then "Continue on your phone"),
  a countdown, "New code" and "Cancel". On a narrow or touch screen, an
  "Open in the app" link replaces the code. Without a renderer the link is
  shown alone.
- Polling: every `retryAfterSeconds`, slower while the tab is hidden, stopped
  at expiry, refusal or unmount; no polling from more than one tab per
  approval.
- Account changes use RFC 0010's Kit support; the approval is one more
  method for its `accountChange` step-up.
- The `factorElsewhere` copy stays for hosts that do not allow the approval.

Kit 0.6.0 drops unknown challenge methods and rejects a challenge whose
methods are all unknown (`ceremonies.ts:1542-1545`). A host must therefore
enable the approval only with a Kit that speaks it; with an older Kit, a
subject whose only method is the approval gets a Kit error instead of the
`factorElsewhere` hint.

### Native app guidance

The guide gets an approval section with Swift and Kotlin samples: scan or
receive the link, check the prefix, call open, show the server's details,
take the number, call begin, check the message lines listed above, sign
behind the biometric prompt (the prompt text names the purpose and origin),
call complete. "This wasn't me" is a first-class button, not a menu item.


### Migration notes

Tasselli is 0.x. These go in the changelog:

- `StrongAuthenticationMethods` gains `DeviceKeyApproval`, and
  `AuthenticationPurpose` gains `DeviceKeyApproval`.
- `IStrongAuthenticationStore` gains `UpdateChallengeAsync`, and needs
  `PurgeChallengesAsync` from the standalone purge fix. A host store must
  implement both before it registers the approval.
- A host `IStrongAuthenticationAuthority` that builds its own policies must
  include `DeviceKeyApproval` in browser step-up methods, or the approval
  answers `MethodUnavailable` on that host.
- `factorElsewhere` disappears where the approval is allowed.
- Registration needs RFC 0010 `FreshFactor`.
- The Kit version note in [Kit](#kit).

### Test plan

- Unit: the message writer against a fixed vector; the number draw range;
  option validation; the link builder; location coarsening and the address
  filter (each special range, the BFF rule).
- Service over the memory store with `ManualClock`: every state move,
  including races (two app sessions opening one code, a refuse racing an
  approve, a poll racing a refuse, a new begin racing an approve); number
  attempts; expiry at each state; requester binding mismatch; foreign
  subject, authority and application; terminal states without location.
- Policy: the counting table for each cell, with each MFA source (global,
  role, tenant through a policy provider, RFC 0002 `RequireMultiFactor`),
  allowed and not; never offered at PhishingResistant; `factorElsewhere`
  exactly where RFC 0006 sets it and the approval is not allowed.
- Account changes: start fails without RFC 0010 `FreshFactor`; a policy
  provider returning `Session` for a subject or tenant is treated as
  `FreshFactor` while approvals are registered; an
  approval sign-in session cannot change the password or factors without a
  proof; an `accountChange` approval proof meets a MultiFactor change level
  and fails a PhishingResistant one; the app sees purpose
  `account-change`.
- Login: continuation attempts spent per code, replay with the same `requestId`
  answered before the approval is touched, a lost step-up answer spending the
  approval, a blocked subject told after the approval, no remembered factor.
- EF store: the update under concurrency (exactly one winner per move),
  erasure of approval rows. The purge and its sweep are tested in their own
  fix.
- HTTP: golden shapes of the eight routes and the 202; no
  `deviceKeyApproval` on a native answer and no `deviceKey` on a browser
  answer.
- Logs, metrics and audit: no location, approval id, credential id or key
  id (test sink).


### Delivery plan

After RFC 0010 and the standalone challenge purge fix, one commit per slice,
in a release chosen at acceptance:

1. Contracts: method, purpose, options, the message writer with its
   vector, `UpdateChallengeAsync`.
2. Service: the approval state machine and the app operations.
3. Policy: browser counting and `factorElsewhere`.
4. Login and step-up routes, polling and app routes, with HTTP tests.
5. Audit codes, signals and counters; the guide sections, with the Italian
   copy and the changelog.
6. Last and optional, the location port. It can ship in a later release
   without a wire change, since the app already handles "unavailable".

The Kit change ships in the Kit release that pairs with it.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| QR consent phishing | An attacker with the password starts a sign-in and gets the victim to scan the attacker's code ("scan to verify your account") | The app shows purpose, origin, approximate location and time from the server; the number must be typed; the password is still needed for sign-in. Not prevented: a convincing page can relay both the code and the number. MultiFactor, not phishing resistant. |
| Real-time relay | A phishing proxy relays the password, the QR code and the number | Not prevented, as with TOTP and any app approval. The location is the only tell and is weak. Passkeys are the answer; the guide says so. |
| Relay to persistence or takeover | A relayed approval is used to change the password, enroll the attacker's factor or regenerate recovery codes | RFC 0010 `FreshFactor`, required at start: a second, purpose-bound proof; the app shows an `account-change` approval distinctly. A determined relay can still ask for a second scan. |
| Replay | A captured signature or approval id is used again | Single-use row consumed by a version-guarded update at redemption; the message names the approval, the approver binding and the requester binding; redemption needs the requester's binding. |
| Leaked code | A screenshot, a screen share or a shoulder surfer sees the QR code | Opening needs a native session of the same subject holding a key; the number and the biometric are still needed; the first opener claims the approval. |
| Approval fatigue | Repeated prompts until the person accepts one | No push in this RFC: nothing reaches the phone unless the person scans. |
| Brute force of the number | A modified app tries numbers | `MaximumNumberAttempts` (3) then refusal, and the mismatch signal. The app is the victim's own, behind their key. |
| Begin abuse | A password holder creates approvals in a loop | Per-subject begin limit, continuation attempts, one open approval per continuation, no audit row per begin. |
| Cross-subject, cross-tenant or cross-authority use | A code of one account is opened by a session of another, or a multi-host app sends it to the wrong host | Open requires equal subject, authority and application and answers as an unknown id otherwise; the app only talks to the host it holds the account with; tenant policy decides whether the approval is allowed and the tenant check still runs on use. |
| Location spoofing | The requester sends a position, or rents an address near the victim | Only the server-observed address is used; the browser-reported position never is. Renting a nearby address defeats the tell, which is documented. |
| Wrong location from a BFF | The app shows the BFF's data center | With the BFF forwarding on, no location without an authenticated address. With it off, the host cannot tell the BFF from a browser and must turn it on, as the guide says. |
| Location lookup outage | The resolver fails or hangs | Fails open to "unavailable" after a 1 second timeout; counted. It is display, not a control. |
| Downgrade by client choice | A password holder uses a browser to escape the device key | The browser now gets a method only where MultiFactor is already asked, and only through a signature on the owning client. RFC 0006's protections for native clients are unchanged. |
| Signing oracle | The key signs an approval message that means something else | A distinct domain line and the app's checks before signing; RFC 0006 messages and approval messages can never be confused. |
| Enumeration | Learning that an account has a device key or an app | Login lists the method only after the password; the browser learns only pending, opened, refused, expired or the result. |
| Stolen unlocked phone | Someone with the phone approves | The per-use biometric of RFC 0006; `reported` and the audit row show each approval. |

A session signed in through an approval is MultiFactor for every guard
other than RFC 0010's account changes. Products should protect their
sensitive actions with RFC 0001 action confirmation at PhishingResistant,
which an approval never meets.

An unauthenticated caller reaches only the login routes, which need a
continuation from a verified password. The app routes need a native session
of a listed client and a key. What an attacker controls is the body, the
QR code a victim scans and the timing within `Lifetime`.


## Drawbacks

- It reopens, on purpose, the boundary RFC 0006 drew: the key now raises a
  session on another client. The exception is narrow, but every policy
  decision gains a browser case.
- It can be relayed. Products may present it as stronger than it is; the
  copy and the guide must not call it phishing resistant. Where RFC 0008
  works, it is the better path.
- It needs two devices and a camera. That is hard for people without a
  second device, people with low vision, and people using the web on the
  phone that holds the app. The link covers that last case only when the
  product app handles it.
- The location costs a database licence and a privacy notice, and is wrong
  often enough to teach people to ignore it.
- Polling load: a sign-in takes about 30 to 60 reads.

## Rationale and alternatives

- **RFC 0008 alone.** Phishing resistant, but it leaves the gaps listed in
  the summary, and every product needs a passkey provider.
- **Count the device key on every client.** This removes RFC 0006's
  protection against a stolen password used on another client. Rejected.
- **Number matching without a QR code (pull).** The app lists the subject's
  open approvals and the person types the number. It works with no camera
  and on the same device, with the same relay exposure. Kept as a future
  carrier; the number is what makes it safe.
- **A QR code without the number.** The scan already proves the phone saw
  the screen, so the number adds little. Kept for attention and for later
  carriers (see [The number](#the-number)).
- **A code shown in the app and typed in the browser.** The app cannot
  show what it approves. Rejected.
- **The app mints the browser's session.** This would need the browser's
  binding on the phone. Rejected.
- **A stream instead of polling.** No identity route streams today.
- **Signing the location.** It is personal data in a signed artifact.
  Rejected.
- **A per-feature `manage` purpose for account changes.** This was in an
  earlier draft. Replaced by RFC 0010, which covers every factor.
- **Email or SMS codes.** Weaker, and often disallowed by the same policy.

## Prior art

- [Microsoft Authenticator number matching](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-number-match):
  the browser shows a number, the app asks for it, with application and
  location context.
- Duo Verified Push: a typed code from the login screen, for the same
  reason.
- [OWASP QRLJacking](https://owasp.org/www-community/attacks/Qrljacking): QR
  login hijacking, the reason an approval is never a sign-in on its own.
- [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html),
  out-of-band authenticators: a secret moved from the primary channel to the
  out-of-band device by the person.

- [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/) and CTAP 2.2
  hybrid ([FIDO specifications](https://fidoalliance.org/specifications/)):
  a QR code, a Bluetooth proximity check and an origin-bound assertion.
  That is what this design lacks and RFC 0008 uses.

## Unresolved questions

Accepted on 2026-12-22 with the recommendation of each question below. RFC 0010
shipped in 0.36.0, so the target is the release after 0.38.0.

- **Number matching in a QR-only flow.** Recommendation: keep it.
- **An option to ask for the approval at every browser login.**
  Recommendation: no. It would need the RFC 0006 recovery code rule
  extended to every key holder first.
- **A "same network as this phone" hint.** It is cheap to compute from the
  two address partitions, but often false on cellular. Recommendation:
  defer.
- **Lifetime.** Two minutes, refreshable with a new code. Recommendation:
  measure with real people before release.
- **Target version.** Recommendation: not scheduled until RFC 0010 is
  accepted.

## Future possibilities

- Push and pull carriers for the same approval, with a separate decision on
  who operates push for self-hosted hosts.
- A reference authenticator app for several hosts. It must be listed by each
  host as a native client, holds a session and a key per host, and backs up
  the account list but never the keys, so a phone change means a recovery
  per host. Its trust model (one published binary approved by every host)
  needs its own RFC, possibly with a key-only approver route that needs no
  session.
- Approval of a second native client by the first, for "add your tablet".
- A proximity check (Bluetooth or local network) that would bring the
  approval closer to phishing resistance.

