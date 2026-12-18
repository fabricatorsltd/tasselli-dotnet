# RFC 0010: Fresh factor for password change and factor management

- Status: Proposed
- Target version: Not scheduled
- Created: 2026-12-17
- Discussion: [#17](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/17)
- Tracking issue: None
- Supersedes: None
- Superseded by: None

## Summary

This RFC adds an opt-in mode that changes what authorizes an "account
change": changing the password, enrolling or removing a factor, or
regenerating recovery codes. In that mode, an account change needs a step-up
proof made for that purpose moments before. The authentication that opened
the session no longer counts, however fresh.

The proof must be MultiFactor when the subject has a factor. Removing a
factor needs a proof at least as strong as the factor being removed, so a
TOTP code cannot remove a passkey.

Today a fresh session of the right level is enough for factor management,
and the password change needs only the current password and a session. A
relayed MultiFactor login (TOTP, or the approval of
[RFC 0011](0011-device-key-qr-approval.md)) is therefore an account
takeover. So is a stolen session cookie plus a saved password.

The mode is off by default, like every Tasselli feature. RFC 0011 requires
it, and [RFC 0008](0008-app-attested-passkeys.md) benefits from it.

## Motivation

What authorizes an account change today:

- **Factor management** runs `ManagementAsync`
  (`src/Tasselli.Authentication/StrongAuthenticationService.cs:2000-2075`).
  It accepts the actor's own assurance when `Manages` holds (`:2106-2124`):
  `AuthenticatedAt` within `StepUpMaximumAge` (10 minutes by default,
  `TasselliIdentityOptions.cs:153`), the level met, and the security version
  current. A proof in `X-Tasselli-Step-Up` only raises the actor when the
  session alone does not pass. `AcceptTasselliStepUp` redeems that proof
  (`src/Tasselli.Authentication.AspNetCore/TasselliAssurance.cs:149`,
  redemption at `:619`).
- **`POST /password`** (`LoginEndpoints.cs:252-255`) has no step-up
  convention. `PasswordCredentialService.ChangePasswordAsync`
  (`src/Tasselli.Authentication/PasswordCredentialService.cs:220-260`)
  checks the current password and refuses only an actor of assurance `None`.
- **The actor** carries subject, binding, `AuthenticatedAt`, `Assurance`,
  elevation, impersonator and client. It carries no method
  (`src/Tasselli.Application/Security/StrongAuthentication/AuthenticationModels.cs:87-110`),
  and the host's authority builds it.

There are three ways in, all real:

1. **Relayed login.** A phishing proxy relays the password and a TOTP code.
   The attacker's session is MultiFactor and stays fresh for ten minutes.
   In that window it removes the person's factors, enrolls its own,
   regenerates the recovery codes and changes the password. The person
   cannot sign in again. Recovery codes do not help either, since a recovery
   login still needs the password. The same holds for any MultiFactor
   method that can be relayed.
2. **Stolen session.** Infostealer malware copies the session cookies and
   the passwords the browser saved. With a session younger than ten minutes
   it manages factors. With any session, of any age, it changes the
   password, because that route checks the current password and not
   freshness.
3. **Remembered factor.** An RFC 0002 remembered session reports
   MultiFactor although no factor was used at that login
   (`SessionModels.cs:110-125`). Its `AuthenticatedAt` is the older of the
   two instants, so it is rarely fresh, but nothing in the rule says it
   must never count.

A fresh, purpose-bound proof does not stop a determined real-time relay of
a factor that can be relayed: the phishing page can ask for a second code.
It does three things:

- the relay must ask twice, at a moment the person did not expect;
- for a subject with a factor, a stolen cookie and password are no longer
  enough;
- removing a passkey needs a passkey proof. An attacker who relays a
  MultiFactor proof can still enroll a passkey of its own and use it.
  Because of the cooldown below, that new passkey cannot remove the
  victim's passkey for 24 hours, and the enrollment notification reaches
  the victim inside that window.

## Guide-level explanation

### Terms

- **Account change:** `POST /password`, factor enrollment (TOTP, passkey,
  device key, and the RFC 0008 app enrollment), factor removal, and
  recovery code regeneration. Renaming a factor is not an account change.
- **Account change proof:** a step-up proof begun with
  `purpose: "accountChange"`, at most `AccountChange.MaximumAge` old (5
  minutes by default), redeemed once by an account change route.
- **Change level:** the level the proof must reach.

  | Operation | Subject without a factor | Subject with a factor |
  | --- | --- | --- |
  | Enroll a factor | Primary (the bootstrap rule) | MultiFactor |
  | Regenerate recovery codes | (none to regenerate) | MultiFactor |
  | Change the password | the current password (Primary) | MultiFactor |
  | Remove a factor | (none to remove) | the removed factor's level |

  The removed factor's level is PhishingResistant for a user-verified
  passkey that counts under the subject's policy (with RFC 0008 under
  `AppAttested`, an app-attested one). It is MultiFactor for TOTP, a device
  key, or a passkey that does not count. The host can lower removal to
  MultiFactor with `RemovalLevel = MultiFactor`.

### Turn it on

```csharp
builder.Services.AddTasselliIdentity(options =>
{
    options.AccountChange.Mode = AccountChangeMode.FreshFactor;  // default: Session
    // options.AccountChange.MaximumAge = TimeSpan.FromMinutes(5);
    // options.AccountChange.RemovalLevel = AccountChangeRemovalLevel.MatchRemoved;  // or MultiFactor
});
```

A host that sets nothing sees no change. The guides recommend
`FreshFactor` to every host that has factors.

### What the person sees

1. They open the security page and choose "Change password" or "Remove this
   passkey".
2. The page asks for a factor, with the words "Confirm it is you to change
   your account". This can be their passkey, a code, or a phone approval.
3. The change goes through.

A second change within five minutes asks again: one proof covers one
change.

If they lost the phone that held their passkey, they can still enroll a new
passkey with their TOTP code (MultiFactor) and use it at once. Removing the
lost passkey with the new one waits for the cooldown, 24 hours by default.
The same delay stops an attacker who enrolled its own passkey through a
relayed code from removing theirs.

## Reference-level explanation

Not implemented. Line references are to the 0.35.0 release.

Out of scope:

- email or login name changes (Tasselli has no such route);
- staff operations (`ResetFactorsAsync`);
- password reset by email, which has its own token.

### Decisions

1. In `FreshFactor` mode, only an account change proof authorizes an account
   change. These never count, however fresh:
   - the session's own authentication;
   - an elevation window (`/elevate`);
   - an RFC 0002 remembered session.
2. The proof is purpose-bound.
   - `AuthenticationCompletion` gains `AccountChange`.
   - Account change routes accept only such proofs, and other consumers
     refuse them unspent (see [Redemption](#redemption)).
   - One proof covers one change.
3. Change levels follow the table above:
   - MultiFactor for enrollment, recovery codes and the password change;
   - the removed factor's level for a removal.

   Enrollment never needs more than MultiFactor, so losing the strongest
   factor never blocks adding a replacement.
4. Unchanged:
   - the bootstrap rule (a first factor at Primary);
   - Recovery factor replacement, which is off by default
     (`AllowRecoveryFactorReplacement`, `IdentityPolicyContracts.cs:62-63`);
   - staff reset;
   - impersonation refusal;
   - the last-factor guard.
5. A `PasswordChangeRequired` restricted session may begin and complete a
   step-up, but only with `purpose: "accountChange"`. Today the step-up
   routes admit only `SetupKinds` (`TasselliIdentityRouteOptions.cs:20-25`;
   `IdentityEndpoints.cs:847`, `:872`, `:895`), which would deadlock the
   forced change.
6. No new actor member. The rule never reads the session's login method;
   it reads the redeemed proof, which already carries its method and
   assurance.
7. A recent factor cooldown (24 hours by default) stops a newly enrolled
   factor from removing an older factor stronger than the proof that
   enrolled it (see [Recent factor cooldown](#recent-factor-cooldown)).
8. Opt-in. `Session` stays the default; making `FreshFactor` the default is
   left to the maintainer (see [Unresolved questions](#unresolved-questions)).

### Options

```csharp
public enum AccountChangeMode { Session = 0, FreshFactor = 1 }
public enum AccountChangeRemovalLevel { MatchRemoved = 0, MultiFactor = 1 }

public sealed class TasselliAccountChangeOptions
{
    public AccountChangeMode Mode { get; set; }                          // Session
    public AccountChangeRemovalLevel RemovalLevel { get; set; }          // MatchRemoved
    public TimeSpan MaximumAge { get; set; } = TimeSpan.FromMinutes(5);  // 1 to 10 minutes, at most StepUpMaximumAge
    public TimeSpan RecentFactorCooldown { get; set; } = TimeSpan.FromHours(24); // 1 hour to 7 days, or Zero as an explicit opt-out
    public DateTimeOffset? SignalAfter { get; set; }                     // null: the refusal signal is off; ignored in Session mode
}
```

`TasselliIdentityOptions.AccountChange` holds these options and gives the
default. `IIdentityPolicyProvider` may return `MfaPolicy.AccountChange`
(`Mode` and `RemovalLevel`) per subject or tenant. When RFC 0011 approvals
are registered, the evaluator clamps the result to `FreshFactor`: a
`Session` result from the provider is treated as `FreshFactor`.

### The proof

- **Begin routes.** Every step-up begin route accepts an optional
  `purpose: "accountChange"`: `/step-up/totp`, `/step-up/passkey`,
  `/step-up/device-key`, and RFC 0011's approval.
  - The purpose cannot be combined with an RFC 0001 action.
  - The challenge records it, and the completion minted by `TicketAsync`
    (`StrongAuthenticationService.cs:1804`) sets `AccountChange = true`.
  - These routes also admit `PasswordChangeRequired` sessions, for this
    purpose only. Any other purpose from such a session answers 403
    `Authentication.SessionRestricted`.
- **Reauthentication routes.** `/reauthentication/password` and external
  reauthentication accept the same purpose. They mint a Primary account
  change proof, which meets only Primary change levels.
- **Device key message.** An RFC 0006 device key message for an account
  change keeps `purpose:step-up`. The native app knows why it asked, and
  the message format does not change.

### Redemption

Account change routes carry new route metadata, `AccountChangeRoute`, which
is set by Tasselli on its own routes:

- `POST /password`
- the enrollment begin and complete routes
- `DELETE /factors/{id}`
- `POST /factors/recovery-codes`

The generic `AcceptTasselliStepUp` convention that hosts put on their own
endpoints keeps its meaning.

On a request with `AccountChangeRoute` in `FreshFactor` mode, the step-up
header is redeemed through a new path, `RedeemAccountChangeAsync`:

- It accepts only `AccountChange` proofs and does not compare against the
  session's assurance. Today's `RedeemStepUpAsync` drops a proof below the
  session's own assurance (`StrongAuthenticationService.cs:1274-1295`).
  Here the session's assurance does not count, so the comparison would be
  meaningless.
- A proof that is valid, unexpired and bound to this session is spent at
  redemption, whatever its level. The level and age check comes after, so
  a too-weak or too-old proof is spent and the change is refused. The
  client must begin a new proof at the level the error names.
- Every other consumer refuses an `AccountChange` proof with 400
  `Authentication.InvalidProof` and does not spend it:
  - `AcceptTasselliStepUp` on host endpoints (`TasselliAssurance.cs:619`);
  - `/elevate` (`SessionEndpoints.cs:853`);
  - action verification (`ActionConfirmationEndpoints.cs:279`);
  - the access step-up point (`StepUpAccess.cs:910`).
- Enrollment is two calls. The enrollment begin calls
  `RedeemAccountChangeAsync` and records the redeemed account change proof
  directly on the enrollment challenge. It does not rely on the step-up
  overlay: today's begin (`StrongAuthenticationService.cs:2079-2098`)
  records the proof that the overlay applied to a raised actor, and
  `RedeemAccountChangeAsync` raises no actor. The completion accepts the
  recorded proof through `CarriedAsync` (`:2145`), with the same level and
  age check. The completion needs no second proof.

### The check

In `FreshFactor` mode, `ManagementAsync` and `ChangePasswordAsync` replace
the session test with these checks:

1. An account change proof was redeemed for this request, or carried from
   the enrollment begin. It is bound to this session and to the current
   security version.
2. Its `AuthenticatedAt` is within `MaximumAge`.
3. Its assurance meets the change level of the operation. For a removal,
   the level is computed from the removed factor and the subject's policy
   (`AuthenticationFactorState`, `AuthenticationPolicyEvaluator.cs:10-36`,
   and RFC 0008's provenance).
4. The bootstrap and Recovery replacement paths keep their rules.

When there is no proof, or a weaker one, the answer is 401
`Authentication.AccountChangeProofRequired`. A new error record,
`AccountChangeProofRequiredError(level, methods)`, lists the level and the
methods that can meet it on this client, like the RFC 0001 challenge. A
client never has to guess which step-up to begin.

The rule never assumes that a passkey is reachable from this browser. A
synced or app passkey may not be (for example Firefox on Linux, which has
no hybrid). That is why only the removal of a passkey asks
PhishingResistant, and nothing else does. A person who cannot reach a
passkey from this browser can enroll a replacement and change the password
here, and can remove the passkey from a client that reaches one.

### Recent factor cooldown

`MatchRemoved` alone can be bypassed through enrollment. A relayed
MultiFactor proof can enroll the attacker's own passkey. That passkey then
gives a PhishingResistant proof, which would meet the level needed to
remove the victim's passkey. The cooldown closes this chain:

- A factor is within its cooldown while `now` is earlier than its
  `CooldownStartsAt` plus `RecentFactorCooldown` (24 hours by default).
- A proof from a factor within its cooldown cannot remove another factor
  whose level is above that factor's `EnrollmentAssurance`. Such a removal
  answers 409 `Authentication.RecentFactorCooldown`, with `availableAt`.
- The cooldown is inherited along a chain of enrollments, so it cannot be
  laundered. Say factor B is enrolled with a proof from factor A while A is
  within its cooldown. Then B's `EnrollmentAssurance` is the lower of the
  proof's level and A's `EnrollmentAssurance`. B's `CooldownStartsAt` is
  A's, so the chain neither resets the clock nor extends it.
  - Example: a relayed TOTP proof enrolls passkey A (MultiFactor). A's
    PhishingResistant proof enrolls passkey B. B is stored as MultiFactor,
    with A's start time, and cannot remove the victim's passkey before A's
    window ends.
- When the proving factor is outside its cooldown, the new factor gets the
  proof's level and starts its own cooldown at enrollment.
- The Recovery factor replacement path
  (`AllowRecoveryFactorReplacement`) is exempt. A Recovery session that
  enrolls a replacement and then removes the lost factor authorizes the
  removal itself; no proof from the new factor is involved. It also sets
  the new factor's `EnrollmentAssurance` to Recovery, so a proof from that
  factor still waits for the cooldown.
- Enrollment, the password change and recovery codes are not affected.
  Neither is using the new factor for sign-in, step-up or actions.
- The cooldown is set per host, and per subject or tenant through
  `MfaPolicy.AccountChange`. `TimeSpan.Zero` turns it off and must be set
  explicitly; the guide says what that reopens.
- `FactorEnrolled` reaches the person inside the window. The guide tells
  products to notify every enrollment by email or push.

The enrollment provenance lives in the protected account payload, with no
new column and no migration:

- TOTP, passkey and device key credentials (`AuthenticationModels.cs:152`,
  `:132`, `:168`) already hold `CreatedAt`.
- Each credential gains `EnrollmentAssurance` and `CooldownStartsAt`, set
  at enrollment as above.
  - For a bootstrap enrollment, `EnrollmentAssurance` is the session level
    and `CooldownStartsAt` is the enrollment time.
  - A credential written before this release has neither and is treated as
    outside any cooldown.
- `AuthenticationCompletion` gains `FactorId`, the id of the credential
  that produced the proof, so the check knows which factor is removing
  which.

Recovery codes carry the same provenance. Without it the Recovery exemption
reopens the chain where `AllowRecoveryFactorReplacement` is on, which is
exactly where RFC 0008 `AppAttested` is deployed. The attack: a relayed
MultiFactor proof regenerates the recovery codes; the attacker signs in with
the password and a new code; the Recovery session then enrolls the
attacker's passkey and removes the victim's.

- `AuthenticationAccount` (`AuthenticationModels.cs:244`, beside
  `RecoveryHashes`) gains `RecoveryIssuedAt`, `RecoveryIssueAssurance` and
  `RecoveryCooldownStartsAt`, set when codes are generated or regenerated.
  - They take the level and start of the authorizing proof, with the same
    chain inheritance as a factor: the proving factor's values while it is
    within its cooldown.
  - Codes issued in a bootstrap or first-factor commit, and codes issued
    before this release, have none and count as old.
- A Recovery session signed in with a code from a set still within its
  cooldown cannot remove a factor whose level is above
  `RecoveryIssueAssurance` until `RecoveryCooldownStartsAt` plus
  `RecentFactorCooldown`. It answers 409 `Authentication.RecentFactorCooldown`
  with `availableAt`. Enrolling a replacement stays allowed.
- Persistence: the members live in the protected account payload, so no
  column and no migration. The session needs no new member: the check reads
  the account's current values when the Recovery session tries a removal.

A `PasswordChangeRequired` session changes the password with an account
change proof, like any other session. Its restricted step-up (decision 5)
lets it get one.

### Composition

- **RFC 0001.** Unchanged. An action proof never authorizes an account
  change, and an account change proof never confirms an action.
- **RFC 0002.** Remembered sessions and zone step-up never count. A `StepUp`
  access rule's floor still applies to the proof.
- **RFC 0006.** Device key enrollment and removal are account changes. On
  the owning client, a device key proof meets MultiFactor.
- **RFC 0008.** Under `AppAttested`, removing an app-attested passkey asks
  PhishingResistant. A ceremony passkey there counts for nothing, so
  removing it asks MultiFactor.
- **RFC 0011.** An approval proof begun with `accountChange` is an account
  change proof at MultiFactor, and the app shows that purpose. RFC 0011
  requires `FreshFactor` in two places:
  - its registration fails at start when the options say `Session`;
  - the evaluator treats a `Session` result from an `IIdentityPolicyProvider`
    as `FreshFactor` whenever approvals are registered, so no subject or
    tenant can opt out.
- **Native clients.** The same routes and proofs; the native app shows its
  own confirmation screen.

### Wire changes and errors

- An optional `purpose` field on the step-up and reauthentication begin
  routes.
- `PasswordChangeRequired` sessions may now use the step-up routes, for
  this purpose only.
- A new error, `Authentication.AccountChangeProofRequired` (401), with
  `{level, methods}`.
- A new error, `Authentication.RecentFactorCooldown` (409), with
  `{availableAt}`.
- `/state` gains `accountChange: {mode, removalLevel, maximumAgeSeconds}`,
  written only in `FreshFactor` mode, so a client can ask for the proof
  before the first refusal.

### Audit, detection and metrics

- **Audit.** The existing factor and password audit codes stay. Each account
  change audit row records the proof method; rows remain code-only, so the
  method goes into the code detail, as RFC 0006 does.
- **Signal.** `tasselli.account-change.refused` (Low, at most one per
  subject per hour) fires when a session with no proof attempts an account
  change in `FreshFactor` mode. This is the stolen-cookie pattern.
  - It is off while `AccountChange.SignalAfter` is null and suppressed
    while that date is in the future. The host sets it when its clients
    send the proof. In `Session` mode the option is ignored, since no
    proof is asked.
  - Before that date, every client that is not yet updated would trigger
    it on every change.
- **Counter.** `tasselli.account_change.checks{operation,outcome}`.

### Kit

The Kit's security panel and password form (`SecurityPanel.svelte`, with the
step-up handler of `StepUpDialog.svelte`) work like this:

1. Before each change, begin a step-up with `purpose: "accountChange"`. The
   level and methods come from `/state` `accountChange`, or from the error.
2. Resend the change with the proof.
3. On a `PasswordChangeRequired` session, the forced password form does the
   same.

A Kit without this support shows the new error as a failed change. A host
must pair `FreshFactor` with a Kit that speaks it, as for RFC 0006.

### Migration notes

- No schema change. `AuthenticationCompletion.AccountChange` and
  `FactorId`, the credentials' `EnrollmentAssurance` and `CooldownStartsAt`,
  and the account's recovery provenance live in the protected payloads.
- `Session` mode, the default, changes nothing.
- In `FreshFactor` mode:
  - every client that changes the password or factors must send an account
    change proof, so products with their own UI must add the step-up;
  - `PasswordChangeRequired` sessions gain the purpose-limited step-up.
- A host `IStrongAuthenticationAuthority` needs no change: the rule reads
  the redeemed proof, not the actor.

### Test plan

- Each account change route in both modes, with:
  - no proof;
  - a proof without the purpose;
  - an account change proof that is too old, too weak, from another
    session, or from before a security version bump (spent, then refused);
  - a valid proof, spent after one change.
- Levels:
  - enrollment and the password change at MultiFactor with every factor
    mix;
  - removal of a passkey refused with a TOTP proof and accepted with a
    passkey proof;
  - `RemovalLevel = MultiFactor`;
  - lost phone: a subject enrolls a new passkey with TOTP and signs in with
    it at once. Removing the old passkey with it answers
    `RecentFactorCooldown` before 24 hours and succeeds after.
- Cooldown chain:
  - a relayed TOTP proof enrolls a passkey, whose proof cannot remove the
    victim's passkey within the cooldown, and can after it;
  - chain: TOTP enrolls passkey A, A enrolls passkey B, and B cannot remove
    the victim's passkey before A's cooldown ends. B carries MultiFactor
    and A's start time, and the removal succeeds after the window;
  - a passkey enrolled with a proof from a passkey outside its cooldown can
    remove another passkey at once;
  - Recovery replacement: a Recovery session with old codes enrolls a
    replacement and removes the lost factor at once; a proof from the
    replacement, within its cooldown, cannot remove a passkey;
  - recovery chain: a relayed TOTP proof regenerates the codes, a recovery
    login with a new code gets a Recovery session, and that session's
    removal of the victim's passkey is refused with `RecentFactorCooldown`
    within the window and allowed after; enrolling a replacement from it
    succeeds at once;
  - codes from a bootstrap commit, and codes written before this release,
    count as old;
  - a credential written before this release counts as old;
  - `RecentFactorCooldown = Zero` disables the check;
  - the value can be set per tenant through the policy provider.
- Enrollment carry: a proof redeemed at begin is accepted at completion
  without a second proof. It is not accepted after `MaximumAge`, nor by a
  second completion.
- Refusals elsewhere: an account change proof is refused unspent by
  `AcceptTasselliStepUp` on a host endpoint, by `/elevate`, by action
  verification and by the access step-up point.
- Never counted: a fresh MultiFactor session, an elevation window, a
  remembered session.
- `PasswordChangeRequired`:
  - the session begins and completes an `accountChange` step-up and changes
    the password;
  - it is refused any other step-up purpose;
  - nothing deadlocks.
- Policy provider:
  - mode and removal level per tenant;
  - with RFC 0011 approvals registered, a `Session` result is treated as
    `FreshFactor`.
- Unchanged: the bootstrap rule, Recovery replacement, the last-factor
  guard.
- Signal: off without `SignalAfter`, suppressed before it, raised after it.
- HTTP: the error shape, `/state` `accountChange`, and the purpose on each
  begin route.

### Delivery plan

1. Contracts: options, the completion member, the error record, the route
   metadata.
2. Service:
   - the purpose on begins;
   - `RedeemAccountChangeAsync` and the refusals in the other consumers;
   - the carry through enrollment;
   - the check in `ManagementAsync` and `ChangePasswordAsync`.
3. Routes: the metadata on Tasselli's account change routes, the
   restricted step-up for `PasswordChangeRequired`, `/state`, HTTP tests.
4. Audit, signal and counter; guides with the Italian copy; changelog.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Relayed login to takeover | A relayed TOTP or approval login changes the password and factors | A second, purpose-bound proof within five minutes. Not prevented when the person relays a second time and the change needs only MultiFactor: the password change, enrollment, recovery codes. |
| Enrollment chain | A relayed MultiFactor proof enrolls the attacker's passkey, whose PhishingResistant proof then removes the victim's passkey, directly or through further enrollments | The recent factor cooldown, inherited along the chain with the first link's level and start time: for 24 hours no factor of the chain can remove a factor above that level, and `FactorEnrolled` notifies the person. After the window, the chain succeeds if the person did nothing. |
| Recovery chain | A relayed MultiFactor proof regenerates the recovery codes; a recovery login's Recovery session enrolls the attacker's passkey and removes the victim's | Recovery code sets carry the same provenance and cooldown: within the window that session can enroll but cannot remove a factor above the level that issued the codes. |
| Stolen session cookie, subject with a factor | An infostealer replays cookies and saved passwords | No account change without a fresh factor proof. The refusal raises a signal once clients send proofs. |
| Stolen session cookie, subject without a factor | The same, for a password-only account | Not prevented: the change level is Primary, which the saved password meets. Such accounts are as strong as their password. |
| Downgrade | A TOTP proof removes the passkey | `MatchRemoved`: the proof must be a passkey's, and a passkey enrolled through a weaker proof waits for the cooldown. |
| Proof reuse | One proof spent on several changes, or on an action | Purpose-bound and single use; refused unspent elsewhere. |
| Lockout | The strongest factor is lost | Enrollment needs only MultiFactor, so a remaining factor adds a replacement. The lost factor's removal waits for the cooldown when the replacement was enrolled through a weaker proof; the lost factor is harmless meanwhile without its device. With no remaining factor, recovery codes give a Recovery session, which replaces factors only when `AllowRecoveryFactorReplacement` is on (off by default); otherwise staff reset. Both unchanged by this RFC. |
| Victim locked out of awareness | A relayed session runs revoke-others to end the victim's sessions and delay detection | Not prevented: revoke-all and revoke-others stay unproofed so a victim can always use them. `FactorEnrolled` and password change notices remain the person's signal. |
| Fail open | A host-built actor or an old client | The rule reads the redeemed proof only. A client without proofs gets refusals, never a silent pass. |

## Drawbacks

- One more prompt for every password and factor change. Products with
  their own UI must add the step-up.
- Removing a passkey needs a passkey, which surprises people who expect
  their TOTP code to be enough.
- It does not stop a determined real-time relay for changes that need only
  MultiFactor. Passkeys do.
- Opt-in, so hosts that do not read the guides keep the gap.

## Rationale and alternatives

- **Shorter `StepUpMaximumAge` only.** Narrows the window, but a relayed
  session is fresh by definition. Rejected as the fix; still a useful
  setting.
- **Strongest factor for every change.** Locks out a passkey holder who lost
  the phone, since enrollment would need the lost passkey. Rejected in
  favor of matching the removed factor.
- **A per-feature flag** (a `manage` purpose for approvals only, as an
  earlier draft of RFC 0011 had). It would protect only approval sessions
  and leave TOTP and stolen cookies open. Replaced by this RFC.
- **An actor method member.** It would let the rule exclude some login
  methods. Not needed, since login authentication never counts here.
- **Notify only.** `FactorEnrolled` events and password change emails stay
  and are recommended, but a notice after a takeover is too late.

## Prior art

- [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html),
  reauthentication and the binding of new authenticators: an authenticator
  at the account's level before a new one is bound.
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/),
  authentication and session verification: reauthentication before
  sensitive account changes.
- Large identity providers ask for a fresh second factor before changes to
  security settings.

## Unresolved questions

- **Making `FreshFactor` the default.** This is the maintainer's decision.
  Tasselli features are opt-in: a host that registers nothing sees no
  change. Flipping the default would break every product UI that changes
  the password or factors without a proof. If it is ever done, it needs a
  startup warning in `Session` mode for one minor, a deprecation note, and
  a changelog entry as a breaking change. Recommendation: keep it opt-in
  and recommend it in the guides.
- **`MatchRemoved` or `MultiFactor` as the removal default.**
  Recommendation: `MatchRemoved`.
- **Cooldown value.** 24 hours lets a person react to a notification, and
  it delays a legitimate lost-phone cleanup by a day. Shorter values weaken
  the chain defence; longer ones annoy. Recommendation: 24 hours, with a
  per-tenant override.
- **Renaming a factor.** Recommendation: not an account change; it moves no
  access.
- **One proof for several changes in one screen** (for example, enroll a
  passkey and then remove the old one). Recommendation: no; ask twice.
- **Revoke-all and revoke-others.** Recommendation: unchanged, unproofed (see
  [Security considerations](#security-considerations)).

## Future possibilities

- Email or login name change routes, when Tasselli gets them, become
  account changes.
- A product hook for its own sensitive settings (payout details, API keys)
  through the same purpose-bound proof, or through RFC 0001 action
  confirmation.
