# Integrate strong authentication and sessions

Status: backend integration supplied.
Products own their directory, trusted actor resolution, policy, deployment and
client integration; Tasselli supplies the reusable backend lifecycle.

## Methods and assurance

Passkeys use WebAuthn/FIDO2 and the native ASP.NET Core 10 verifier. Platform
biometrics or a device PIN can unlock the authenticator. The server receives
cryptographic proof and user-verification evidence, never biometric data.
Compatible roaming FIDO2 security keys use the same protocol. TOTP supports
standards-based Authenticator applications. A TOTP code is accepted in its own
30 second step and, for a code that changed while it was typed, during the first
10 seconds of the next one. A code of a step that has not started yet is
refused, so an authenticator app whose clock runs ahead must sync it. A native app can also hold a
[device key](/tasselli-dotnet/0.41.0/en/strong-authentication#device-keys), a P-256 key in the
Secure Enclave or the Android Keystore whose signature counts as MultiFactor.
Recovery
codes are one-use emergency credentials; they do not automatically establish
MFA or phishing resistance.
A device key can also
[approve a browser request](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
from the app.
Proprietary push approvals and YubiOTP remain separate integrations.

No method is enabled by default. Mandatory MFA must complete before ordinary
session issuance. CompletePrimaryLoginAsync accepts only a trusted, fresh host
actor and current policy; OIDC and magic-link verification remain with the
host unless it opts in to the login routes. Tasselli can
[verify passwords](/tasselli-dotnet/0.41.0/en/passwords) and can run password, email-link
and OIDC browser login through [opt-in routes](/tasselli-dotnet/0.41.0/en/identity-http#map-the-login-routes). Never trust a client biometric-success flag or arbitrary OIDC amr/acr.

## Register and protect the lifecycle

Compose AddStrongAuthentication, AddStrongAuthenticationStore<TContext>,
AddInteractiveSessions and AddTasselliSessionHttp, and AddNativePasskeys only when
you offer passkeys. Supply IStrongAuthenticationAuthority and
ISessionPrincipalSource with current enabled status, roles and policy, or let
[`AddTasselliIdentity`](/tasselli-dotnet/0.41.0/en/identity-http#a-complete-host-with-password-sign-in)
register both. Apply the
four authentication mappings (`AuthenticationAccountConfiguration`,
`AuthenticationCredentialConfiguration`, `AuthenticationChallengeConfiguration`,
`AuthenticationAuditConfiguration`) and both interactive-session mappings
(`InteractiveSessionConfiguration`, `InteractiveSessionTokenConfiguration`).
Passkeys need no table beyond these: they live in the account row and in
`authentication_credentials`. Own the EF migration and persist/protect shared
Data Protection keys across replicas.

Each further feature maps its own tables, listed on the page that introduces it:

- Passwords and the identity login routes: `AuthenticationPasswordConfiguration`,
  `ActionLimitConfiguration`, `LoginContinuationConfiguration`, and
  `OneTimeIntentConfiguration` with password reset ([passwords](/tasselli-dotnet/0.41.0/en/passwords)),
  and `ExternalLoginIntentConfiguration` and `OidcLoginIntentConfiguration` with
  the OIDC routes ([external login](/tasselli-dotnet/0.41.0/en/runtime-external-login)).
- Conditional access: `NetworkZoneConfiguration`, `AccessRuleConfiguration`,
  `AuthenticationAuditAccessConfiguration`,
  `AuthenticationAuditAccessSourceConfiguration` when the access context
  captures IP addresses, and with `RememberedFactor`
  `RememberedFactorConfiguration` and `AuthenticationAccountConfiguration` in
  the access store's context. The context of the strong authentication store
  maps `AuthenticationAuditAccessConfiguration` too
  ([map the tables](/tasselli-dotnet/0.41.0/en/conditional-access#map-the-tables)).
- Action confirmation: `ActionConfirmationConfiguration` and
  `AuthenticationAuditActionConfiguration`
  ([map the tables](/tasselli-dotnet/0.41.0/en/action-confirmation#map-the-tables)).
- The access chain: `ApplyTasselliAccessChainTables`
  ([audit trail](/tasselli-dotnet/0.41.0/en/audit-trail)).

UseRouting, UseCors, UseAuthentication and UseAuthorization precede
MapTasselliSessions. Select the TasselliSession authentication scheme for
product endpoints. Browser/PWA uses Secure/HttpOnly host-only access/refresh
cookies and a binding-specific X-Session-CSRF token. Capacitor uses opaque bearer
access, rotating refresh and X-Session-Binding in native secure storage. Native
requests reject cookies; profile mixing and unrelated origins are rejected.
The adapter provides no frontend or Capacitor secure-storage plugin.

A one-use completion proof becomes a session in the same transaction as proof
consumption, credentials and audit. Rotation atomically consumes and replaces the
refresh token. Same-operation retries return the encrypted short-lived original
result; conflicting or superseded requests receive 409. Late replay revokes only
the affected family. Every protected request checks authoritative state, both
epochs and current roles/policy. Refresh preserves original assurance, method,
authentication time and the absolute expiry. Ordinary factor
maintenance preserves sessions while a separate credential revision fences
pending challenges/proofs. Global revocation is explicit host policy.

The service supports revoke-others, retaining the authenticated caller's family
and credentials, plus explicit management assurance/freshness/permission policy.
Optional login metadata is disabled by default and encrypted when enabled. IP and
user agent are server-observed descriptions; consent-declared GPS/device labels
remain unverified client information. See [session policy and metadata](/tasselli-dotnet/0.41.0/en/mobile-authentication).

With the `RememberedFactor` option of
[conditional access](/tasselli-dotnet/0.41.0/en/conditional-access#forget-remembered-devices), revoking
every session of a subject (`POST /revoke-all`, `InvalidateSubjectAsync`) also
revokes every remembered device of the subject in the same transaction, and
revoke-others revokes all of them but the one the asking device presents, so "sign
out other devices" keeps that browser trusted. `RevokeOtherSessionsAsync`, called
from your own code, knows no device and revokes every grant, the caller's own
included. A decorator that wraps the EF session store and hides its interface
revokes the other sessions in revoke-others and leaves their grants; revoke-all and
the staff invalidation still revoke them inside the EF store.

The legacy IUserSessionStore/IAccessTokenIssuer stack is separate and has no
automatic migration to this opaque-token adapter. Trusted directory/security
events use idempotent InvalidateSubjectAsync; products schedule bounded pruning
without deleting unexpired replay evidence or security-event audit IDs too soon.
The same PruneSessionsAsync call also deletes expired challenges.

Nothing prunes until the host asks for it. `AddTasselliSessionPruning` does it in
the background, on every instance that calls it; without it, schedule
`PruneSessionsAsync` yourself, or the tables grow without limit:

```csharp
builder.Services.AddTasselliSessionPruning(options =>
{
    options.Interval = TimeSpan.FromMinutes(15); // the default
});
```

## User ids

A user is `AuthenticationSubject(Authority, Guid UserId)`: an
immutable Guid under one authority. Every reference to a user goes through that
id; a name, a username or an email address is a lookup or presentation attribute
of your directory, never the reference. A rename never moves a stored reference.

- `Guid.Empty` is refused everywhere (`Authentication.InvalidInput`).
- Wherever Tasselli hashes, stores or sends the id it writes the lowercase `"D"`
  text: the account key `K = SHA-256(authority 0x00 id)`, the `sub` and `act.sub`
  of a session assertion, the `tasselli:user_id` claim, the authentication state
  and the `one_time_intents.UserId` column.
- Request bodies that name a user (`userId` of a session login or an
  impersonation start) accept the `"D"`, `"N"`, `"B"`, `"P"` and `"X"` text of a
  Guid in any letter case, without surrounding whitespace, and use the canonical
  form from there on. Anything else answers `Authentication.InvalidInput`.
- Tasselli checks no Guid version: an id issued before you used the generator, or
  by a database function, is accepted.

### Issue user ids

Your product owns the user record, its lifecycle and the id. Tasselli supplies
the generator, keeps no user record and never issues ids on its own:

```csharp
// Default: random version 4. Register TasselliUserIds.TimeOrdered for version 7.
builder.Services.AddSingleton(TasselliUserIds.TimeOrdered);

public sealed class AppUsers(AppDbContext db, IUserIdGenerator ids, TimeProvider clock)
{
    public async Task<AppUser> CreateAsync(string email, CancellationToken ct)
    {
        var user = new AppUser { Id = ids.New(clock.GetUtcNow()), Email = email };
        db.Users.Add(user);
        await db.SaveChangesAsync(ct);
        return user;
    }
}
```

- Assign the id once, server side, at insert; never take it from client input, an
  import file or an identity provider claim, and never change it.
- `TasselliUserIds.Random` (the default) issues random version 4 ids, which say
  nothing about the account. `TasselliUserIds.TimeOrdered` issues version 7 ids,
  which keep B-tree inserts in order but carry the creation time to the
  millisecond in every copy of the id: URLs, exports, the `sub` of a session
  assertion, the authentication state.
- Decoy accounts draw their ids from the same registered generator, with the
  planned creation time, so a decoy id has the version and form of yours. Use one
  generator for every account you create: `TasselliUserIds.New()` always returns
  version 4, so with another generator registered create users through
  `IUserIdGenerator`, not through `New()`.
- `TasselliUserIds.Format` and `TryParse` give the canonical text and the parse
  rule above.

### Non-reuse is your product's duty

Tasselli does not detect a reused id and keeps no tombstone. Your product:

- never inserts an erased or deleted id again (a random id makes an accidental
  collision negligible, so a reuse is a defect);
- re-applies erasures from its own log after restoring a backup, and does not copy
  user rows between environments with their ids.

The [recovery after a restore](/tasselli-dotnet/0.41.0/en/recovery-after-restore) repeats those erasures, ends the sessions that
came back and keeps replaced passwords and factors out.

### Authority, identity providers and what to store

Tasselli's identity is the pair (authority, id): the account key includes the
authority, each service accepts only its configured authority, and impersonation
stays inside one authority. The id is unique within its issuer, your user table.

- An application that keeps references to users (owners, assignees, mentions, ACL
  entries) stores the id. It stores the authority beside it only when it accepts
  users of more than one issuer, for example two products with separate user
  tables sharing one application.
- Resolve a handle or an email address to the id when the reference is created,
  and render the current name from the id when it is read.
- An external identity provider subject (OIDC `sub`, an Entra `oid`) is never the
  user id. Keep it as a link `(provider, issuer, subject) -> id` that
  `ILoginProviderLinks.ResolveAsync` reads; on registration create the user with a
  fresh id from the generator. Several links may point to one id, and unlinking
  never changes it.

## Native identity and acceptance

Configure exact HTTPS browser origins, Apple team/bundle IDs, Android package
IDs and release signing-certificate fingerprints. Association endpoints serve
approved metadata on the RP host. Android native origins must match the bound
client's approved signing hash; iOS uses the approved HTTPS origin. WebView
origins are transport configuration, not implicitly trusted WebAuthn origins.

HTTP software passkey fixtures, real SQLite/PostgreSQL concurrency, rollback,
revocation and populated-schema upgrade tests establish backend behavior. Physical
Touch ID, Face ID, Windows Hello, YubiKey and actual Capacitor builds still need
product acceptance. A local biometric unlock of a stored refresh credential does
not renew authentication freshness or raise server assurance.

See [browser and Capacitor sessions](/tasselli-dotnet/0.41.0/en/mobile-authentication) for exact routes, configuration,
retry semantics, migration and deployment requirements. Next: [request security](/tasselli-dotnet/0.41.0/en/request-security)
and [documentation contract](/tasselli-dotnet/0.41.0/en/documentation).

## New-session admission

SessionPolicy.LoginRequiredAssurance adds a requirement at fresh proof exchange,
while RequiredAssurance continues to govern existing sessions and refresh. Raising
the login requirement alone preserves established sessions; changing ongoing policy
or explicit revocation remains a separate product action. Factor changes still fence
pending proofs atomically. AllowRecoverySessions explicitly admits degraded recovery
proofs; products must deny credential issuance/linking and other sensitive actions
until appropriate reauthentication. Recovery is never silently promoted to MFA.

## Replace a lost factor from a recovery session

By default a Recovery session (signed in with a recovery code) cannot manage
factors: enrollment and removal need MultiFactor and answer 401
`Authentication.StepUpRequired`. A user who lost a factor but kept a recovery
code can replace it when the host opts in with
`TasselliIdentityOptions.AllowRecoveryFactorReplacement`, or per subject with
`MfaPolicy.AllowRecoveryFactorReplacement` from an `IIdentityPolicyProvider`.
It applies only while `AllowRecoverySessions` is also true. In such a session the
[authentication state](/tasselli-dotnet/0.41.0/en/identity-http#read-the-authentication-state) has
`mfa.recoveryReplacement: true`, so a client can offer the replacement. It says what the
policy allows, not that the sign-in is recent enough: after `StepUpMaximumAge` the change
is refused, and the person signs in again.

`TasselliAuthenticationPolicy` then gives an actor at Recovery assurance
`EnrollFactor` and `RemoveFactor` with a required assurance of Recovery. The
service treats every factor change by a Recovery actor under a Recovery
requirement as a replacement, also when a host authority answers Recovery
itself. The rules:

- Regenerating recovery codes still needs MultiFactor.
- New factor first: a removal from the Recovery session must leave a factor
  enrolled since that session's authentication, otherwise 409
  `Authentication.FactorRequired`. The session cannot remove the factor it just
  enrolled, nor remove the lost one before enrolling a replacement. A new TOTP is
  not enough to remove the last passkey of a person with
  [no other way to sign in](/tasselli-dotnet/0.41.0/en/identity-http#keep-the-last-way-to-sign-in).
- TOTP swap: TOTP is one per account, so the Recovery session enrolls a new
  TOTP over the existing one. The challenge records the TOTP it replaces and
  the account's credential version; the completion verifies the new code and
  replaces the old TOTP in the same commit. A wrong code, an expired or
  replayed challenge, or a factor change after the begin (another completion
  included) leaves the old TOTP in place. At MultiFactor an existing TOTP
  still answers 409 `Authentication.FactorAlreadyExists`.
- A completed replacement (a Recovery removal or a TOTP swap) ends every other
  session of the subject in the same commit, whatever `FactorChangeEffect`
  says; the Recovery session stays. It needs the session id on the actor
  (`AuthenticationActor.SessionId`, set by Tasselli's session authority) and a
  store with `SupportsRevokeOthers` (the EF store when it maps the sessions);
  otherwise the security version moves and every session ends, this one too.
  A Recovery enrollment alone revokes nothing. Access tokens and refresh are
  checked against the store on every request, so the other sessions stop at
  once; a realtime connection closes at once (see Immediate close on
  revocation below) and a signed session assertion in a BFF stays valid until
  its own expiry, at most one access lifetime (`InteractiveSessionOptions.AccessLifetime`). A client
  that retries a completion after a lost response gets an error, not a second
  success: the change is already committed.
- The proof age is `StepUpMaximumAge` from the recovery sign-in, as for any
  factor change: after it the session signs in again with another code.
- With `FactorChangeEffect` RevokeAll the enrollment ends every session of the
  subject, this one included, so the lost factor is removed after a new login
  with the new factor.
- The audit rows mark the Recovery level: `Authentication.RecoveryTotpEnrolled`,
  `Authentication.RecoveryPasskeyEnrolled` and `Authentication.RecoveryFactorRemoved`
  replace `Authentication.TotpEnrolled`, `Authentication.PasskeyEnrolled` and
  `Authentication.FactorRemoved`, a TOTP swap writes one
  `Authentication.RecoveryTotpReplaced`, and the `SecurityEvent` of each
  enrollment and removal (a swap emits both) has `RecoveryReplacement` set. Tasselli forces
  no password change and sends no mail; observe the event to notify the user.

With the option on, the password plus one leaked recovery code is a full MFA
takeover: the holder enrolls a factor from the Recovery session, signs in again
at MultiFactor with it, then removes every other factor and regenerates the
recovery codes through the ordinary routes. The new-factor rule does not stop
that; it is not a security boundary. It keeps the audit trail in order (a
Recovery enrollment row always precedes a Recovery removal) and stops pure
sabotage, removing a factor from the Recovery session without adding one.
Turn the option on only when a recovery code is guarded like a full second
factor. A host authority that answers Recovery for
factor management gets the same new-factor rule and audit codes.

## Require a fresh factor for account changes

An account change is a password change (`POST /password`), a factor
enrollment (TOTP, passkey or device key), a factor removal or new recovery
codes. Renaming a factor is not one. By default a fresh session of the right
level authorizes factor management and the password change needs only the
current password, so a relayed MultiFactor login, or a stolen session cookie
with a saved password, can take the account over. `FreshFactor` mode closes
that: only a step-up proof made for the change moments before authorizes it,
and the session's own authentication, an elevation window and a remembered
session never do.

```csharp
builder.Services.AddTasselliIdentity(options =>
{
    options.AccountChange.Mode = AccountChangeMode.FreshFactor; // default: Session
    // options.AccountChange.MaximumAge = TimeSpan.FromMinutes(5);
    // options.AccountChange.RemovalLevel = AccountChangeRemovalLevel.MatchRemoved;
    // options.AccountChange.RecentFactorCooldown = TimeSpan.FromHours(24);
});
```

A host that sets nothing sees no change in its answers or its stored data:
the `accountChange` purpose stays an unknown member (400), a
`PasswordChangeRequired` session is refused on the step-up routes by the
session scheme, as before, and nothing new is written. Turn it on for every host whose
users have factors, and pair it with clients that send the proof: a client
without it gets refusals on every change. An `IIdentityPolicyProvider` may set
`Mode`, `RemovalLevel` and `RecentFactorCooldown` per subject or tenant with
`MfaPolicy.AccountChange`; null keeps the options.

The proof is an account change proof: a step-up begun with
`{"purpose": "accountChange"}` on `/step-up/totp`, `/step-up/passkey` or
`/step-up/device-key`, or a Primary one from `/reauthentication/password` or the
external reauthentication completion with the same purpose (see
[step up and enroll a factor](/tasselli-dotnet/0.41.0/en/identity-http#step-up-and-enroll-a-factor)).
The client sends it in the step-up header of the change. Rules:

- It must be younger than `MaximumAge` (1 to 10 minutes, 5 by default, never
  more than `StepUpMaximumAge`), minted for this session at the account's
  current versions.
- It covers one change: the route spends it when it redeems it, whatever its
  level and age, and refuses the change afterwards when it falls short. A
  second change asks for a new proof.
- Every other consumer refuses it unspent with 400
  `Authentication.InvalidProof`: `AcceptTasselliStepUp` and
  `RequireTasselliAssurance` on host endpoints, `/elevate`, action
  verification and the access step-up point. An account change route refuses
  a proof begun without the purpose the same way.
- An enrollment takes it at begin and records it on the challenge; the
  completion needs no second proof while the recorded proof is within
  `MaximumAge`.
- A refused change answers 401 `Authentication.AccountChangeProofRequired`
  with `level` and `methods`, the step-up methods that reach that level on
  this client, so the client knows which step-up to begin. A passkey is
  named only when one is user-verified, and a device key only on its own
  client, so a browser session of a subject whose only factor is a device
  key gets `methods: []` and must change the account from that device.

The level the proof must reach:

| Change | Subject without a factor | Subject with a factor |
| --- | --- | --- |
| Enroll a factor | the bootstrap rule: a fresh Primary session or a Primary account change proof | MultiFactor |
| New recovery codes | (none to regenerate) | MultiFactor |
| Change the password | the current password | MultiFactor |
| Remove a factor | (none to remove) | the removed factor's level |

Removing a user-verified passkey that counts for the subject asks
PhishingResistant, so a TOTP code cannot remove a passkey; removing a TOTP, a
device key or a passkey that does not count asks MultiFactor.
`RemovalLevel = AccountChangeRemovalLevel.MultiFactor` asks MultiFactor for
every removal. Enrollment never asks more than MultiFactor, so a person who
lost the phone holding the passkey enrolls a new one with a TOTP code. A host
authority that asks PhishingResistant for factor management still gets it. A
Recovery replacement session (see the section above), the last-factor guard,
[the last way to sign in](/tasselli-dotnet/0.41.0/en/identity-http#keep-the-last-way-to-sign-in) and the
staff reset keep their rules. A `PasswordChangeRequired` session may
use the step-up routes for the `accountChange` purpose only, so the forced
password change can get its proof.

A host that removes factors through the service passes its own answer about the
last way to sign in: `RemoveFactorAsync(factorId, anotherLoginMethod, ct)` runs
`anotherLoginMethod` only when the last passkey goes, and false throws
`Authentication.LastLoginMethod`. `RemoveFactorAsync(factorId, ct)` and
`ResetFactorsAsync` do not ask.

A `StrongAuthenticationService` the host resolves itself applies the same
mode whatever its authority, as Tasselli identity registers the rules with the
request's `AuthenticationActorScope`. A host route cannot carry an account
change proof to it, so in `FreshFactor` mode it refuses the changes of a
subject with a factor: use the Tasselli routes for them. The rules travel with
the scope Tasselli identity registers: a host that registers its own
`AuthenticationActorScope` after `AddTasselliIdentity` drops them, and a
service it resolves under its own authority then keeps the session rule.
Register your scope before `AddTasselliIdentity`. With `FreshFactor` in the
host options, start fails in that case unless the authority is
`TasselliHttpAuthenticationAuthority`; a subject that only the policy
provider puts in `FreshFactor` is not checked at start.

### Recent factor cooldown

A factor enrolled through a proof can be used at once for sign-in, step-up
and actions, but for `RecentFactorCooldown` (24 hours by default) a proof from
it cannot remove a factor stronger than the proof that enrolled it. Without
this, a relayed TOTP code enrolls the attacker's passkey, and that passkey's
PhishingResistant proof removes the victim's. The removal answers 409
`Authentication.RecentFactorCooldown` with `availableAt`.

- Each credential records `EnrollmentAssurance` and `CooldownStartsAt`. An
  enrollment through a factor still within its cooldown takes the lower of the
  two levels and that factor's start time, so a chain of enrollments neither
  resets nor extends the window.
- A bootstrap enrollment records the session's level; a Recovery replacement
  records Recovery, so a proof from the replacement also waits.
- A Recovery session that signed in before the current recovery codes were
  issued, with a code of a set the person has since replaced, removes no
  factor (403 `Authentication.SessionRestricted`, which no step-up or
  reauthentication lifts: sign in again with a current code); it can still
  enroll a
  replacement, which records Recovery.
- New recovery codes record the same provenance. A Recovery session signed in
  with codes still within their cooldown can enroll a replacement but cannot
  remove a factor above the level that issued them.
- A factor removes itself at once, and so does a factor enrolled through a
  proof from a factor outside its cooldown.
- Credentials and codes written before the mode was on, and codes issued with
  a first device key, have no provenance and count as outside any cooldown.
- `TimeSpan.Zero` turns the check off and reopens the chain above. Notify
  every `FactorEnrolled` event by mail or push: the notice reaches the person
  inside the window.

### Persistence, audit and detection

Nothing changes in the schema. The completion's `AccountChange` and
`FactorId`, the credentials' `EnrollmentAssurance` and `CooldownStartsAt`, and
the account's `RecoveryIssuedAt`, `RecoveryIssueAssurance` and
`RecoveryCooldownStartsAt` live in the protected payloads; a payload written
without them reads as no provenance.

The redemption of an account change proof writes the audit row
`Authentication.AccountChangeProofTotp`, `...Passkey`, `...DeviceKey`,
`...Primary` or `...Recovery`, so the trail names the method before the change
row. The signal `tasselli.account-change.refused` (Low, once per subject and
hour) is raised when a change comes without any proof, the stolen session
pattern. It is off while `AccountChange.SignalAfter` is null and suppressed
until that instant: set it once your clients send the proof, or every client
that is not yet updated raises it. The counter
`tasselli.account_change.checks{operation,outcome}` counts the checks of this
mode (see [observability](/tasselli-dotnet/0.41.0/en/observability#account-change-counter)).

What this does not stop: a person who relays a second code for a change that
needs only MultiFactor (a password change, an enrollment, new recovery
codes), and a stolen session of a subject without a factor, whose change
level is the password. Revoke-all and revoke-others stay without a proof, so a
victim can always end the other sessions.

## Device keys

A device key is the factor `deviceKey`, value 16 of `StrongAuthenticationMethods`: a
P-256 key pair that a native app creates in hardware, registers from a fresh native session
and later uses to sign a fixed message. A verified signature mints the same one-use proof as
a TOTP code, at MultiFactor. It is never PhishingResistant and never a sign-in on its own. The
app side, with Swift and Kotlin samples, the signed message and the sequences, is in
[the native app guide](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor); this section is for the
host.

Register it next to the other methods, with the options of
[the native app guide](/tasselli-dotnet/0.41.0/en/native-app#configure-the-host):

```csharp
builder.Services.AddStrongAuthentication(options =>
    options.Methods |= StrongAuthenticationMethods.DeviceKey);
builder.Services.AddTasselliIdentity(options =>
{
    options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey;
    options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
    options.AllowRecoveryFactorReplacement = true; // with Mfa.Required or RequiredRoles
});
builder.Services.AddTasselliDeviceKeys(options => options.Clients = ["ios", "android"]);
```

Start fails when `DeviceKey` is in `Methods` without `AddTasselliDeviceKeys` or the
reverse, when a listed client is not in `SessionHttpOptions.NativeClients`, when an
attestation mode other than `None` has no `IDeviceKeyAttestationVerifier`, when no
`IAuthenticationAttemptLimiter` is registered, and when `Mfa.AllowedFactors` counts
`DeviceKey` under required MFA while recovery sessions or factor replacement are off.

### What changes in the contracts

- `AuthenticationAccount.DeviceKeys` is an init member holding `DeviceKeyCredential`
  records (`Id`, `Name`, `PublicKey`, `Algorithm`, `ClientId`, `CreatedAt`, `LastUsedAt`,
  `Attestation`). A payload without device keys reads as no keys. Keys live in the
  protected payload with the other factors, and a nullable `DeviceKeyCount` summary column
  and `Hash("device-key:" + id)` rows in `authentication_credentials` keep a public key unique
  across accounts. `ReadFactorSummariesAsync` reports `DeviceKeyCount`; no directory view
  counts a key for compliance, because it has no client.
- `AuthenticationActor.ClientId` is the native client id of the session, copied from the
  session client by the host's authority (Tasselli's authority does it) and null for a
  browser session. A custom `IStrongAuthenticationAuthority` that builds its own policies must
  include `DeviceKey` in the methods it returns for step-up, or device keys answer
  `Authentication.MethodUnavailable` on that host, and must set `ClientId` on its actors.
- `AuthenticationFactor` gains `ClientId` and `Attestation` (the verdict), set only for device
  keys. `FactorResetScope.DeviceKeys` is 8 and `All` is now 15, so a trusted factor reset
  removes keys.
- `StrongAuthenticationService` gains `BeginDeviceKeyEnrollmentAsync`,
  `CompleteDeviceKeyEnrollmentAsync`, `BeginDeviceKeyStepUpAsync` and
  `CompleteDeviceKeyStepUpAsync`; the login flow adds its own begin and completion.
  `IStrongAuthenticationStore` gains the default method `HoldsDeviceKeyAsync`, which only the
  foreign key signal reads.
- `ISessionPrincipalSource` gains a `ResolveAsync` overload that takes the client id. Its
  default ignores the client, which a source that judges MFA must override: a source that does
  not override it ignores device keys, which fails closed.
- `AuthenticationCompletion` gains `ActionChallengeId`, written only when set, and
  `RedeemStepUpAsync` gains an optional `actionChallengeId` (see
  [prove an action with a device key](/tasselli-dotnet/0.41.0/en/action-confirmation#prove-an-action-with-a-device-key)).

### Where a key counts for a session

Management (enroll, rename, remove, recovery codes, the bootstrap check) counts keys on every
client. Step-up, the action challenge, login and MFA compliance count a key only on its owning
client, and compliance only when the subject's `AllowedFactors` for that tenant include
`DeviceKey`. A browser counts it only through
[an approval in the app](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key). A tenant rule through `RequireTasselliTenantMfaAsync` and a policy provider that
varies `AllowedFactors` per tenant follow the same rule. The hint `factorElsewhere` marks the
refusals where the only factor is a key of another client (see
[the native app guide](/tasselli-dotnet/0.41.0/en/native-app#let-another-client-say-where-the-key-is)); the action
filter's `MfaSetupRequired` answer carries it also when MFA is not required.

- A bootstrap enrollment, from a Primary session of a subject with no factor, needs the
  identity policy evaluator that `AddTasselliIdentity` registers, to read `AllowedFactors`. A
  service built without it answers 403 `Authentication.MethodUnavailable`.
- A blocked subject whose only factor is a key of the login's client is told that it is
  blocked only after the key signs, like any subject with a factor. On another client, or on a
  browser whose login offers no approval, the key does not count, so it is told at once.
- The deferred OIDC callback of conditional access has no native client. It treats a subject
  whose only factor is a device key as having no factor, so a policy `Deny` ends the callback as
  a rejected login there instead of after the factor. A subject whose policy allows the approval
  has a factor there.
- `/elevate` with an action-bound device key proof answers 400
  `Authentication.InvalidProof` with the EF store, and spends nothing: the proof is for the
  verification of its action.
- Under an RFC 0002 `RequireMultiFactor` rule, a recovery-code session (Recovery assurance) is
  revoked at the next refresh, as for TOTP subjects. A person who lost the key signs in with a
  recovery code, enrolls the replacement key from that session and signs in again with it.
- `/revoke-all` touches no factor, so it keeps the keys.

### Approve a browser request with a device key

Defined in RFC 0011. A person whose factor is a device key finishes a browser
sign-in, step-up, action confirmation or account change from the native app that
holds the key, with the method `deviceKeyApproval`, value 32 of
`StrongAuthenticationMethods`. The browser shows a QR code and a two-digit number,
the app signs, and the browser's own poll receives the login answer or the step-up
proof. It is off unless you register it, and it needs no table and no migration.
The app side is in
[the native app guide](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app) and
the routes are in [the identity routes](/tasselli-dotnet/0.41.0/en/identity-http#device-key-approval-routes).

Enable it only with a front end that knows `deviceKeyApproval`: a subject whose
only method is the approval gets nothing usable from a front end that drops the
method.

```csharp
builder.Services.AddStrongAuthentication(options =>
    options.Methods |= StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval);
builder.Services.AddTasselliIdentity(options =>
{
    options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;
    options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey
        | StrongAuthenticationMethods.DeviceKeyApproval;
    options.AccountChange.Mode = AccountChangeMode.FreshFactor; // required
    options.AllowRecoveryFactorReplacement = true; // with Mfa.Required or RequiredRoles
});
builder.Services.AddTasselliDeviceKeys(options => options.Clients = ["ios", "android"]);
builder.Services.AddTasselliDeviceKeyApprovals(options =>
    options.Link = "https://app.example.com/approve"); // your page
```

| Option | Default | Bounds |
| --- | --- | --- |
| `Link` | none | An absolute https URL without user info, query or fragment. The QR code is this link with the approval id in the fragment |
| `Origin` | the first `BrowserOrigins` entry | One of `SessionHttpOptions.BrowserOrigins`; the app shows it and the signed message names it |
| `Lifetime` | 2 minutes | 1 to 5 minutes; at sign-in never past the continuation |
| `MaximumNumberAttempts` | 3 | 1 to 5 wrong numbers refuse an approval |
| `RetryAfterSeconds` | 2 | 1 to 10, the polling interval the browser is told |
| `BeginLimit` | 20 an hour | Approvals per subject, key `device-key-approval.begin.subject` |
| `LocationTimeout` | 1 second | 100 milliseconds to 3 seconds that a begin waits for your `IApproximateLocationResolver`; not used without one |

Start fails when `DeviceKeyApproval` is in `StrongAuthenticationOptions.Methods`
without `AddTasselliDeviceKeyApprovals` or the reverse, without
`AddTasselliDeviceKeys`, when `TasselliIdentityOptions.AccountChange.Mode` is not
`FreshFactor`, when `Link` is invalid, when `Origin` is not a browser origin or
none is configured, when a value is out of bounds, when `StepUpMethods` or
`Mfa.AllowedFactors` include the method and `Methods` does not, and when
`Mfa.AllowedFactors` includes it and `StepUpMethods` does not. A policy provider
that allows it needs it in `StepUpMethods` too, which start cannot check. The default
`AllowedFactors` stays `Totp | Passkey`. While approvals are registered, a policy
provider that returns the account change mode `Session` is treated as
`FreshFactor`, so a relayed approval never changes a password or a factor by the
session alone.

**Where an approval counts.** "Allowed" means that the subject's `AllowedFactors`
has both `DeviceKey` and `DeviceKeyApproval`, for a tenant rule too, and a client
of `DeviceKeyOptions.Clients` holds a key.

| Decision | Native, owning client | Browser, approval registered and allowed | Browser otherwise |
| --- | --- | --- | --- |
| Method where MultiFactor is asked (endpoint, action, `RequireMultiFactor`) | `deviceKey` | `deviceKeyApproval` | none |
| MFA compliance under required MFA | counts | counts | does not count, `factorElsewhere` |
| Login second factor | [as the device key](/tasselli-dotnet/0.41.0/en/native-app#sign-in-on-this-device) | asked when required MFA or an access rule asks a factor, never otherwise | none |
| Step-up level of the session | MultiFactor | MultiFactor under required MFA only | unchanged |
| Factor management | counts | through an `accountChange` approval, at MultiFactor | the key counts for the first-enrollment check only |

- It is MultiFactor, never PhishingResistant, attested key or not. It is not
  offered where PhishingResistant is asked, it never signs in on its own, it is
  never offered to a native client, and it never issues or uses a remembered
  factor.
- Outside required MFA, having a key never adds a second factor to a browser
  login: losing the phone does not lock the person out of the web.
- Under required MFA, when the approval is the only allowed factor, the login
  offers it with `recovery` where recovery sessions are allowed. With a TOTP or
  a passkey too, it is one of the methods.
- A proof for an action or an account change is bound to it. An account change
  proof meets the MultiFactor change levels, never a PhishingResistant one.
- `/revoke-all`, a password or factor change and a security version bump end
  every open approval of the subject. A newer code ends the previous one of the
  same sign-in or browser session.

**A tenant rule alone.** The browser login knows no tenant, so it asks for the
approval only for the global and role rules and for access rules. When only a
tenant rule (`RequireTasselliTenantMfaAsync`) asks MFA and a person has only a
device key, the browser signs in without the approval and the tenant rule answers
401 `Authentication.MfaLoginRequired`, which a step-up cannot satisfy. Declare
the requirement for those subjects through
[`IIdentityPolicyProvider`](/tasselli-dotnet/0.41.0/en/identity-http#resolve-the-policy-from-the-product),
so that the login asks for it.

**Show where the browser seems to be.** Register an `IApproximateLocationResolver`
and the app receives an approximate location with the request. Without one nothing
changes: no address is looked up and `location` is null. Tasselli bundles no
geolocation data, so the source, its licence, its attribution and its updates are
yours; a source that is a web service receives the address of the person.

```csharp
// Your class over a geolocation database or service.
builder.Services.AddSingleton<IApproximateLocationResolver, GeoIpResolver>();

internal sealed class GeoIpResolver(IGeoDatabase database) : IApproximateLocationResolver
{
    public async ValueTask<ApproximateLocation?> ResolveAsync(
        IPAddress address, CancellationToken cancellationToken) =>
        await database.FindAsync(address, cancellationToken) is { } area
            ? new ApproximateLocation(area.CountryCode, area.Region, area.City, area.RadiusKilometers)
            {
                Latitude = area.Latitude,   // optional, for a map: both or neither
                Longitude = area.Longitude,
            }
            : null;
}
```

- It is approximate and wrong often enough: a mobile network, a company network or
  a VPN puts a person tens or hundreds of kilometers away. An attacker can also rent an
  address near the person. It helps the person notice a request from far away, and it
  is no proof and no control. Say "approximate" on the screen.
- The address is the one the server saw, never a position the browser reports. The
  resolver is called once, when an approval begins, and only for a public address. It
  runs in a scope of its own, so a scoped service does not hold what the request put in
  it, such as the tenant.
- Behind a BFF, turn on its
  [authenticated forwarding of the address](/tasselli-dotnet/0.41.0/en/conditional-access#say-where-the-client-address-comes-from).
  With the forwarding on, a request without an authenticated address has no location.
  With it off, Tasselli cannot tell the BFF from a browser, and the app would show the
  data center.
- An exception, no answer within `LocationTimeout` or a value out of its bounds gives
  no location, and the approval goes on. The bounds are those of
  `ApproximateLocation`; an empty name is out of them, so pass null.
- Tasselli keeps less than you give it. Above 100 km of radius it drops the city and
  the center, since the center would give the city back; above 500 km it drops the
  region too. A center is rounded to one decimal degree, about 11 km, and the radius is
  then at least 11 km.
- The location is personal data. It stays in the protected state of the approval until
  the app approves or refuses it; one that expires is deleted with its row, about an
  hour later. A newer code normally removes it too, but a replaced approval may keep it,
  still protected, until that deletion. Only the app of the same person sees it:
  the browser, the audit, the logs, the traces, the metrics and the signed message
  never carry it. The `reported` signal names the country. The notice to people is yours.

**Without a scan.** The app also [lists the waiting
requests](/tasselli-dotnet/0.41.0/en/native-app#find-a-request-without-a-scan) of its person, at most the 3
newest of the account, so a person who opens the app needs no QR code. This needs no
option. To call the person to the app, see
[wake the app for an approval](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval).

**What it does not prevent.** A real-time phishing proxy can show the real code
and number to the person, as it can relay a TOTP code. The number makes the
person look at the screen that asked; it does not prove that the screen is the
product's. Nothing detects a relay, and a location is only a weak hint. Protect
sensitive operations with PhishingResistant
[action confirmation](/tasselli-dotnet/0.41.0/en/action-confirmation), which an approval never meets.

**After a "This wasn't me".** The person refused a request that is not theirs.
Tasselli writes `Authentication.DeviceKeyApprovalReported` and raises the High
signal `tasselli.device-key-approval.reported`, but changes no sign-in
method and ends no session. With the push it also
[stops the wake-ups](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval) for a while.
Neither the audit row nor the signal says what the request was for (the
app sees it, and only the `purpose` tag of the outcome counter records it). Act
for both cases: have the person change the password or secure the primary login,
since a sign-in request means that someone very likely has it, and end the other
sessions, since a step-up or action request comes from a browser that is already
signed in.

**For a host with its own store or authority.** `IStrongAuthenticationStore` gains
`UpdateChallengeAsync`, a default member that throws `NotSupportedException`: the
EF store implements it, and a host store implements it before it registers
approvals. A custom `IStrongAuthenticationAuthority` that builds its own policies
includes `DeviceKeyApproval` in the browser's login and step-up methods, or the
approval answers `Authentication.MethodUnavailable`.

### Wake the app for an approval

`AddTasselliApprovalPush` wakes the phone when a browser begins an approval, so that the
person taps a notification instead of scanning a code. It is off unless you register it,
and it needs no table and no migration.

> No official relay runs yet, and there is no default address. Register your own
> `IApprovalWaker`, or set `Relay` to a relay that you run. Start fails without one of
> the two.

```csharp
builder.Services.AddTasselliApprovalPush(options =>
    options.Relay = "https://relay.example.com");

// Or, for an app with a push service of its own, without a Relay:
builder.Services.AddTasselliApprovalPush(_ => { });
builder.Services.AddScoped<IApprovalWaker, ProductPush>();

internal sealed class ProductPush(IPushSender sender) : IApprovalWaker
{
    public async ValueTask<WakeOutcome> WakeAsync(
        string handle, TimeSpan expiresIn, CancellationToken cancellationToken) =>
        await sender.SendAsync(handle, "A request is waiting", expiresIn, cancellationToken)
            ? WakeOutcome.Sent
            : WakeOutcome.Forget; // the phone behind this handle is gone
}
```

| Option | Default | Bounds |
| --- | --- | --- |
| `Relay` | none | An https origin without a path; needed without an `IApprovalWaker` |
| `WakeLimit` | 5 an hour | Approvals per subject that wake a phone, key `device-key-approval.wake.subject` |
| `PauseAfterReport` | 1 hour | 0 to 24 hours without wake-ups after a "This wasn't me"; 0 for no pause |

- The app [stores a handle](/tasselli-dotnet/0.41.0/en/native-app#wake-the-phone) on its device key. A begin
  wakes every phone of the person that has one, on the clients of
  `DeviceKeyOptions.Clients`. At sign-in that is after the password: a wrong password
  never wakes a phone.
- A handle counts only while the session that stored it is live. After a sign-out, a
  revocation of one, the other or all sessions, or its expiry, the phone stays silent
  until the app signs in and sends the handle again. The handle itself stays on the key.
  A host with its own `IInteractiveSessionStore` implements `FindLiveSessionsAsync`:
  without it no phone is woken.
- The answer of the two begin routes gains `notified`. True means that a wake-up was
  queued, not that it arrived. Show "Open the app on your phone" when it is true, and
  always offer the QR code. `push: false` in the body of a begin asks for no wake-up; the
  app still lists the request.
- `notified` is false, and the approval as good as ever, when:
  - the begin has `push: false`;
  - no phone on the listed clients has a handle and a live session;
  - the person is past `WakeLimit`, or in the pause after a "This wasn't me";
  - 1,000 wake-ups already wait in this process;
  - the request could not be added to the list of the app, or a database or limiter call
    of this step failed.
- **The number matters more now.** Someone with the password can make the phone ring.
  The page shows the number and neither the wake-up nor the list carries it, so the
  person who did not begin the request has nothing to type. Keep it on the page that
  asked.
- Someone with the password can also use up `WakeLimit`, and the person's own requests
  then wake no phone for the rest of the window. The QR code and the list still work.
- Only a "This wasn't me" that is stored starts the pause. A request that expired, was
  replaced by a newer one or already ended answers `Authentication.InvalidProof` and
  starts none.
- The answer does not wait for the wake-ups. They leave 4 at a time from the memory of
  the process, and not when the handle was taken away or a pause began meanwhile: one
  that a restart loses costs the person a tap. A waker has 3 seconds. A failure is tried
  once more after a second, and nothing is sent with less than 10 seconds left.
- `Forget` removes the handle from the key, unless the app has already sent another.
  `Asleep` keeps it. `Limited` is not tried again.
- The call to the relay goes to a public address only, follows no redirect and carries no
  trace. It has the handle and the seconds left: no person, product, purpose or number.
  The relay still sees the address of your server and when each handle is woken, so name
  it in your privacy notice.
- A handle is a secret in the protected account: whoever has it can wake the phone, and
  do nothing else. It goes with its device key.
- A test environment that runs on a copy of real accounts would wake the phones of real
  people. Do not register the push there.

### Audit rows

Each row is code-only: no key id, client or signature.

| Code | Written when |
| --- | --- |
| `Authentication.DeviceKeyEnrolled` | An enrollment completes |
| `Authentication.RecoveryDeviceKeyEnrolled` | An enrollment completes in a Recovery replacement |
| `Authentication.DeviceKeyVerified` | A signature is verified for a step-up, an action confirmation or a login (instead of `Authentication.Verified`, which a TOTP or passkey proof writes) |
| `Authentication.DeviceKeyAttestationRejected` | Attestation evidence is missing under `Required` or rejected |
| `Authentication.DeviceKeyAttestationUnavailable` | The attestation verifier throws, runs over its budget or returns an invalid verdict; one row per failed request |
| `Authentication.FactorRemoved`, `Authentication.FactorRenamed` | A key is removed or renamed, as for any factor |
| `Authentication.VerificationRejected` | A signature fails, or an attestation refusal spends an attempt |
| `Authentication.RecoveryRegenerated` | The first key under required MFA issues recovery codes, after the enrollment row |
| `Authentication.DeviceKeyApproved` | The app's signature approves a browser request, after `Authentication.DeviceKeyVerified`; the browser's redemption writes `Authentication.Verified` |
| `Authentication.DeviceKeyApprovalRefused` | The app refuses with `cancelled`, or the last wrong number is sent |
| `Authentication.DeviceKeyApprovalReported` | The app refuses with `notMe` |
| `Authentication.PushHandleChanged` | The app stores, replaces or removes the handle that wakes its phone |
| `Authentication.PushHandleForgotten` | The host removes a handle that wakes nobody any more |
| `Authentication.PushPaused` | A `notMe` refusal stops the wake-ups for `PauseAfterReport`, after its own row; only with the push |
| `Authentication.AccountChangeProofDeviceKeyApproval` | A password or factor change spends the account change proof of an approval |

`Authentication.DeviceKeyVerified` is what lets a reviewer tell a device key use from a TOTP one
after a stolen unlocked phone, with `lastUsedAt` in the factor list. A key the person
enrolls or removes also emits the `FactorEnrolled` and `FactorRemoved` security events,
with the method `DeviceKey`. The signals `tasselli.device-key.*` and the counters
`tasselli.device_key.*` are in
[intrusion detection](/tasselli-dotnet/0.41.0/en/intrusion-detection#device-key-signals) and
[observability](/tasselli-dotnet/0.41.0/en/observability#device-key-counters).

## Realtime connections

The TasselliSession ticket carries the presented access token's expiry, and
hubs mapped with MapTasselliRealtime close when it passes. A revoked
session's socket therefore survives at most one access lifetime (default 5
minutes, maximum 15). The immediate-close registry below closes
it as soon as the revocation commits.

Every connection reconnects at least once per access lifetime. Each
reconnect gets a new connection id, so the hub rejoins its groups in
OnConnectedAsync. Pushes sent during the gap are lost; clients refresh current
state after reconnecting. Use SignalR automatic reconnect with an
accessTokenFactory, which is awaited before negotiate: browser clients refresh
the cookie session inside it (not in onreconnecting), native clients return a
refreshed access token from it. Refresh before connecting when the token is
close to expiry.

A custom IInteractiveSessionStore must set SessionState.TokenExpiresAt in
ReadSessionAsync to get this behavior; without it the connection is not closed
when the access token expires.

## Immediate close on revocation

`AddTasselliRealtime<THub>` adds a hub filter to THub, and
`AddTasselliNotificationHub` adds it to the notification hub. The filter
registers every connection of the TasselliSession scheme under its session id
and subject key before the hub's OnConnectedAsync runs. A connection opened with
an API key is not closed at once but by the periodic re-authentication below.
Connections of other schemes keep the expiry close only, and so does every
connection of a hub without the filter: `MapTasselliRealtime<THub>` adds the
expiry close, not the filter. To get the immediate close on a hub mapped with
it, register that hub with `AddTasselliRealtime<THub>`. Every Tasselli service write that ends sessions
publishes a `SessionEnd` after it commits: logout, revoke one, all or the
others, subject invalidation, impersonation start and end (and the
impersonations a cascade ended, each by its session id), a refresh-token
replay, a password write with RevokeAll or RevokeOthers, a factor write that
moves the security version or revokes the other sessions, an admin factor
reset, a subject erasure, and the enrollment raise (`Raised`: the session lives
on, only the credentials issued before it ended). `SessionEnd.Reason` is one of
the `SessionEndReasons` values. An impersonation connection is also registered
under its staff account (the `tasselli:actor_key` claim), so every
subject-wide end of the staff member closes the impersonations it started,
including those a factor write, a factor reset or an erasure ended in the
store without reporting them. A product that ends sessions outside these
services publishes its own `SessionEnd`.

- `ISessionEndChannel` receives each end. Publishing is awaited with a 2 second
  limit; a channel that throws or hangs is counted
  (`tasselli.session_end.channel_failures`, `channel_timeouts` on the
  `Tasselli.Authentication` meter) and never fails the revocation. The
  package logs nothing: alert on those counters, since a failing distributed
  channel leaves other processes to the periodic re-authentication. Ended
  impersonations are published concurrently under the same limit.
- `LocalSessionEndChannel` (added by AddTasselliRealtime) calls
  `RealtimeConnectionRegistry.Apply` in the same process. A product whose
  revocations run in another process, or that runs more than one hub instance,
  registers a channel that delivers each end to every hub process (pub/sub, a
  message bus) and calls `Apply` there, the sender included. The start logs a
  warning when only the local channel is registered;
  `TasselliRealtimeOptions.RequireDistributedChannel` makes it a start failure.
  The check only sees that some other channel is registered; it cannot tell
  whether that channel reaches every hub process.
- `Apply` aborts the matching connections: one session (of that subject only)
  or every session of the subject except `KeepSessionId`. A tombstone covers
  the gap between a handshake's authentication and its registration (hub
  `HandshakeTimeout` plus 15 seconds, at most `TombstoneCapacity`, default 10
  000; when full the oldest is dropped and the next window checks every
  registering connection).
- The periodic re-authentication (`ReauthenticationInterval`, default 60
  seconds, null turns it off) authenticates every registered connection again
  with the credentials copied from its handshake, spread across the interval,
  and aborts it when the session no longer authenticates. It bounds a missed
  delivery to one interval. `ReauthenticationMode.Full` runs the principal
  source too; `StoreOnly` reads only the session row and its token, for a
  principal source that is expensive to call. A connection within 5 seconds of
  its access expiry is left to the expiry close.
- The same check covers the connections opened with an API key, of
  `AddTasselliCredentialBearer` or `AddApiKey`: a revoked key closes them within one
  interval, 60 seconds by default, and never if you set the interval to null. The
  check presents the whole handshake again, so `AdmitAsync` and
  `EvaluateAdmissionAsync` see the same headers, address, path, route values and client
  certificate, but no feature that your own middleware sets. Admission `Unavailable`
  keeps the connection, so report an outage that way: an `AdmitAsync` that throws
  closes it, and so does a key snapshot older than its `MaximumStaleAge`. A check that
  takes longer than the interval, or than 10 seconds, is given up and keeps it; slow
  checks delay those of the other connections, so answer fast. The
  check finds the key by the authentication type of its identity, so keep that type in
  a claims transformation. A key that lost a scope stays connected: check
  the scope in the hub.
- One session holds at most `MaximumConnectionsPerSession` open connections, default
  200, and one person at most `MaximumConnectionsPerPerson` in all sessions, default
  1000, in each hub process; an impersonation counts for the staff member. One more
  is closed as it connects, without a name, so the client may retry. A place is free
  again when its connection closes or its keep-alive times out.
- Metrics on the `Tasselli.Realtime` meter: `tasselli.realtime.session_ends`,
  `connections_aborted`, `connections_refused`, `tombstone_hits`, `tombstones_dropped`,
  `reauthentication_failures`, `reauthentication_errors`. No identifiers in
  tags.

The `TasselliSession` scheme checks the `Origin` header. A hub that authorizes
another cookie scheme must check it itself, before the hub:

```csharp
app.Use((http, next) =>
{
    string? origin = http.Request.Headers.Origin;
    if (
        http.Request.Path.StartsWithSegments("/hubs")
        && origin is not null
        && origin != "https://app.example.com"
    )
    {
        http.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
    return next(http);
});
```

What the client sees: an established connection gets a hub close without an
error and without `allowReconnect`, so neither the JS nor the .NET client
reconnects on its own; SignalR has no public call that names the close of a
running connection. A connection that meets a tombstone while it registers is
refused with a close whose error contains `Authentication.SessionRevoked`
(the text is prefixed, so match a substring). After an enrollment raise the
session lives on, so a registration that fails its check because it still
carries the old credentials gets a close without that name: the client renews
and reconnects. Correctness never depends on the
close reason: a client that reconnects authenticates again and a revoked
session gets 401.

## Trusted factor operations

### Audit actor

AuthenticationCommit.ActorKey and the nullable ActorKey column on
authentication_audit record which trusted operator or service triggered a
change. Pass an opaque key of 1 to 128 ASCII letters, digits, `.`, `_`, `:` or
`-`, such as a directory ID or a service name. Text with spaces or `@`, such as
an email address or a full display name, is rejected. The charset cannot detect
every personal name, so keep keys opaque by convention. Tasselli still has no
public audit sink: products keep their own audit trail and correlate it with
Tasselli rows through the event ID or the account key.

Besides a host commit that sets AuthenticationCommit.ActorKey, three trusted
operations write the key on their audit rows:

- StrongAuthenticationService.ResetFactorsAsync requires it.
- InteractiveSessionService.LiftRestrictionAsync takes an optional actorKey.
- IInteractiveSessionStore.InvalidateSubjectAsync has an overload with an
  actorKey; the overload without one keeps writing null. For a custom store the
  new overload is a default interface method that throws
  NotSupportedException until the store implements it.

Every other operation, including all self-service commits, leaves the column
null.

### Reset a subject's factors

StrongAuthenticationService.ResetFactorsAsync(subject, eventId, scope, actorKey)
is the trusted operator path, for example a manager-triggered MFA reset or a
support CLI. It does not read an actor session or call
IStrongAuthenticationAuthority, so the host needs no faked Recovery actor. The
host authorizes the operator itself and never binds this call to anonymous or
self-service input.

FactorResetScope selects Totp, Passkeys, Recovery or All. In one account commit
the store removes the selected factors, clears recovery codes when no TOTP or
passkey is left, drops pending completions, removes the passkey index rows and
increments CredentialVersion and SecurityVersion exactly once. The new
SecurityVersion invalidates every existing session and refresh token of the
subject on both profiles; the CredentialVersion fences enrollment or
verification challenges started before the reset. The commit writes one
Authentication.FactorsReset audit row carrying the actor key, not one row per
factor.

The account row lock serializes the reset with concurrent enrollment, removal
or verification: whichever commits second fails with Authentication.Conflict or
Authentication.InvalidProof and must restart. Pass a stable security-event ID.
Redelivering the same ID returns false without another version bump, so a
replay does not kill sessions created after the reset. The same ID can also
drive InvalidateSubjectAsync for that event; reusing it for another subject
throws. Retain the audit rows for the redelivery window.

A subject without stored state has no factors to reset, so the call returns
false and writes nothing: no account row and no audit row. A mistyped user ID
therefore cannot create account state. Check the return value when the operator
expects a reset to happen.

A custom IStrongAuthenticationStore keeps compiling: the new member is a
default interface method that throws NotSupportedException until the store
implements it.

### Read factor summaries in bulk

IStrongAuthenticationStore.ReadFactorSummariesAsync(authority, userIds) returns
HasTotp, PasskeyCount, HasRecovery and CredentialVersion for each distinct user
ID, in input order, for directory views such as per-member MFA status. It
accepts at most AuthenticationFactorSummary.MaximumBatchSize (500) distinct IDs
and rejects invalid ones. Users without stored state report no factors and
version 0. The EF store answers with one query over non-secret summary columns
of authentication_accounts and does not decrypt account payloads. Every account
write keeps those columns in step with the payload.

A sign-in reads the factors from the account itself. Later checks, such as the
check of a session on each request, use the summary. A sign-in can use the
summary too when the host has its own store, or its own
`ISessionPrincipalSource` around the one of Tasselli.

Rows written before the summary columns existed have them empty. The store
decrypts only those rows, in a second bounded query, until they are rewritten.
To remove that fallback, first check that this host's data-protection key ring decrypts the
stored accounts with EfStrongAuthenticationStore.ProbeKeyRingAsync(sampleSize).
sampleSize is 1 to 1000; any other value throws
ArgumentOutOfRangeException. It decrypts the first sampleSize payloads in key
order, as the backfill does, and returns the number sampled and the number that
failed; a payload that is not valid base64url counts as failed. Sampled is 0
when the table has no account. Stop if Failed is not 0: a host pointed at the
wrong key directory gets a fresh key ring, and a summary cleared there could
never be recomputed. Then empty every summary once with
EfStrongAuthenticationStore.ClearFactorSummariesAsync(afterKey, batchSize),
which works in key order and returns the key to continue from, or null when no
row remains. Each batch decrypts its own rows first and throws
InvalidOperationException without clearing anything when one fails or is not
valid base64url; the message carries counts only. A run resumed from a saved key
is checked too. The probe and the clear stream account rows, so only one
protected payload is in memory at a time:

```csharp
FactorKeyRingProbe probe = await store.ProbeKeyRingAsync(100, cancellationToken);
if (!probe.Succeeded)
{
    throw new InvalidOperationException("The key ring cannot decrypt accounts.");
}
string? key = null;
do
{
    key = await store.ClearFactorSummariesAsync(key, 500, cancellationToken);
} while (key is not null);
```

Then run EfStrongAuthenticationStore.BackfillFactorSummariesAsync(batchSize)
until it returns 0. The backfill still loads whole rows for each batch, up to
1000 rows with payloads of up to 1 MiB, so use a batch size of 100. Confirm with
EfStrongAuthenticationStore.CountPendingFactorSummariesAsync(), which must return
0. A count of 0 means no row lacks a summary; only the clear and backfill after
the rollout make every value correct. Reads stay correct meanwhile through the
decrypting fallback, and concurrent writes from this version are safe. A custom
store keeps compiling: the new member is a default interface method that throws
NotSupportedException.

## Restricted sessions

Use a restricted session when a user may sign in but must finish a setup step
first, for example enrolling a new factor after a reset. Set
SessionPrincipal.Restriction to a SessionRestrictionPolicy with the kind
(SetupRequired, EnrollmentOnly or PasswordChangeRequired) and a
maximum lifetime of 1 minute to 1 day.
At login the store caps the session's absolute expiry at that lifetime and
persists the restriction inside the protected session record.
SessionState.Restriction carries the kind and the capped expiry.

The TasselliSession handler rejects a restricted session on every endpoint
that does not opt in, before any authorization policy runs: plain
RequireAuthorization, custom policies, RequireTasselliPermission and realtime
hubs all see an unauthenticated request and answer 403
Authentication.SessionRestricted. The check uses the routed endpoint, so
UseRouting must precede UseAuthentication; without an endpoint a restricted
session is always rejected. Opt endpoints in with
AllowRestrictedSession(kinds), or with no kinds for any restriction. Of
Tasselli's own routes, GET /me opts in and returns the restriction, and
refresh and logout work because they use the refresh credential. Revocation
routes do not opt in. [MapTasselliIdentity](/tasselli-dotnet/0.41.0/en/identity-http) maps the factor-enrollment routes already
opted in; a host with its own enrollment endpoints opts them in. On allowed endpoints the
principal carries the tasselli:session_restriction claim and
SessionHttpIdentityFeature exposes the restriction.
RequireUnrestrictedSession() on an endpoint, or on an AuthorizationPolicyBuilder,
denies restricted sessions even inside an allowed group.

Refresh keeps the persisted restriction and never extends the capped expiry,
on both the browser cookie and the native bearer profile, and the client
binding expires with it. The principal source can add a restriction to an
existing session on any request but cannot remove a persisted one. The only way
to remove it is InteractiveSessionService.LiftRestrictionAsync, a trusted
server-side transition the host calls once its own condition is cleared: it
fails with Authentication.SessionRestricted while the principal still reports a
restriction, writes an Authentication.SessionRestrictionLifted audit and keeps
the capped lifetime. Sign in again for a session with the normal lifetime.
Hosts that call InteractiveSessionService.AuthenticateAsync directly instead of
the handler must call SessionIdentity.RequireUnrestricted themselves; the
service's own revocation methods already reject restricted sessions. Behind
UseTasselliExceptionHandler, the exception it throws answers 403
Authentication.SessionRestricted with the request traceId instead of a 500. If a
custom store returns a login grant without the requested restriction or with a
longer lifetime, the service revokes it and rejects the login.

The restriction lives in the existing protected session column, so no schema
change is needed.

`PasswordChangeRequired` marks a session whose password no longer
meets the policy under `RequireChangeAtLogin` (see
[tighten the policy](/tasselli-dotnet/0.41.0/en/passwords#tighten-the-policy-without-locking-anyone-out)).
The identity routes admit it on the credential-repair routes: `/state`,
`/password`, password reauthentication, the factor routes and recovery codes.
Tasselli lifts a stored `SetupRequired` or `PasswordChangeRequired` restriction
after a password change or an enrollment only once the principal source returns
no restriction, so a subject who owes both repairs does both.

### Carry a session policy with the restriction

A product restriction can state the session policy of the
restricted principal, so the product no longer wraps
`TasselliSessionPrincipalSource` to adjust it. Set
`SessionRestrictionPolicy.Policy` on the restriction that
`IAuthenticationFactsSource.GetPrincipalAsync` returns:

```csharp
return new AuthenticationPrincipalFacts(subject, roles)
{
    Restriction = new(SessionRestrictionKind.EnrollmentOnly, TimeSpan.FromHours(1))
    {
        Policy = new(
            AuthenticationAssurance.Primary,
            StrongAuthenticationMethods.Primary | StrongAuthenticationMethods.Passkey,
            TimeSpan.FromMinutes(30)
        ),
    },
};
```

`TasselliSessionPrincipalSource` then uses that policy for the principal in
place of the one it builds from the options. The carried policy may only
tighten that policy, field by field: `RequiredAssurance` and
`LoginRequiredAssurance` must meet the options values, `Methods` must be a
subset, `MaximumAuthenticationAge` and `ElevationLifetime` no longer,
`AllowRecoverySessions` and elevation only where the options allow them, and
the effective `Revocation` (null means `SessionRevocationPolicy.Default`) no
weaker in assurance, age or allowed scopes. A looser or invalid policy denies
admission, as invalid facts do. A subject with a factor gets
`LoginRequiredAssurance` MultiFactor from the options, so a carried policy
that leaves it null denies that subject. The policy is resolved again on every
request, refresh included, and is never stored with the session. It also
applies to an impersonation session of the restricted subject, judged on the
copied staff authentication like the options policy. Derived restrictions
(`SetupRequired`, `PasswordChangeRequired`) keep the options policy, and a
principal source of your own decides for itself.

## Session elevation

A session elevation lets one fresh step-up cover
the sensitive calls that follow it for a few minutes, instead of a proof per
call. The client completes a step-up as today and then posts its proof to
`POST /auth/session/browser/elevate` or `POST /auth/session/native/elevate`
with the body `{ "proof": "..." }`. The route belongs to the TasselliSession
scheme, so the browser profile needs its X-Session-CSRF token and the native
profile its X-Session-Binding header. The response is `{ "session": ... }`
with `elevatedUntil` and `elevatedAssurance` (the numeric assurance value, as
for `assurance`), which GET /me also returns; both are null without an open
window. A missing or rejected proof answers 400 (Authentication.InvalidProof or
Authentication.InvalidInput) and leaves the session as it was; a missing CSRF
token, a wrong binding or an expired session answers 401 as on the other
session routes.

Elevation is off twice. SessionPolicy.ElevationLifetime is null by default;
set it to 1 to 15 minutes (SessionPolicy.MaximumElevationLifetime), 5 minutes
is a good start. A value outside that range fails with
Authentication.InvalidPolicy, and while it is null the route answers 403
Authentication.ElevationUnavailable. The host must also copy the window into
the actor it builds from the validated session. Keep the session's own login
time and assurance; never fold the elevation into them:

```csharp
SessionHttpIdentityFeature session = http.Features.Get<SessionHttpIdentityFeature>()!;
SessionAuthentication login = session.Identity.Session.Authentication;
var actor = new AuthenticationActor(
    login.Subject,
    session.Client.Binding,
    login.AuthenticatedAt,
    login.Assurance,
    login.SecurityVersion
)
{
    Elevation = session.Identity.Session.Elevation,
};
```

Only StepUp proofs elevate: TOTP (MultiFactor), a user-verified passkey
(PhishingResistant, Primary without user verification) and
CompletePrimaryStepUpAsync (Primary). Recovery codes never elevate. The proof
must be bound to the session's binding, its authentication time must be within
ElevationLifetime, and its method must be in SessionPolicy.Methods. The store
consumes it in the session transaction under the account row lock and writes
one Authentication.SessionElevated audit. Repeating the request with the same
proof after a lost response returns the current window without another write.
A weaker proof does not replace a stronger open window and is not consumed, so
it can still be redeemed.

The window starts at the proof's authentication time, not at the request, and
ends after ElevationLifetime or at the session's absolute expiry, whichever
comes first. Every request applies the current policy: a shorter lifetime
shortens the window, and a null lifetime or a method removed from the policy
drops it. Refresh keeps the window and never extends it. SessionState.Elevation
carries it, and the TasselliSession principal gets the
tasselli:elevated_until claim (Unix seconds). The claim is advisory, for
display only: authorize sensitive operations with RequireCurrentAssuranceAsync,
never with the claim.

StrongAuthenticationService.RequireCurrentAssuranceAsync() first runs the
existing session check. Only when that fails does it try the actor's elevation
against the same operation policy: the required assurance, the method enabled
in both the options and the policy, an authentication time within
MaximumAuthenticationAge and current security, session and credential
versions. When neither passes it throws the session check's error, so the
codes are those of earlier versions. RequireCurrentAssuranceAsync(false)
ignores the elevation. RedeemAsync is unchanged and still consumes one proof
per request. Factor enrollment, removal and recovery regeneration, login and
session revocation never accept an elevation.

Logout, revocation of the session or of all sessions,
InvalidateSubjectAsync, a factor reset and a factor change with
FactorChangeSessionEffect.RevokeAll end the session and its window. A factor
change that preserves sessions drops the window and keeps the session. A
restricted session cannot elevate (403 Authentication.SessionRestricted), and
a restriction added by the principal source hides an open window. There
is no route to end a window early; it expires.

Once ElevationLifetime is set and the host copies Elevation into the actor,
every parameterless RequireCurrentAssuranceAsync call is sudo-eligible: it
passes on an open window. Host-owned owner-style actions, such as changing the
email address, adding an administrator, changing payout details or transferring
ownership, must call RequireCurrentAssuranceAsync(false) or redeem a proof of
their own with RedeemAsync.

The window lives in the protected session column, so there is no schema
change. A custom IInteractiveSessionStore needs no change: the
ElevateSessionAsync member is a default interface method that throws
NotSupportedException until the store implements it, and ElevateAsync reports
that as Authentication.ElevationUnavailable (403 on the route).

### Raise after a factor enrollment

A factor enrollment completed on the identity routes under a
fresh step-up proof of method Primary (password reauthentication, provider
reauthentication, or CompletePrimaryStepUpAsync) raises a Primary session to MultiFactor, unlike an
elevation, which never changes the session's assurance. The raise keeps the
session id, its first-factor method and its authentication time, so freshness
checks still measure from the original sign-in, and opens no elevation window.
It replaces every access and refresh token of the session in the same
transaction and writes one Authentication.SessionAssuranceRaised audit; an old
refresh token is then refused as an invalid session, without the replay revoke.
Restricted, Recovery and impersonation sessions are never raised, nor a session
that proves only a second factor or nothing. VerifiedAuthentication and ChallengeStepUp carry the proof's Method and
SessionId, and the proof must be minted for the session it raises, so a host
can tell a primary proof apart. See
[factor enrollment](/tasselli-dotnet/0.41.0/en/identity-http#set-the-mfa-and-reauthentication-policy)
for the conditions and the response. A custom IInteractiveSessionStore keeps compiling:
the new RaiseSessionAssuranceAsync member is a default interface method that
throws NotSupportedException until the store implements it, and the route then
keeps the session as it was and answers `signInAgainForMfa`. The raised
assurance is stored in the protected session column, so there is no schema
change.

### Handle /elevate responses

Branch on `code`, not on the status alone: 403 also covers
Authentication.ClientRejected, which a client gets by posting to the other
profile's route.

| Response | Proof consumed | Client action |
| --- | --- | --- |
| 200 | Yes, or kept when a stronger window is already open | Retry the sensitive request |
| 400 Authentication.InvalidInput | No | Malformed request: not JSON, an unknown or missing member, a body over 8 KB, or a proof that is blank, longer than 128 characters or has control characters. Fix the client; do not prompt the user |
| 400 Authentication.InvalidProof | No | The proof cannot be redeemed: unknown, already consumed, expired, bound to another session, older than ElevationLifetime, a recovery code, or a method outside the policy. Ask for a new step-up |
| 403 Authentication.SessionRestricted | No | Send the user to the flow that lifts the restriction, then elevate |
| 403 Authentication.ElevationUnavailable | No | Elevation is off or the store does not support it; send a step-up proof with each sensitive request instead |
| 401 Authentication.InvalidSession | No | Expired or revoked session, a CSRF, origin or binding failure, or a change of the account's security or session version; handle it as on the other session routes |

The store consumes the proof and writes the window in one transaction, so
after a 5xx or a timeout either both happened or neither did. Post the same
proof again: 200 means the window that proof opened is still open, and
Authentication.InvalidProof means no open window came from it, so ask for a
new step-up. The client does not need GET /me to find out.

Tasselli maps no rate limiter on /elevate. A 429 can only come from a host or
proxy limiter, which rejects the request before the endpoint runs, so the proof
is not consumed and can be posted again while it is still valid.

A proof obtained before a session refresh still elevates after it, because
refresh keeps the session binding. Logout, revocation of all sessions and any
event that changes the account's security or session version invalidate it.

The numeric `elevatedAssurance` values are 0 None, 1 Primary,
2 Recovery, 3 MultiFactor, 4 PhishingResistant. It is a string only when the
host registers JsonStringEnumConverter in its HTTP JSON options.

## Endpoint assurance and the actor seam

An `AssuranceRequirement(level, maximumAge)` is an
endpoint's floor on top of the host's step-up policy. Level is Primary,
MultiFactor or PhishingResistant and the age 10 seconds to 1 day; the
constructor throws `ArgumentOutOfRangeException` for anything else. Two
overloads take it:

```csharp
await authentication.RequireCurrentAssuranceAsync(
    new AssuranceRequirement(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(10)),
    acceptElevation: false,
    cancellationToken);

VerifiedAuthentication verified = await authentication.RedeemAsync(
    proof,
    subject,
    AuthenticationPurpose.StepUp,
    new AssuranceRequirement(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(10)),
    cancellationToken);
```

The stricter of the endpoint and the policy applies: both levels must be met
and the shorter age wins, so a requirement can tighten the policy and never
relax it. `RedeemAsync` with a minimum answers `Authentication.InvalidProof`
for a proof below the level or older than the age and leaves it unconsumed.
The existing overloads keep their behavior. `RequireTasselliAssurance` on an
endpoint uses these overloads; see
[endpoint requirements](/tasselli-dotnet/0.41.0/en/authorization#combine-permission-and-assurance).
Where Tasselli reads the step-up header itself, a proof that passes
every other check but is below the level or the session's own assurance is
spent and the request is answered as one without a proof (see
[send a step-up proof with a request](/tasselli-dotnet/0.41.0/en/identity-http#send-a-step-up-proof-with-a-request));
`RedeemAsync` called by the host keeps the answer above.

`RequireCurrentAssuranceAsync` names which proof resolves an
authentication older than the age. It throws `Authentication.StepUpRequired` when
the account holds a TOTP or a passkey that the options and the step-up policy
accept, the policy sets `AllowStepUpFromExistingSession` and the session is not an
impersonation: a TOTP or passkey step-up proof resolves it. Otherwise it throws
`Authentication.ReauthenticationRequired`, which only a Primary proof (password
or provider reauthentication, or `CompletePrimaryStepUpAsync`) or a new login
resolves, and a Primary proof meets a Primary level only. A level the session
does not meet stays `StepUpRequired`. Factor enrollment, removal and recovery
regeneration use the same rule over the account's factors, so a first
enrollment keeps `ReauthenticationRequired`. Login completion, the Primary
step-up and the session policy, where only a new primary proof helps, keep
`ReauthenticationRequired`.

`AuthenticationActorScope` is a scoped service, one per request and not for
concurrent use inside it. `RunAsAsync(actor, body)` is a trusted host seam:
while `body` runs, a `StrongAuthenticationService` built with the scope uses
that actor instead of calling `IStrongAuthenticationAuthority.GetActorAsync`.
Calls nest, and the previous actor comes back when `body` ends, also on an
exception. Tasselli's own flows (password login and reauthentication,
passkey login, the identity routes and the assurance wrapper) always act
through it, so they work under any host authority, including one that keeps
per-request state. Build the actor only from server-verified state, never from
request input; Tasselli's anonymous flows use a null subject.

When the assurance wrapper redeemed a step-up proof for the request,
`AuthenticationActorScope.StepUp` holds it, and every actor the service reads
for the same subject carries the proof's assurance and authentication time.
The overlay applies only when the actor's security version matches the
proof's and the proof does not lower the actor's or the session's assurance;
it keeps the actor's elevation. The actor must use the session binding of the
request, `SessionClient.Binding`, as in the elevation example above. An actor
with a different binding for the same subject is a host bug: the service
throws `InvalidOperationException` instead of applying or ignoring the proof.

Inside an [impersonation session](/tasselli-dotnet/0.41.0/en/strong-authentication#impersonate-a-user-as-staff)
every assurance gate answers 409 `Impersonation.ActorRefused`, both
`RequireTasselliAssurance` and the service-level `RequireCurrentAssuranceAsync`
(all three public overloads), because the staff member's fresh MultiFactor
authentication would otherwise satisfy a product step-up gate such as a payout
account change as the target. An endpoint that must work inside impersonation
declares `.AllowImpersonation()`; that lets the assurance comparison run against
the copied staff authentication, and never accepts a step-up proof, which stays
forbidden inside impersonation. `AuthenticationActor` gains `Impersonator`, the
staff `SessionActor`, and `ImpersonationAllowed`. A host authority that builds
`AuthenticationActor` itself must copy both from the session; Tasselli's
routes also refuse at route level, so an authority that forgets only loses the
service-level gate.

`StrongAuthenticationService` has a constructor that takes the scope before
the optional passkey verifier. `AddStrongAuthentication` registers the service
by type and the container selects that constructor, so the actor
scope applies whether or not a passkey verifier is registered, and a missing
store or authority still fails `ValidateOnBuild`. The 5-argument constructor is
kept for existing callers.

### Limit the TOTP codes of a step-up

With an `IAuthenticationAttemptLimiter` registered, for example by
`AddTasselliPasswordStore`, a TOTP code given at step-up is checked only after it
took one attempt of the session and one of the subject, whatever the challenge:

| Key | Counts | Limit | Option of `TasselliIdentityOptions` |
| --- | --- | --- | --- |
| `mfa.step-up.session` | The codes of one session | 5 per 15 minutes | `SecondFactorPairLimit` |
| `mfa.step-up.subject` | The codes of a subject from any session | 10 per 15 minutes and 50 per day | `SecondFactorSubjectLimits` |

`StrongAuthenticationService.CompleteVerificationAsync` takes the attempts, so
they also cover an account change proof, the step-up of an action confirmation
and your own endpoint that calls the service. A right code gives its attempts
back. When a key is full, the code is not checked: the call throws
`Authentication.AttemptsExceeded` with `RetryAfterSeconds`, the identity route
answers 429 with `Retry-After`, and the signal `tasselli.step-up.limit` is
raised, at most once per subject and hour. A full subject key stops the TOTP
step-up of every session of the subject until the window slides. A stolen
session can fill it too: when the user did not cause the signal, end the
subject's other sessions. The second factor of a sign-in has the same limits
under its own keys, so a step-up never spends its attempts. Without
`AddTasselliIdentity` the default numbers apply.

Without a limiter a code has only the attempts of its challenge, and a session
can begin any number of challenges: start logs a warning when
`StrongAuthenticationOptions.Methods` holds `Totp`. Register a limiter, or limit
the requests to your step-up endpoints. A service you build with `new`, or
resolve beside an `AuthenticationActorScope` of your own, has no limiter either.
A sign-in of your own that calls `CompleteVerificationAsync` with
`AuthenticationPurpose.Login` takes no attempts: take them before the call.
Recovery codes, passkeys and device keys are not counted.

## Start a transient session

A login that must not outlive the browser, such as
a "do not remember me" login on a shared computer, passes
`new SessionLoginOptions { Persistent = false }` to the
`InteractiveSessionService.LoginWithInformationAsync` overload; the other
overloads mean `Persistent = true`. `/auth/session/{profile}/login` and the
Tasselli login routes accept an optional `persistent` member, and omitting it
changes nothing.

A transient session is capped at `InteractiveSessionOptions.TransientAbsoluteLifetime`
(12 hours, at least 1 minute; the effective value is at most `AbsoluteLifetime`),
which the service passes as `SessionStart.AbsoluteLifetime`, so the cap holds
even when a store ignores the flag. Its browser access, refresh and binding
cookies carry no `Expires`, on login and on every refresh, read from
`SessionState.Persistent`; native clients get the lifetime cap only. The flag
lives in the nullable column `interactive_sessions.Persistent`, and null reads as
persistent.

## Name the account in authenticators

At passkey registration the native verifier sends a
WebAuthn user entity whose name is the subject's `UserId` and whose display name
is `Account`, and the TOTP enrollment URI labels the account with the same
`UserId`, so authenticators list an opaque value. Register an
`IAccountDisplayNameSource` to supply the names they show, such as the sign-in
email and the person's name:

```csharp
public sealed class DirectoryAccountNames(IUserDirectory directory)
    : IAccountDisplayNameSource
{
    public async ValueTask<AccountDisplayNames?> DescribeAsync(
        AuthenticationAccount account,
        CancellationToken cancellationToken
    )
    {
        UserProfile? user = await directory.FindAsync(
            account.Subject.UserId,
            cancellationToken
        );
        return user is null ? null : new(user.Email, user.FullName);
    }
}

services.AddScoped<IAccountDisplayNameSource, DirectoryAccountNames>();
services.AddNativePasskeys(options =>
{
    options.RelyingPartyId = "example.com";
    options.Origins = ["https://app.example.com"];
    options.RelyingPartyName = "Example";
});
```

Passkey registration uses `Name` and `DisplayName` for the user entity. TOTP
enrollment uses `Name` as the account part of the `otpauth://` label, after
`StrongAuthenticationOptions.Issuer` and a colon, percent-encoded as the Key URI
format requires: with the source above and `Issuer = "Example"`, the app lists
`Example:ada@example.com`. `RelyingPartyName` names passkeys only. A `Name`
holding `:` would move the issuer split, so TOTP falls back to `UserId` for it.

Tasselli resolves the source from the request scope at each passkey
registration and TOTP enrollment, including on the identity routes. A
`StrongAuthenticationService` built by hand takes it through the constructor
overload with an `IAccountDisplayNameSource?` parameter. Without a registration,
or with a null result, nothing changes. The passkey user handle stays the
Tasselli subject key and never carries product data. Tasselli treats both
names as untrusted: it trims each one, normalizes it to NFC and replaces it with
its default when it is empty, longer than 64 UTF-8 bytes (the length every
passkey authenticator must store), or holds control, format (bidi overrides,
zero-width characters), private-use, unassigned or lone surrogate characters.
Unlike `IIdentityPolicyProvider`, an invalid name does not throw; an exception
from the source propagates, before a TOTP enrollment challenge is created.
Names apply to new registrations and enrollments only: authenticators keep what
they stored for existing passkeys and TOTP entries.

`NativePasskeyOptions.RelyingPartyName` sets the relying-party name shown at
registration. Null, the default, keeps the RP ID as today; a value that breaks
the same rules fails options validation at startup.

### Accept passkeys from an Android app's WebView

An Android app that shows the site in a WebView with
`WEB_AUTHENTICATION_SUPPORT_FOR_APP` asks for passkeys as the app: the client
data then carries `android:apk-key-hash:<hash>` instead of the HTTPS origin, and
Tasselli refuses it. `NativePasskeyOptions.BrowserAndroidOrigins` lists the app
origins that browser sessions, BFF included, also accept:

```csharp
options.BrowserAndroidOrigins =
[
    "android:apk-key-hash:ERERERERERERERERERERERERERERERERERERERERERE",
];
```

The hash is the SHA-256 of the app's signing certificate (with Play App Signing,
Google's key) in base64url without padding. The list is empty by default, holds
at most 10 entries matched exactly, and a malformed entry stops the host at
start. It covers sign-in, second factor, step-up and enrollment and needs
`AddTasselliSessionHttp`; RP ID, challenge and user verification are still
checked. Native sessions ignore it and keep the fingerprints of their own client.

List only keys that sign your own apps, never a debug key in production. The
hash proves which signing key the app has, not which page asked: every page and frame that app's WebView opens is trusted as your site, and
Tasselli may not see that a frame was cross-origin. Keep the WebView on your own
origins. Tasselli cannot tell a WebView from a browser, so a listed origin is
accepted on any browser session. The app also needs Digital Asset Links with
`delegate_permission/common.get_login_creds` on the RP domain.
`MapTasselliAppAssociations` lists only the Android entries of `NativeClients`,
so serve `assetlinks.json` yourself for an app that has no native sessions.

## React to logins and security events

Two ports let a product react without joining
Tasselli's transactions.

`IPostLoginHook` runs after a new session is committed and before the response,
for every method, in registration order:

```csharp
public sealed class InviteHook(ProductInvites invites) : IPostLoginHook
{
    public async Task OnLoginAsync(PostLoginContext context, CancellationToken cancellationToken)
    {
        if (context.Method == LoginMethods.EmailLink)
        {
            // Marks the address stored for the subject, never context.EmailLinkLogin.
            await invites.MarkStoredEmailVerifiedAsync(context.Session.Authentication.Subject, cancellationToken);
        }
    }
}

services.AddScoped<IPostLoginHook, InviteHook>();
```

`PostLoginContext` carries the new `SessionState`, the `Method`, whether a
second factor completed the login (`SecondFactor`), the `ExternalIdentity` for
an OIDC login, `EmailLinkLogin` (the text typed to request the link, which
proves no address), the `Actor` for an impersonation start and `ProductContext`.
`ProductContext` is the `context` member of the login request: client input, so
verify anything in it, such as an invite code against the subject's verified
email, before you act on it. A product-owned OIDC completion reports
`Method = None` in the hook context.

The hook cannot veto a login; blocking belongs to the account resolver and the
facts source. It is best effort and at most once per session: an exception,
including a cancellation after the session committed, is counted on
`tasselli.post_login.failures` and the login succeeds. It never runs on a
replayed request (`SessionGrant.Replayed`), so write it idempotent by
`Session.Id` and put work that must happen into an outbox write. The login
response reflects the principal from before the hook; roles it grants apply from
the next request, and a hook that removes the reason for a product restriction
calls `LiftRestrictionAsync` itself. Tasselli login flows fill the scoped
`LoginFlowScope` before they start the session; a host that calls
`LoginWithInformationAsync` itself may call `LoginFlowScope.Set` first, and
without it `Method` is `LoginMethods.None`. A host that registered
`InteractiveSessionService` with its own factory keeps its constructor and gets
no hooks. Third-party session stores must set `SessionGrant.Replayed` in their
replay branch, as the EF store does.

`ISecurityEventObserver` reports a committed write, awaited in the request, in
registration order, at most once:

| `SecurityEventKind` | Emitted after |
| --- | --- |
| `PasswordSet`, `PasswordChanged`, `PasswordImportedReplace` | `SetPasswordAsync`, the change route, a `Replace` import |
| `PasswordReset` | A completed reset |
| `PasswordResetIssued` | A staff issue only, never a self-service request |
| `FactorEnrolled`, `FactorRemoved`, `RecoveryCodesRegenerated`, `FactorsReset` | The factor write |
| `LoginProviderUnlinked` | `ILoginProviderLinks.UnlinkAsync` returned true |
| `ImpersonationStarted` | The start commit |
| `ImpersonationEnded` | The impersonation's own logout or revoke, an end at refresh or authentication (staff deactivated, authorizer refusal), and each impersonation a store cascade ended |
| `SessionAssuranceRaised` | A factor enrollment raised its session to MultiFactor; `Method` is the enrolled factor |

`SecurityEvent` carries the kind, the subject, the time, the `ActorKey` or
`Actor` and, for factor events, the `Method`. It never carries a token,
password or code. Logins (use the hook), a rehash, an `IfAbsent` import,
self-service reset requests, failed writes and an impersonation that merely
expires emit nothing.

The impersonations that a store ends in a cascade are reported
too, one `ImpersonationEnded` per ended session after the commit, with the
target as `Subject` and the staff member as `Actor`: staff revoke-all and
revoke-others, the target revoking it, all or other sessions, a password set,
change, reset or replacing import of the staff member (any session effect), a
self-service password change of the target that signs out other sessions, a
staff reset issued with `revokeSessions`, and
`InteractiveSessionService.InvalidateSubjectAsync`. The store reports them
through `IInteractiveSessionStore.RevokeSessionReportingAsync`,
`RevokeOtherSessionsReportingAsync`, `InvalidateSubjectReportingAsync` and
`IPasswordCredentialStore.WriteReportingAsync`, each returning
`EndedImpersonation` (staff, target, session id, start reason code) values for
the rows it revoked in its transaction. The EF store implements them; a
repeated revoke or a replayed event id ends and reports nothing. Their default
implementations call the matching member without `Reporting` and return none,
so a third-party store
keeps writing audit rows and emits no event. A host that calls the store's
`InvalidateSubjectAsync` directly gets no event; it calls the service method
for one. An impersonation that ends because the target's credentials were
reset with `RevokeAll` (its security version changed, no row is revoked) still
emits nothing. An observer exception is swallowed and counted on
`tasselli.security_events.failures`; the `authentication_audit` row written in
the same transaction stays the durable record.

`StrongAuthenticationService` has a public constructor that takes
`IEnumerable<ISecurityEventObserver>` after the `AuthenticationActorScope`, and
the constructors without it stay. A host that registers a factory for
`StrongAuthenticationService` gets no events.

## Impersonate a user as staff

Off by default. A support member signs in as a target
user for a bounded time, every action stays attributable to the staff member, and
Tasselli refuses the operations that would let the staff member change the
target's credentials.

```csharp
public sealed class SupportImpersonation : IImpersonationAuthorizer
{
    public Task<ImpersonationGrant?> AuthorizeAsync(
        ImpersonationRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(
            request.ActorRoles.Contains("support") && !request.TargetRoles.Contains("support")
                ? new ImpersonationGrant(TimeSpan.FromMinutes(30))
                : null);
}

services.AddScoped<IImpersonationAuthorizer, SupportImpersonation>();
services.AddTasselliIdentity(options =>
{
    options.Impersonation.Enabled = true;
    options.Impersonation.MaximumLifetime = TimeSpan.FromHours(1);
});

app.MapTasselliImpersonation();
```

| Option (`TasselliIdentityOptions.Impersonation`) | Default | Rule |
| --- | --- | --- |
| `Enabled` | false | `MapTasselliImpersonation` throws at map time while false, or without an `IImpersonationAuthorizer` |
| `MaximumLifetime` | 1 hour | 5 minutes to 8 hours; a smaller grant wins, at least 1 minute |
| `StartFreshness` | 5 minutes | 1 to 15 minutes; the staff MultiFactor authentication must be this recent |

`POST /auth/identity/impersonation/{browser|native}` takes `{ "userId": "...",
"reasonCode": "...", "requestId": "..." }` from a staff session with CSRF. The
target is a user of the staff member's own authority, and `reasonCode` is a
product code of 1 to 64 characters from `A-Z a-z 0-9 . _ -`; record the reason in
your own audit. The route answers:

| Condition | Answer |
| --- | --- |
| Staff authentication older than `StartFreshness` | 401 `Authentication.StepUpRequired`, or `ReauthenticationRequired` when the staff account holds no factor a step-up can use (see [endpoint assurance](/tasselli-dotnet/0.41.0/en/strong-authentication#endpoint-assurance-and-the-actor-seam)); a step-up proof or elevation also counts |
| Staff member owes MFA setup | 403 `Authentication.MfaSetupRequired` |
| Authorizer returns null, or the target does not resolve | 403 `Authentication.AccessDenied` |
| The caller is already impersonating | 409 `Impersonation.ActorRefused` |
| The target is the staff member, or `reasonCode` is invalid | 400 `Authentication.InvalidInput` |

With `AddTasselliAccess`, the start is also a `StepUp` point of the
[access policy](/tasselli-dotnet/0.41.0/en/conditional-access#impersonation-start): a `Deny` answers 403
`Authentication.AccessDenied` and an unmet factor outcome 401
`Authentication.StepUpRequired`. The longer age of `ZoneStepUp` never applies to
the start.

The authorizer receives the actor and target subjects and roles. Deny
staff-to-staff and more privileged targets there: Tasselli decides nothing
about roles. It runs again at every refresh; null ends the session, and a
shorter `MaximumLifetime` returned then caps the absolute expiry from the start
of the session, never extending it.

A successful start returns the normal grant. The grant replaces the staff
cookies, and the staff session is revoked in the same transaction (the store
method `IInteractiveSessionStore.StartImpersonationAsync`), so neither an explicit
end nor expiry leaves a cookie-less staff session counting toward the staff
member's cap, and the browser is signed out when the impersonation ends. A start
retried with the same `requestId` replays the grant in the store, but over HTTP
the retry carries the revoked staff cookies and answers 401, so a client that lost
the response signs in again. The impersonation session:

- is never persistent, lives at most the clamped grant, and never counts toward
  the target's `MaximumSessions`;
- copies assurance, method and authentication time from the staff side, taking
  the step-up proof redeemed for the request, else a stronger current elevation,
  else the login;
- applies the staff member's MFA policy for admission, never the target's:
  Tasselli-derived `SetupRequired` and `PasswordChangeRequired` restrictions
  are ignored (`SessionPrincipal.RestrictionIsCredentialSetup`), a product
  restriction stays in force, `principal.Policy` still applies, and tenant MFA is
  judged on the staff member's factors;
- shows `actor` in `/auth/session/me`, the grants and `/state`, `act` in the
  session assertion and `PostLoginContext.Actor` and
  `IdentityPolicyContext.Actor`; the product reads `SessionIdentity.Session.Actor`
  for its own rules, such as hiding billing pages;
- writes `Authentication.ImpersonationStarted` on both accounts, and every
  audit row written inside it carries the staff `ActorKey`;
- appears in the target's [session list](/tasselli-dotnet/0.41.0/en/mobile-authentication) of the
  same application with `impersonation: true` and without the staff member, so
  the target can revoke it by id.

The session stays valid only while all of these hold, checked on every request:
the staff account keeps its security and session versions, the staff principal
still resolves in `ISessionPrincipalSource`, and the target session is not
revoked. So an impersonation ends on the staff member leaving it (the end route
below, or a logout), expiry, a staff revoke-all or revoke-others from any device,
any staff password change (sessions preserved or not), a staff factor reset, the
product deactivating the staff principal, the authorizer refusing at refresh, the
target revoking it or a reset of the target's credentials with `RevokeAll`. The
staff member signing out one other device does not end it. The end route, a
logout, a refresh refusal, a store cascade or an `InvalidateSubjectAsync` writes
`Authentication.ImpersonationEnded` on both accounts and emits the
`ImpersonationEnded` event (see the security events above); expiry, a staff factor
reset and a target reset with `RevokeAll` end it through the account versions,
with neither row nor event.

Inside the session these operations answer 409 `Impersonation.ActorRefused`,
and the error names the action from `ImpersonationActions`:

| Action | Operations |
| --- | --- |
| `tasselli.step-up` | Step-up begin and completion, `/auth/session/{profile}/elevate`, and any assurance gate without `AllowImpersonation()` |
| `tasselli.action-confirmation` | An action challenge and `POST /action-confirmations/verify`, whatever `AllowImpersonation()` says |
| `tasselli.access-administration` | The access administration routes and the two `DELETE /remembered-factors` routes, whatever `AllowImpersonation()` says |
| `tasselli.factor-management` | Factor enrollment and removal, recovery codes |
| `tasselli.password` | Password reauthentication and change |
| `tasselli.session-revocation` | Revoke-all, revoke-others and revoking another session |
| `tasselli.session-listing` | `/auth/session/{profile}/sessions` |
| `tasselli.login-provider-unlink` | Unlink |
| `tasselli.login-provider-link` | An OIDC link begin |
| `tasselli.signed-call` | `GetSignedCallPerson`, for a call to another service |
| `tasselli.notifications` | The routes of `MapTasselliNotifications` that write: mark as read, preferences and digest |
| `tasselli.credential-issue` | `CredentialService.IssueAsync` with a `CredentialActor.Impersonator`, which the host fills from `Session.Actor` |
| `tasselli.impersonation.nested` | Starting another impersonation |

To leave, post without a body to
`/auth/identity/impersonation/{browser|native}/end`, with CSRF in a browser:

| Condition | Answer |
| --- | --- |
| The session is an impersonation | 200 with the value `{ "signInRequired": true }`; the impersonation has ended and the browser cookies are cleared |
| The session is any other | 409 `Impersonation.NotActive`; nothing ends |
| The impersonation has already ended or expired | 401 `Authentication.InvalidSession` |

The route ends only the session that calls it, also when a product restriction of
the target applies. The staff member then signs in again. The staff session does
not come back: it was revoked at the start, and nothing inside an impersonation
can prove the staff member again, so a stolen impersonation credential never
becomes a staff session. The staff member's other sessions stay.

Logout and revoking the impersonation session itself are allowed too. Logout takes
the refresh token, so it is the exit for a client whose access token has expired
or whose requests the access policy refuses.

The 409 body is the `ResultEnvelope` on the identity routes and the flat `{code,
traceId}` on `/auth/session/*`.

## Related integration guides

Start with [choose an authentication path](/tasselli-dotnet/0.41.0/en/authentication-paths) for the client/identity decision, then [the BFF guide](/tasselli-dotnet/0.41.0/en/bff-authentication) for provider login.
For Tasselli-owned MFA policy and routes see [the identity routes](/tasselli-dotnet/0.41.0/en/identity-http), and for password storage and verification [passwords](/tasselli-dotnet/0.41.0/en/passwords).
