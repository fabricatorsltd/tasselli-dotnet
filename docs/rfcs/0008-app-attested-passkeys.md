# RFC 0008: App-attested passkeys

- Status: Proposed
- Target version: Not scheduled
- Created: 2026-12-17
- Discussion: [#16](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/16)
- Tracking issue: None
- Supersedes: None
- Superseded by: None

## Summary

A person whose second factor lives in the product's native app can finish a
browser sign-in, step-up or action confirmation with that app, through
standard WebAuthn. The product's app becomes a passkey provider on iOS 17+
and Android 14+. It holds a passkey for the product's relying party in the
device's secure hardware and never exports it. The signed-in app enrolls
that passkey with Tasselli through a new native route that carries app
attestation evidence, checked by the RFC 0006 attestation port. Tasselli
records the credential as app-attested. A policy can then require
app-attested passkeys where an organization requires the device key today.

The browser uses the ordinary passkey routes. The person picks "use a phone
or tablet", the operating system runs the WebAuthn hybrid transport, and
the product's app answers. The result is PhishingResistant: hybrid binds
the origin and checks proximity over Bluetooth.

Where hybrid does not reach the app, [RFC 0011](0011-device-key-qr-approval.md)
is the fallback, at MultiFactor. [RFC 0010](0010-fresh-factor-for-account-changes.md)
protects the password and the factors themselves. The feature is off by
default and opt-in per host. A real-device spike gates acceptance. Its first
part ran on 2026-12-30 and passed on two iPhones and a Pixel; what is left is
under [Unresolved questions](#unresolved-questions).

## Motivation

RFC 0006 made the device key count only on the native client that enrolled
it. As its drawbacks say, that leaves a dead end on the web:

- Under required MFA, a person whose only allowed factor is a device key gets
  a SetupRequired session or `Authentication.MfaSetupRequired` on the web,
  with `factorElsewhere: true` (`LoginFlowService.cs:2582-2604`,
  `AuthenticationPolicyEvaluator.cs:548-586`).
- Without required MFA, the same person cannot pass a web endpoint or action
  that declares MultiFactor (`ActionConfirmationFilter.cs:1130-1160`).

The organizations that hit this chose the device key so the factor stays on
one device and off syncing providers. Tasselli cannot offer them a passkey
with that property today:

- passkeys are registered with attestation "none"
  (`NativePasskeyVerifier.cs:256`);
- registration applies no policy (`:56-89`);
- `PasskeyCredential` keeps the backup flags and the attestation object,
  but no AAGUID and no record of how the credential was created
  (`AuthenticationModels.cs:132-149`);
- `AllowedFactors` can only say "passkeys", which means any passkey
  (`IdentityPolicyContracts.cs:55-57`).

WebAuthn attestation cannot close the gap on its own. iOS gives no
attestation for passkeys outside device management. Under attestation
"none", the AAGUID is whatever the authenticator claims. The backup flags
(BE and BS) do not help either: on the iPhones tried, a provider's answer
reached the server only with both set to 1, though the key never leaves the
phone.

So the server can learn that a passkey lives on only one device in just one
way: out of band, from the signed-in app that created it, through an
attested channel. RFC 0006 already has that channel.

## Guide-level explanation

### Terms

- **App-attested passkey:** a WebAuthn credential for the host's relying
  party. The product's app creates it while acting as a passkey provider.
  The private key sits in the Secure Enclave or the Android Keystore
  (StrongBox when available), is not exportable and is not synced. The app
  enrolls it out of band, with attestation evidence. Provenance
  `appAttested`.
- **Hybrid:** the WebAuthn cross-device transport (CTAP 2.2). The browser
  shows a QR code and the phone's operating system scans it. A Bluetooth
  check proves proximity. The provider on the phone then returns an
  assertion bound to the browser's origin.

### Register it

```csharp
builder.Services.AddStrongAuthentication(options =>
{
    options.Methods |= StrongAuthenticationMethods.Passkey;
});
builder.Services.AddTasselliIdentity(options =>
{
    options.Mfa.AllowedFactors |= StrongAuthenticationMethods.Passkey;
    // Only app-attested passkeys count and may be enrolled.
    options.Mfa.Passkeys = PasskeyProvenanceRequirement.AppAttested;
});
// Attestation evidence is checked by the RFC 0006 port.
builder.Services.AddSingleton<IDeviceKeyAttestationVerifier, MyAttestationVerifier>();
builder.Services.AddTasselliAppPasskeys(options =>
{
    options.Clients = ["ios", "android"];  // native client ids
    // options.AllowedAaguids = [...];     // soft filter, see below
});
```

A host that registers nothing sees no change. App-attested enrollment
without the requirement only records provenance.

A host registers one authority: `StrongAuthenticationOptions.Authority`
takes a single value per registration. So the per-host registration is the
per-authority opt-in, and `MfaPolicy.Passkeys` narrows it per subject and
tenant through an `IIdentityPolicyProvider`.

### Enroll the passkey in the app

1. The person signs in to the app and turns on "sign in on the web with this
   phone". The app checks that the phone can hold the passkey and that it is
   enabled as a passkey provider (see
   [What the app must do](#what-the-app-must-do)).
2. The app calls `POST /factors/passkeys/app-enrollment` with `{name}` and
   gets `{challengeId, message, userHandle, relyingPartyId, expiresAt}`.
3. The app:
   - creates a P-256 key in hardware;
   - builds the credential id;
   - signs `message` with the new key, behind the biometric prompt;
   - gets app attestation evidence that commits to the message and the key
     (see [Enrollment](#enrollment)).
4. The app sends `POST .../app-enrollment/complete` with `{challengeId,
   credentialId, publicKey, signature, attestation, backupEligible,
   backedUp, aaguid?}` and gets the usual enrollment answer.
5. On iOS the app registers the credential with the system, so the system
   offers it for the relying party. Android needs no registration: it asks
   the provider at each request.

### Sign in on the web

The browser asks for a passkey as it does today. The person chooses "use a
phone or tablet" and scans the system QR code with the phone's camera. The
phone checks Bluetooth proximity, then hands the request to the product's
app, which shows the biometric prompt. The browser receives an assertion
and the login completes at PhishingResistant. Tasselli adds no browser
route.

When that does not work, the person can choose "Approve with the app
instead", which is the fallback of RFC 0011.

## Reference-level explanation

Not implemented. Everything below is new unless a path is cited as
existing. Line references are to the 0.35.0 release.

Out of scope:

- the QR approval fallback (RFC 0011);
- the fresh-factor rule for account changes (RFC 0010);
- WebAuthn attestation formats;
- device-bound credentials outside the product's own provider.

### Current source boundaries

- Passkeys: `NativePasskeyVerifier` wraps ASP.NET Core Identity passkeys,
  with `AttestationConveyancePreference = "none"` and user verification
  required (`src/Tasselli.Authentication.AspNetCore/NativePasskeyVerifier.cs:248-260`).
  `VerifyRegistrationAsync` checks the ceremony and the user handle and
  applies no further policy (`:56-89`). `FromNative` and `ToNative` convert
  the stored credential (`:300-320`), and assertions run through Identity's
  `PerformAssertionAsync` against the stored COSE key.
- `PasskeyCredential` holds id, name, public key, sign count, transports,
  `IsUserVerified`, `IsBackupEligible`, `IsBackedUp`, the attestation object
  and client data, and no AAGUID or provenance
  (`src/Tasselli.Application/Security/StrongAuthentication/AuthenticationModels.cs:132-149`).
- A user-verified passkey assertion achieves PhishingResistant
  (`src/Tasselli.Authentication/StrongAuthenticationService.cs:1743-1745`).
- Policy: `MfaPolicy.AllowedFactors` names factor kinds only
  (`src/Tasselli.Application/Security/StrongAuthentication/IdentityPolicyContracts.cs:48-57`),
  filled from options by the default provider
  (`src/Tasselli.Authentication/IdentityPolicyProvider.cs:75-100`).
  Enrollment routes check it through `RequireAllowedFactorAsync`
  (`src/Tasselli.Authentication.AspNetCore/IdentityEndpoints.cs:801`, used
  by the passkey enrollment at `:661-690`). `AuthenticationFactorState`
  counts every passkey in `PasskeyCount`
  (`AuthenticationPolicyEvaluator.cs:10-16`), from the summary column of the
  same name (`AuthenticationRecords.cs:16`, `EfStrongAuthenticationStore.cs:720`).
- Attestation port: `IDeviceKeyAttestationVerifier` with
  `DeviceKeyAttestationRequest(Subject, ClientId, Platform, ApplicationId,
  PublicKey, Message, Format, Evidence)` and a verdict string; evidence must
  commit to the SHA-256 of the enroll message, and a timeout of 10 seconds
  refuses with `Authentication.AttestationUnavailable`
  (`src/Tasselli.Authentication.AspNetCore/DeviceKeyRegistration.cs:10-42`).

### Decisions

1. Standard WebAuthn hybrid to the product's app acting as a passkey
   provider. Tasselli adds no browser route.
2. App-attested enrollment: a native route enrolls a passkey the app
   created, with proof of possession and app attestation evidence. The
   evidence is checked by the RFC 0006 port, which gains a `Kind`. The
   credential is stored as a passkey with `Provenance = AppAttested`.
3. Policy: `MfaPolicy.Passkeys` is `Any` by default, or `AppAttested`.
   - It decides which passkeys count for compliance, login, step-up and
     enrollment, per subject and tenant.
   - It is enforced at every passkey use, passwordless login included.
   - A use never resets the stored provenance.
4. No BE=0 requirement: on iOS only BE=1 with BS=1 works for a provider
   credential. Device binding is asserted by the attested app at enrollment,
   not by the flags, on both platforms.
5. An optional AAGUID allowlist for browser-registered passkeys. It is
   documented as a soft filter, never as a control.
6. An app-attested passkey is PhishingResistant, like any user-verified
   passkey. Under `AppAttested`, the first one is held to RFC 0006's
   recovery code rule.
7. One summary column, so the host generates a migration.

### What the platforms give

The platform facts, from the sources in [Prior art](#prior-art). What the
phones confirmed is in the next section:

- iOS 17 and later run third-party passkey providers
  (`ASCredentialProviderExtension`). Apple staff state that the system gives
  hybrid support to every enabled provider extension.
- Android 14 and later run providers through `CredentialProviderService`.
  Hybrid reaches third-party providers in practice. Google does not state
  it, there are OEM gaps, and Chromium has had regressions. Google Play
  services carries the hybrid request to the provider; whether anything does
  on devices without it is a spike item.
- Hybrid is phishing resistant. The client data binds the origin, the
  platform checks the relying party id, and the tunnel needs Bluetooth
  proximity, so a phishing proxy cannot relay it.
- On iOS the provider builds the authenticator data and, according to Apple,
  must set BE=1 and BS=1 or the system rejects the response. Apple DTS calls
  this deliberate. Apple staff have also written that a device-bound
  credential is not a passkey and cannot be returned by a provider extension.
  How that is enforced is unknown. Today a provider can keep the key in the
  Secure Enclave as `ThisDeviceOnly` and never export it. The flags then claim
  a backup that does not exist. Apple staff also answered that using App
  Attest out of band, as this design does, is fine.
- iOS gives no WebAuthn attestation for passkeys outside device management.
  An AAGUID under attestation "none" is whatever the authenticator says.
- Gaps: Firefox on Linux has no hybrid; a desktop without Bluetooth cannot
  use it; device management can block providers or Bluetooth; the person
  must enable the provider in the system settings.

The iOS position is plain: this works today against Apple's stated design
and could be blocked by a later release. RFC 0011 exists for that day as
much as for the gaps.

### What the phones answered

Tried on 2026-12-30 with a test provider app, a test host and the QR code
shown by a browser on macOS. The passkey was made in the app and enrolled out
of band; no browser ever registered it.

| Phone | BE 1, BS 1 | BE 1, BS 0 | BE 0, BS 0 |
| --- | --- | --- | --- |
| iPhone 15 Pro Max, iOS 27.3 | Verified | Failed | Failed, twice |
| iPhone 11, iOS 18.7.8 | Verified | Failed | Failed |
| Pixel 8 Pro, Android 17 | Verified | Verified | Verified |

- The numbers are small. Each failed cell is one sign-in unless marked.
  BE 1 with BS 1 was verified three times with two passkeys on the iPhone 15
  Pro Max, once on the iPhone 11, and twice with two passkeys on the Pixel.
  The Pixel's other two cells are one passkey used once each.
- Every verified assertion had user presence and user verification, sign
  count 0 and the expected user handle. The stored credential had an empty
  attestation object, and Identity accepted it.
- In the failed cases the server had accepted the enrollment, and no assertion
  reached it at the later sign-in. On the iPhone 15 Pro Max the extension had
  found the passkey and signed, and the browser showed an error. The test does
  not show whether iOS or the browser dropped the answer, nor why.
- On the iPhone 11 the first enrollment with BE 1 and BS 0 created nothing and
  showed no error; the second worked. The cause is not known.
- So on iOS the app declares BE=1 and BS=1, and the flags cannot say that
  the passkey is bound to one device. On Android they can say it, with BE=0
  and BS=0. The server relies on the enrollment evidence on both.
- App Attest evidence was verified up to Apple's root on both iPhones, in
  the development environment only. Android Key Attestation was verified up
  to Google's root on the Pixel: key in StrongBox, biometric for each use,
  verified boot, locked bootloader. The test verifier does not read Google's
  list of revoked certificates.

### What the app must do

**Before it enrolls.** The app checks the phone before it asks for a
challenge, and tells these cases apart, each with what the person can do:

- no screen lock;
- a screen lock but no face or finger;
- biometry not allowed for this app;
- biometry locked after too many tries;
- no secure hardware.

The system does not do this for the app: an iPhone without a passcode turned
the provider on, then failed to make the key with an error of its own.

**When the lock or the biometry changes later.** The app creates the key with
`.biometryCurrentSet` on iOS, and on Android for biometric use only, with
`setInvalidatedByBiometricEnrollment(true)`. By the platforms' documentation:

- on Android, the key ends when a face or finger is added, when all of them
  are removed, or when the screen lock is removed. Removing one of several is
  not listed as a cause;
- on iOS, the key ends when a finger is added or removed, or when the face is
  enrolled again. A second face and the removal of the passcode are not
  mentioned.

None of this was tried on a phone yet (item 14 of the spike).

The app shows "activate again", not an error. Activating again is a new
enrollment under the same rules, so it needs MultiFactor from another factor.
Without one, the person uses a recovery code, where the policy allows factor
replacement, or a staff reset.

The dead passkey stays on the server meanwhile. It is listed, and it counts
for the policy and for `MaximumPasskeys`, until it is removed. After the new
enrollment the app removes it through `DELETE /factors/{factorId}`. In RFC
0010's `FreshFactor` mode:

- the removal asks for a PhishingResistant proof, which the new passkey can
  give (MultiFactor when the host sets `RemovalLevel` so);
- if the new passkey was enrolled with a weaker proof, such as TOTP, its
  proof is refused with `Authentication.RecentFactorCooldown` until
  `availableAt`, 24 hours by default. The app keeps the old credential id and
  offers the removal again then;
- a Recovery session that enrolled the new passkey can remove the old one at
  once, unless its codes are themselves within their cooldown.

**Turning the provider on.** The app takes one of the places iOS has for
AutoFill providers. On the one phone where the limit was met (iOS 27.3), it
was three: with three already on, the system showed the request, answered
that the provider was on, and left it off. The app therefore reads
`ASCredentialIdentityStore.state().isEnabled` after the request and, when it
is false, tells the person that the limit may be reached and another provider
may have to be turned off.

**Who may ask, on Android.** Any app can call Credential Manager in the name
of a site, so the provider answers only callers it knows by package and
signing certificate. There are two kinds:

- *Callers that speak for a web origin*: browsers, and Google Play services
  for the QR code. The provider signs for the origin they name.
- *The product's own app*, for its own step-ups. It names no web origin, and
  one that does is refused. The provider writes the client data itself, with
  the origin `android:apk-key-hash:` and the hash of the app's certificate,
  which Tasselli already checks against the native client's fingerprints. This
  was not tried on a phone yet.

The list of the first kind:

- holds several certificates for one package. The first QR sign-in on the
  Pixel failed because Play services was signed with a certificate the list
  did not have;
- keeps them in one entry, since androidx `CallingAppInfo.getOrigin` reads
  only the first entry of a package;
- can be updated without a new release of the app, from a source the app
  authenticates. To the person a missing certificate looks like a broken
  sign-in.

**Sign out and remove the account.** These are two actions, and the app names
them apart:

- *Sign out* ends the app session. The passkey stays, and still answers
  browsers for that account, also after another account signs in to the app.
- *Remove the account from this phone* removes the passkey on the server
  through `DELETE /factors/{factorId}`, then deletes the key, its record and,
  on iOS, the identity registered with the system. The server comes first
  because the removal may need a proof from this same passkey (RFC 0010). When
  the server refuses, for example because it is the last required factor, or
  cannot be reached, the app keeps the key and says why.

  A passkey already gone from the server counts as removed there: `GET
  /factors` does not list it, or the removal answers
  `Authentication.FactorUnavailable`. The app notes that the server part is
  done before it deletes anything, deletes the record last, and treats what is
  already missing as deleted, so an interrupted removal can be repeated. A
  person who can no longer sign in may delete the passkey from the phone only;
  the app then says that the server may still list it.

### Enrollment

| Method and path | Body | Answer |
| --- | --- | --- |
| POST `/factors/passkeys/app-enrollment` | `{name}` | `{challengeId, message, userHandle, relyingPartyId, expiresAt}` |
| POST `/factors/passkeys/app-enrollment/complete` | `{challengeId, credentialId, publicKey, signature, attestation, backupEligible, backedUp, aaguid?}` | the enrollment answer and `credentialId` |

Start fails when `AddTasselliAppPasskeys` is registered without an
`IDeviceKeyAttestationVerifier`, since evidence is mandatory on these
routes, or when a listed client is not in `SessionHttpOptions.NativeClients`.

Both routes need a native session of a client in `AppPasskeyOptions.Clients`
(each also listed in `SessionHttpOptions.NativeClients`). A browser session
answers 403 `Authentication.MethodUnavailable` before the body is read. They
follow the passkey enrollment routes: the same factor management rule
(`ManagementAsync`), `RequireAllowedFactorAsync(Passkey)`,
`MaximumPasskeys`, impersonation refused, `RepairKinds`,
`AcceptTasselliStepUp`, and the session raise through `EnrolledAsync`.

- **Begin** creates a challenge with purpose `PasskeyAppEnrollment` and
  returns the user handle (`AuthenticationRules.SubjectKey`, as the browser
  ceremony uses) and the relying party id of `NativePasskeyOptions`, so the
  provider stores a credential the browser ceremony will find. `message` is
  an RFC 0006 style ASCII message under its own domain,
  `tasselli-app-passkey/1`, with lines `client:`, `binding:` (the RFC 0006
  hash of the native binding), `challenge:`, `expires:`, `rp:` and `user:`.
- **Complete** checks, in order:
  1. `publicKey` is a COSE EC2 P-256 ES256 key, at most 128 bytes.
     `credentialId` is 16 to 64 random bytes in base64url. `backedUp`
     without `backupEligible` is refused: WebAuthn forbids it, and Identity
     would refuse every later assertion.
  2. `signature` is an ES256 DER signature over the message by that key,
     under RFC 0006's strict parsing. This is proof of possession.
  3. The credential id is unused in the authority, through the existing
     authority-wide index (`FindByPasskeyAsync`,
     `AuthenticationPorts.cs:27`), before any attestation call: the id is
     chosen by the app, and a taken id answers 409
     `Authentication.FactorAlreadyExists` without spending the verifier.
  4. The attestation evidence goes to `IDeviceKeyAttestationVerifier` with
     `Kind = AppPasskey` (below), `PublicKey` as the SubjectPublicKeyInfo DER
     of the same key and `Message` as the enroll message. The evidence must
     bind the key: for `android-key`, the attested certificate is that key
     and its challenge is SHA-256 of the message; for `apple-app-attest` and
     `apple-app-assert`, the client data hash is one SHA-256 over the message
     bytes followed by the SPKI bytes, `SHA-256(message || SPKI)`, since App
     Attest attests its own key and would otherwise not name the passkey key.
     The verdict is stored. A rejection is
     `Authentication.AttestationRejected` and an outage is 503
     `Authentication.AttestationUnavailable`, both failing closed. Evidence
     is mandatory on this route, whatever `DeviceKeyOptions.Attestation`
     says, since provenance is the route's only purpose.

     In production the verifier must refuse App Attest evidence from the
     development environment, and an Android chain with a certificate that
     Google lists as revoked. Without a current copy of that list it reports
     an outage.
- The stored `PasskeyCredential` takes `IsUserVerified = true`, the BE and BS
  flags the app declares, empty attestation object and client data, and the
  new members below. Its transports are `internal` and `hybrid`: a browser
  that receives the id in `allowCredentials` may not offer the QR code
  without `hybrid`. An assertion whose BE differs from the stored value is
  refused by Identity, as today; a change of BS is accepted and stored.

The attestation port gains a member, a behavior change of an existing port:

```csharp
public enum DeviceKeyAttestationKind { DeviceKey = 0, AppPasskey = 1 }
// DeviceKeyAttestationRequest gains:
public DeviceKeyAttestationKind Kind { get; init; }  // DeviceKey for every RFC 0006 call
```

An RFC 0006 verifier that ignores `Kind` sees a message whose first line is
`tasselli-app-passkey/1` and a different commitment rule on iOS. The guide
ships a sample verifier that switches on `Kind`, and the migration notes
say a verifier must accept or reject `AppPasskey` explicitly.

What the evidence proves differs by platform, as in RFC 0006. Android Key
Attestation describes the key itself: hardware or StrongBox, user
authentication, package and signing certificate. App Attest proves that a
genuine instance of the app on a genuine device sent the enrollment. It does
not prove how the passkey key was created; the server takes the app's word
for that. The verdict string records which one the verifier saw, and for App
Attest whether the environment was development or production.

The completion sets `EnrollmentAssurance` and `CooldownStartsAt` on the new
credential exactly as any enrollment does under [RFC 0010](0010-fresh-factor-for-account-changes.md)'s
recent factor cooldown.

### The credential and the policy

```csharp
public enum PasskeyProvenance { Ceremony = 0, AppAttested = 1 }
public enum PasskeyProvenanceRequirement { Any = 0, AppAttested = 1 }

// PasskeyCredential gains, as init members:
public PasskeyProvenance Provenance { get; init; }   // Ceremony for every existing row
public string? ClientId { get; init; }               // AppAttested: the enrolling native client
public string? AttestationVerdict { get; init; }     // AppAttested: the port's verdict
public string? Aaguid { get; init; }                 // from authenticator data, or declared by the app

// MfaPolicy gains:
public PasskeyProvenanceRequirement Passkeys { get; init; }  // Any
```

- Under `AppAttested`, only app-attested passkeys count, for compliance,
  for the login second factor, for the step-up level and methods, and for
  `HasFactor`. The ordinary passkey enrollment routes answer 403
  `Authentication.MethodUnavailable` for that subject. Passkeys the subject
  already holds stay listed and can be removed, but count for nothing.
- Enforcement at use. Counting alone is not enough: `CompletePasskeyAsync`
  (`StrongAuthenticationService.cs:1649`) rates any user-verified assertion
  PhishingResistant (`:1743-1745`) after checking only that the policy
  allows `Passkey`. Under `AppAttested`, right after `VerifyAssertionAsync`
  returns, a credential whose `Provenance` is `Ceremony` is refused with
  403 `Authentication.MethodUnavailable` for every purpose: passwordless
  passkey login (`StrongAuthenticationService.cs:521`), the login second
  factor (`LoginFlowService.cs:515`), step-up
  (`StrongAuthenticationService.cs:559`) and action confirmation. Before
  that, `CreateAssertionAsync` (`NativePasskeyVerifier.cs:91`) lists only
  app-attested credentials in `allowCredentials` for a known subject. A
  known subject with no app-attested passkey is refused with 403
  `Authentication.MethodUnavailable` before any options are created: an
  empty `allowCredentials` would mean "any discoverable credential", so it
  is never emitted. A discoverable passwordless login has no subject yet and
  relies on the check after verification.
- Policy changes. `Any` to `AppAttested` does not end anything already
  granted: sessions, elevation windows and RFC 0002 remembered grants that
  came from a ceremony passkey stay valid until they expire. A host that
  wants them gone runs revoke-all for the affected subjects or bumps their
  security version; the guide shows it. `AppAttested` to `Any` makes the
  ceremony passkeys count again at once, which the guide also states.
- Use keeps provenance. `Used` (`StrongAuthenticationService.cs:1752-1763`)
  replaces the stored credential with the record the verifier returns,
  which `FromNative` (`NativePasskeyVerifier.cs:301-314`) builds fresh, so
  the new members would reset to their defaults on first use and the
  subject would lose its app-attested factor. `Used` and the retry path
  therefore copy only `SignCount`, `IsBackedUp` and `LastUsedAt` onto the
  stored credential and keep every other member.
- `AuthenticationFactorState` gains `AttestedPasskeyCount`, read from a new
  nullable summary column on `authentication_accounts` and written by
  `Summarize`. A row written before it reads as zero, and the payload
  fallback counts it when the column is null.
- `GET /factors` lists `provenance` and `attestation` for passkeys, written
  only for app-attested ones. `/state` `mfa` gains
  `passkeys: "appAttested"` when the requirement applies.
- Recovery: under required MFA with `AppAttested`, the first app-attested
  passkey that becomes the subject's only factor follows RFC 0006's
  recovery rule. Codes are issued in the same commit, and the start check
  needs `AllowRecoverySessions` and `AllowRecoveryFactorReplacement`. The
  phone is the only key, so losing it is the same event as losing a device
  key.

### AAGUID allowlist

`AppPasskeyOptions.AllowedAaguids` (empty by default) refuses a browser
passkey registration whose authenticator data names another AAGUID. It
steers people towards the product's provider and away from a synced
manager by mistake. Under attestation "none" any authenticator can claim
any AAGUID, so this is a soft filter: it never sets provenance and never
raises assurance. Only the app-attested route does.

### Assurance and composition

An app-attested passkey assertion is PhishingResistant, through the existing
passkey routes and `StrongAuthenticationService.cs:1743-1745`, with the two code
changes above: the provenance check after verification and `Used` keeping the
stored members. Remembered factors, zones, action confirmation, `/elevate` and
the management rule treat it as any passkey. The native app can also use the
same credential for its own step-ups through the platform passkey API. RFC 0006
device keys stay for the app's silent "confirm with Face ID" and for RFC
0011.


### Kit

No new browser route. The Kit's passkey ceremonies already call
`navigator.credentials.get`, and the browser offers hybrid. The Kit adds:

- the `provenance` label in the security panel;
- when `mfa.passkeys` is `appAttested`, it hides "add a passkey" on the web
  and says "add it from the app" instead.

The "Approve with the app instead" link belongs to RFC 0011.

### Migration notes

Tasselli is 0.x. These go in the changelog:

- `AuthenticationPurpose` gains `PasskeyAppEnrollment`.
- `PasskeyCredential` and `MfaPolicy` gain init members. A payload written
  before this release reads as `Ceremony` provenance and `Any`.
- A nullable `AttestedPasskeyCount` column on `authentication_accounts`;
  the host generates its migration. A host `IStrongAuthenticationStore`
  without summaries keeps working through the payload fallback.
- `DeviceKeyAttestationRequest` gains `Kind`. An existing RFC 0006 verifier
  now also receives `AppPasskey` requests. These carry a different message
  domain and, on iOS, a different commitment. The verifier must accept or
  reject them explicitly; the guide's sample verifier shows both.
- `IdentityPolicyRules` validates `MfaPolicy.Passkeys`: `AppAttested`
  needs `Passkey` in `AllowedFactors` and `AddTasselliAppPasskeys`
  registered.
- Wire: `GET /factors` gains `provenance` and `attestation`, and `/state`
  `mfa` gains `passkeys`. Both are additive.
- A host `IIdentityPolicyProvider` that returns `Passkeys = AppAttested`
  makes the subjects' existing passkeys count for nothing. The guide says
  to announce it and to enroll from the app first.
- `factorElsewhere` disappears where an app-attested passkey makes the
  subject compliant on the web.

### Test plan

- Unit: the `tasselli-app-passkey/1` message writer against a fixed vector;
  COSE key parsing (wrong curve, wrong algorithm, oversized); credential id
  bounds; SPKI conversion of the COSE key for the attestation request.
- Service over the memory store: enrollment with each attestation outcome
  (accepted, rejected, throwing, timing out), possession signature failures,
  duplicate credential id, `MaximumPasskeys`, the management rule, the
  recovery codes rule under `AppAttested`.
- Policy: `Passkeys = Any` changes nothing; `AppAttested` counts only
  app-attested passkeys for compliance, login, step-up and `HasFactor`,
  refuses ordinary enrollment, keeps old passkeys listed and removable; per
  tenant through a policy provider.
- Assertion: an app-enrolled credential (empty attestation object and
  client data) verifies through `PerformAssertionAsync`. An assertion whose
  BE differs from the enrolled flag is refused; one whose BS differs is
  accepted and the new BS is stored. BS 1 with BE 0 is refused, at enrollment
  and at assertion.
- Sample verifier: in production it refuses App Attest evidence from the
  development environment and an Android chain with a revoked certificate,
  and reports an outage without a current revocation list.
- Provenance survives use: enroll through the app route, assert through
  the browser and the native platform API, retry after a concurrency
  conflict; provenance, client, verdict and AAGUID are unchanged after
  each, and only sign count, BS and last use change.
- `AppAttested` refuses a ceremony passkey after verification, unspent and
  without a use, for passwordless login, the login second factor, step-up
  and action confirmation; `allowCredentials` holds only app-attested
  credentials for a known subject.
- Policy flips: `Any` to `AppAttested` keeps existing sessions, elevation
  windows and remembered grants until revoke-all or a security version bump;
  `AppAttested` to `Any` counts ceremony passkeys again at once.
- Attestation port: `Kind` is `DeviceKey` on every RFC 0006 call and
  `AppPasskey` here; a taken credential id is refused before the verifier
  is called.
- AAGUID allowlist: refusal of another AAGUID at browser registration, no
  effect on provenance or assurance.
- EF store on SQLite, PostgreSQL 16 and SQL Server 2022: the new members in
  the payload, a payload from 0.35.0, the summary column (null reads as
  zero).
- HTTP: golden shapes of the two routes, `GET /factors`, `/state`; browser
  session refused; body limits; impersonation.

### Delivery plan

The rest of the device spike comes first and gates the plan. Then one commit
per slice, in a release chosen at acceptance:

1. Contracts: provenance, `MfaPolicy.Passkeys`, options, `Kind` on the
   attestation port, the enroll message writer with its vector, COSE
   parsing.
2. Service:
   - app enrollment through the attestation port;
   - policy counting and enforcement at use;
   - `Used` keeping the stored members;
   - the recovery rule;
   - the AAGUID allowlist.
3. EF store: payload members, the summary column, provider tests, a
   persistence rules row.
4. Routes, `GET /factors` and `/state`, with HTTP tests.
5. Guides, with the Italian copy and the changelog:
   - the host guide;
   - the native provider guide: the iOS extension and the Android service,
     key creation, credential identity registration, and the rules of
     [What the app must do](#what-the-app-must-do);
   - the sample verifier.

The Kit change ships in the Kit release that pairs with it.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Real-time phishing | A proxy relays the password and the passkey request | Hybrid binds the origin in the client data, the platform checks the relying party id, and the tunnel needs Bluetooth proximity. PhishingResistant. |
| Synced or exported key | The "device-bound" passkey ends up in a synced manager | The app creates the key `ThisDeviceOnly` in hardware and never exports it; the server records only what the attested app enrolled. The BE and BS flags cannot tell (iOS works only with both at 1), so the guarantee rests on the attested app's code, as RFC 0006's key settings do. |
| Modified app | A repackaged app enrolls a software key | App Attest or Android Key Attestation through the port, mandatory on the route, failing closed. In production the verifier refuses development App Attest evidence and Android chains with a certificate revoked by Google. Android attests the passkey key itself; on iOS the client data hash is SHA-256 over the message followed by the key's SPKI, so the evidence names the key, though it proves the app instance and not the key's storage, which the verdict records. |
| Synced passkey under the requirement | A ceremony passkey (synced or otherwise) is used after `AppAttested` applies | Refused after verification for every purpose, passwordless login included, and left out of `allowCredentials`; sessions and grants issued before the change stay until revoked, as documented. |
| Provenance loss | A use rewrites the credential and drops its provenance | `Used` copies only sign count, BS and last use onto the stored credential; tested. |
| Enrollment by a thief | A stolen session enrolls an attacker's app passkey | The factor management rule, the same as every passkey: fresh authentication, and MultiFactor once any factor exists. |
| Hostile app on the phone | An Android app asks the provider for an assertion in the name of the site | The provider answers only callers known by package and signing certificate: browsers and Play services for a web origin, and the product's own app, which cannot name one. |
| Account left on the phone | The person signs out and believes the passkey is gone | Sign out and account removal are separate actions; removal revokes on the server and deletes the key, and can be repeated after an interruption. |
| Spoofed AAGUID | A synced manager claims the product's AAGUID at browser registration | The allowlist is a soft filter and never sets provenance; only the attested route does. |
| Platform change | A later iOS release refuses device-bound provider credentials | RFC 0011, and the policy can be relaxed per tenant. The guide states this risk to hosts. |
| Provider blocked or missing | Device management blocks providers or Bluetooth, or Android lacks Play services | RFC 0011, at MultiFactor. Endpoints that ask PhishingResistant stay unreachable there, by design. |
| Lockout | The phone is lost | Recovery codes enforced under `AppAttested` as for RFC 0006 device keys; recovery factor replacement; staff reset. |

Account changes are out of this table. A relayed or stolen session's
ability to change the password and the factors is RFC 0010's subject.

## Drawbacks

- It depends on platform behavior Tasselli does not control. On iOS it works
  against Apple's stated design. On Android it works in practice, without a
  documented guarantee.
- Every product that wants it must ship a passkey provider extension or
  service, register credentials with the system, and teach people to turn
  the provider on in the settings. That is real native work, not a Tasselli
  setting. On iOS the app also takes one of a limited number of provider
  places, and on Android its list of callers needs upkeep.
- It leaves gaps (Firefox on Linux, no Bluetooth, device management, some
  Android devices). Those need RFC 0011, which is weaker.
- A migration for one column.

## Rationale and alternatives

- **The QR approval alone.** Simpler for products, with no provider
  extension, but MultiFactor and open to relay. Kept as RFC 0011, for the
  gaps.
- **Passkeys beside the device key, any provider.** Works today and is
  phishing resistant, but passkeys may sync, which these organizations
  refused. The provenance requirement is what makes passkeys acceptable to
  them.
- **Require BE=0 for device binding.** Both iPhones failed with BE=0, so
  this would exclude iOS entirely. Rejected.
- **WebAuthn attestation instead of app attestation.** iOS gives none for
  passkeys outside device management, and "none" carries a self-asserted
  AAGUID. Rejected as the control; kept as a soft AAGUID filter.
- **Reuse the RFC 0006 device key as the passkey.** That would put one key
  in two protocols, and the provider extension would need the app's
  biometry-bound key. A separate key per credential is cleaner and costs
  nothing.
- **Count the device key on every client.** Removes RFC 0006's protection
  against a stolen password on another client. Rejected.
- **Doing nothing.** Organizations that want a single-device factor keep a
  web that dead-ends, or allow a factor they chose not to.

## Prior art

Platform behavior, as reviewed in December 2026:

- Apple developer forums, with Apple staff answers: threads
  [829541](https://developer.apple.com/forums/thread/829541) (using App
  Attest out of band is fine),
  [813844](https://developer.apple.com/forums/thread/813844) and
  [787629](https://developer.apple.com/forums/thread/787629) (the provider
  must set BE and BS to 1, and the system rejects a response without them,
  by design; hybrid for every enabled provider extension; "a device-bound
  credential is not a passkey" for provider extensions).
- Android developers: the
  [credential provider guide](https://developer.android.com/identity/sign-in/credential-provider)
  and the Credential Manager form factors page.
- [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/), section 4
  (terminology, backup flags) and 5.1.4 (`get()`): origin binding and the
  relying party id check. Hybrid behavior itself is specified in CTAP 2.2,
  below.
- [Mozilla bug 1543674](https://bugzilla.mozilla.org/show_bug.cgi?id=1543674):
  hybrid support in Firefox, absent on Linux.
- [passkeys.dev](https://passkeys.dev/), the Android device support
  reference (December 2026).
- [FIDO specifications](https://fidoalliance.org/specifications/), CTAP 2.2
  hybrid transport: the QR code, the Bluetooth proximity check and the
  tunnel.


## Unresolved questions

- **Device spike, a gate before acceptance.** The planned matrix was iOS 17,
  iOS 26, a Pixel on current Android with Google Play services, and a Samsung
  device on current One UI. The Pixel was tried; the iPhones ran iOS 18.7.8
  and 27.3 instead. iOS 17, iOS 26 and Samsung are open for every item.
  1. A provider-held key created `ThisDeviceOnly` in the Secure Enclave
     (iOS) or in StrongBox or the TEE (Android) is returned through hybrid
     to Chrome and Safari on macOS and to Chrome and Edge on Windows, with
     user verification, and the assertion verifies on the server against
     the out-of-band enrolled COSE key. *Answered for a browser on macOS,
     which was not recorded. Open: Safari by name, Windows, a key in the
     TEE.*
  2. The BE and BS flags the provider can set and the platform reports, on
     each OS, at registration and at assertion. BE must be stable across
     assertions; BS may change. *Answered, see
     [What the phones answered](#what-the-phones-answered). That BE is
     stable rests on one iPhone passkey used twice.*
  3. That the out-of-band credential is offered by the system: identity
     registration (`ASCredentialIdentityStore` on iOS, the provider's
     answer on Android) without a WebAuthn registration ceremony in a
     browser. *Answered: yes on both.*
  4. That the iOS extension can use a key the app created, behind the
     biometric, through a shared keychain access group, and that no iOS
     version in the matrix refuses the credential. *Answered: yes on the two
     versions tried, with BE=1 and BS=1.*
  5. App Attest (iOS) and Android Key Attestation (on the passkey key
     itself) evidence that commits to the enroll message hash and that a
     sample verifier accepts. *Answered up to the roots. Open: App Attest in
     production, which needs a distributed build, `apple-app-assert`, and
     Google's list of revoked certificates.*
  6. Which provider Android picks when Google Password Manager also holds a
     passkey for the same relying party, and what the person sees. *Open,
     also for other managers.*
  7. That ASP.NET Core Identity's assertion accepts a credential stored with
     an empty or synthetic attestation object. *Answered: empty is
     accepted.*
  8. Firefox on Windows and macOS, and the Linux gap; a desktop without
     Bluetooth; a device manager blocking providers; an Android device
     without Google Play services. For each, what the browser shows, and
     that the Kit can offer RFC 0011 in the same screen. *Open.*
  9. The provider's sign count: a provider that always reports 0 must keep
     reporting 0, so Identity's counter check never refuses it. *Answered
     for one iPhone passkey used twice.*
  10. The user handle returned on a discoverable passwordless login matches
      `AuthenticationRules.SubjectKey`. *Answered: yes on both.*
  11. Which credential Safari on macOS and iOS picks when iCloud Keychain
      also holds a passkey for the same relying party, and what the person
      sees. *Open, also for other managers.*
  12. App reinstall, device restore and device transfer: whether a stale
      credential identity stays registered with the system for a key that
      no longer exists, and what the browser shows then. *Open.*
  13. The provider extension's own `LAContext` biometric prompt: wording,
      and that it is the only prompt. *Open.*
  14. A face or finger added, or the screen lock removed, after enrollment:
      that the key ends as designed and the app can tell. *Open.*
  15. A sign-in where the server names the credential in `allowCredentials`,
      as a second factor or step-up does: that the QR code is offered with
      the stored transports. *Open.*

  Consequences:
  - 1 and 3 hold for the combinations tried, on both platforms, so the RFC
    keeps both. If 1, 3 or 15 fails on a version, a browser or a maker, the
    guide names it as a gap and RFC 0011 covers it.
  - If BE is not stable (2), Identity refuses assertions and the path does
    not ship on that platform.
  - If App Attest fails in production (5), the path does not ship on iOS,
    since evidence is mandatory.
  - If the key survives an added face or finger (14), someone else's biometry
    can use the passkey. That is a security failure, not a gap for RFC 0011:
    the path does not ship on that platform until the key ends.
- **Provenance beyond passkeys.** A per-tenant `AppAttested` requirement on
  device keys (RFC 0006 attestation `Required`) would let a policy say
  "attested app factors only". Recommendation: defer.
- **Target version.** Recommendation: not scheduled until the rest of the
  spike passes and RFC 0010 is accepted.

## Future possibilities

- Reference attestation verifiers for App Attest and Android Key
  Attestation, as separate packages.
- A reference authenticator app for several hosts, acting as the passkey
  provider for each. It needs its own RFC for its trust model.
