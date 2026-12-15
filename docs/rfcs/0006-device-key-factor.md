# RFC 0006: Device key factor for native apps

- Status: Implemented
- Target version: 0.35.0
- Created: 2026-12-13
- Discussion: [#7](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/7)
- Tracking issue: [#11](https://github.com/fabricatorsltd/tasselli-dotnet/issues/11)
- Supersedes: None
- Superseded by: None

## Summary

Tasselli 0.35.0 adds a second factor for native clients: a P-256 key pair
that the app generates in the device's secure hardware, guarded by the
platform biometric check, and registers with the account. The app enrolls it
silently from a fresh native session, with no system sheet, and later signs
a fixed, documented message to step up a session or to confirm an action
(RFC 0001). A verified signature mints the same step-up proof as TOTP or a
passkey, at MultiFactor, so `X-Tasselli-Step-Up`, `RequireTasselliAssurance`
and action confirmation tickets work unchanged. The key counts only on the
native client it was enrolled from. It can upgrade a password login on
that device, is required there when it is a subject's only factor under
required MFA, and is never a passwordless sign-in. Attestation
evidence is passed to a host port and is off by default. The Kit is not
affected.

## Motivation

A mobile-only product often keeps its session behind the device biometrics:
Face ID, Touch ID or the Android biometric prompt releases a refresh token
held in secure storage. That unlock happens on the device and the server never
sees it, so it cannot count as a factor, and Tasselli is right not to count
it. The same product then wants the same gesture to confirm a sensitive step:
"confirm the export with Face ID", "approve the new administrator", "reveal
the stored API key".

Today the only server-verifiable option on a native client is a passkey
(`/auth/identity/step-up/passkey`), and it costs two things on mobile:

- Registration shows the platform passkey sheet, with a choice of password
  manager. A product that turns on "unlock with Face ID" does not want a
  second, unrelated system dialog at that moment.
- A passkey may sync to other devices and providers, so it proves the account
  holder, not this device. Some products want the second statement.

An account created with a password on mobile, which is the usual sign-up,
has no factor at all. It cannot pass a MultiFactor step-up or an action
confirmation that asks for MultiFactor: the challenge answers 403
`Authentication.MfaSetupRequired`
(`src/Tasselli.Authentication.AspNetCore/ActionConfirmationFilter.cs:819-835`)
and a password proof is only Primary. The product must either lower its
sensitive actions to a fresh password or push people through a TOTP or
passkey enrollment it does not want to show.

A device key closes that gap with the gesture the person already uses, and
gives the server something it can verify: a signature from a key that the
account registered from this app on this device.

## Guide-level explanation

### Terms

- **Device key:** a P-256 key pair created by the app in the iOS Secure
  Enclave or the Android Keystore, usable only after a biometric check, and
  registered as a factor of the account. Method name `deviceKey`.
- **Key id:** the unpadded base64url SHA-256 of the public key's
  SubjectPublicKeyInfo DER, 43 characters. It is also the factor id in
  `GET /factors`.
- **Message:** the exact bytes Tasselli asks the device to sign, in the format
  of [The signed message](#the-signed-message). The server builds it and
  returns it; the app checks a few lines and signs it as received.
- **Owning client:** the native client id (`SessionHttpOptions.NativeClients`)
  of the session that enrolled the key. The key counts only on sessions of
  that client.

### Register it

```csharp
builder.Services.AddStrongAuthentication(options =>
{
    // ...
    options.Methods |= StrongAuthenticationMethods.DeviceKey;
});
builder.Services.AddTasselliIdentity(options =>
{
    options.StepUpMethods |= StrongAuthenticationMethods.DeviceKey;
    options.Mfa.AllowedFactors |= StrongAuthenticationMethods.DeviceKey;
    // Needed with Mfa.Required or RequiredRoles; start fails otherwise.
    options.AllowRecoveryFactorReplacement = true;
});
builder.Services.AddTasselliDeviceKeys(options =>
{
    options.Clients = ["ios", "android"];  // native client ids, at least one
    options.MaximumPerSubject = 5;
    // options.AllowLoginSecondFactor = true;  // off by default
    // options.Attestation = DeviceKeyAttestationMode.Optional;
});
```

Adding `DeviceKey` to `Mfa.AllowedFactors` lets a person whose account has
no factor yet enroll a key; without it that first enrollment answers 403
`Authentication.MethodUnavailable`. It also makes the key count for MFA
compliance, on its owning client only. Under required MFA the first key
that becomes a subject's only factor also issues recovery codes (see
[Recovery and re-enrollment](#recovery-and-re-enrollment)).

`MapTasselliIdentity()` then maps the enrollment and step-up routes, and
`MapTasselliLogin()` the login route when `AllowLoginSecondFactor` is on. No
new table: device keys live in the protected account payload with the other
factors. One nullable summary column is added, so the host generates a
migration.

### Client sequence

1. **Sign in** with a password on the native profile, as today.
2. **Turn on biometric unlock.** The app stores its refresh token behind
   biometrics, as it does today, then enrolls a device key in the same
   screen:
   - `POST /auth/identity/factors/device-keys/enrollment` with
     `{ "name": "iPhone" }` answers `{challengeId, message, expiresAt}`.
   - The app creates the key pair in hardware, signs `message` with it (the
     biometric prompt appears once) and sends
     `POST .../enrollment/complete` with `{challengeId, publicKey,
     signature}`.
   - The answer is the usual enrollment answer plus `keyId`. When the
     enrollment raises the session, it carries new native tokens and a new
     binding that the app stores, exactly as for TOTP and passkeys.
3. **Confirm an action.** The protected endpoint answers the RFC 0001
   challenge, whose `methods` now include `deviceKey`. The app calls
   `POST /auth/identity/step-up/device-key` with `{keyId,
   actionChallengeId}`, shows the biometric prompt with the action and
   resource from the challenge, signs `message`, and sends
   `POST .../step-up/device-key/complete` with `{challengeId, signature}`.
   It receives a proof, sends it in `X-Tasselli-Step-Up` to
   `POST /action-confirmations/verify`, and resumes the request with the
   ticket.
4. **Step up without an action.** The same two calls without
   `actionChallengeId` give an ordinary step-up proof for an endpoint marked
   `RequireTasselliAssurance(MultiFactor, ...)`.

No Tasselli SDK is needed: the calls are JSON over HTTPS with the native
binding header, and the platform work is one key generation and one
signature call.

### What the person sees

When they turn on biometric unlock, one biometric prompt and no other
dialog. When they delete a project, the app's own confirmation screen and
one biometric prompt. On the security page (web or app), the factor list
shows "iPhone" with the method `deviceKey`. If the person changes their
enrolled fingerprints or face, the key stops working by design; the app
then asks for another factor, or a recovery code, to enroll a new key.

## Reference-level explanation

Not implemented: everything below is new unless a path is cited as
existing. Line references are to the 0.34.0 release. Out of scope: a
passwordless sign-in with the device key, cross-device approval, built-in
attestation verification and the Kit (see
[Future possibilities](#future-possibilities)).

### Current source boundaries

- Methods: `StrongAuthenticationMethods` is a flags enum with `Passkey = 1`,
  `Totp = 2`, `Recovery = 4` and `Primary = 8`
  (`src/Tasselli.Application/Security/StrongAuthentication/AuthenticationModels.cs:8-16`);
  its camel-case names are the `/state` and challenge vocabulary.
  `StrongAuthenticationOptions.IsValid` refuses any other flag
  (`src/Tasselli.Authentication/StrongAuthenticationOptions.cs:20-40`), and
  so does `TasselliIdentityOptions` for `StepUpMethods`
  (`src/Tasselli.Authentication/TasselliIdentityOptions.cs:228-236`).
- Credentials: an `AuthenticationAccount` holds `Passkeys`, `Totp`,
  recovery hashes and outstanding completions
  (`AuthenticationModels.cs:196-210`), stored as one protected JSON payload
  in `authentication_accounts` with summary columns `HasTotp`,
  `PasskeyCount` and `HasRecovery`
  (`src/Tasselli.Authentication.EntityFrameworkCore/AuthenticationRecords.cs:6-22`,
  `EfStrongAuthenticationStore.cs:621-630`). Passkey ids are indexed by hash
  in `authentication_credentials` for uniqueness
  (`AuthenticationRecords.cs:81-99`, `EfStrongAuthenticationStore.cs:564`).
  Factor verifiers are host registrations, like `IPasskeyVerifier`
  (`src/Tasselli.Authentication/StrongAuthenticationOptions.cs:69`).
- Assurance: TOTP achieves MultiFactor; a passkey achieves PhishingResistant
  when user verified, Primary otherwise
  (`src/Tasselli.Authentication/StrongAuthenticationService.cs:1608-1610`).
  Challenges are bound to authority, application, session binding, purpose,
  method and expiry, with `MaximumAttempts` each (`:2158-2195`, failure at
  `:2276-2288`). A verified one mints a completion bound to the session
  binding and security version, at most 20 outstanding per account
  (`:1669-1757`, cap at `:1720-1722`).
- Factor management: `ManagementAsync` asks MultiFactor, or Primary for a
  first factor when `AllowBootstrapEnrollment` ("bootstrap" means no TOTP
  and no passkey, `StrongAuthenticationService.cs:1882-1885`), within
  `StepUpMaximumAge` (`:1857-1945`, freshness at `:2391-2407`). Passkey
  enrollment refuses past `MaximumPasskeys` with `Authentication.FactorLimit`
  (`:352-383`). The enrollment routes run `RequireAllowedFactorAsync`
  against `MfaPolicy.AllowedFactors`
  (`src/Tasselli.Authentication.AspNetCore/IdentityEndpoints.cs:756-775`)
  and answer through `EnrolledAsync`, which can raise the session
  (`:1108-1171`).
- Native clients: `NativeSessionClient(Id, Platform, ApplicationId, ...)`,
  at most 20, ids up to 128 characters
  (`src/Tasselli.Authentication.AspNetCore/SessionHttpTransport.cs:17-23`,
  `:47-70`). The binding header is a sealed envelope holding the client id
  and a random binding (`:182-242`); the step-up actor carries that binding
  as `SessionBinding` (`TasselliAssurance.cs:245-265`).
- Policy: `AuthenticationFactorState(HasTotp, PasskeyCount, HasRecovery)`
  with `HasFactor = HasTotp || PasskeyCount > 0`
  (`src/Tasselli.Authentication/AuthenticationPolicyEvaluator.cs:10-20`).
  Step-up asks MultiFactor when `HasFactor`, and the methods follow the
  enrolled factors (`:155-210`). Login asks a second factor whenever
  `HasFactor` (`:615-720`). `AllowedFactors` decides which factor kinds
  count for compliance and may be enrolled, `Totp | Passkey` by default and
  at most those two (`TasselliIdentityOptions.cs:34-35`,
  `IdentityPolicyProvider.cs:313-330`); `MfaPolicyAsync` takes a tenant id,
  so a policy provider can vary it per tenant (`:407-411`).
- Wire: `/state` lists `factors` and `stepUp.methods`
  (`src/Tasselli.Authentication/AuthenticationStateService.cs:108-113`,
  `:136-139`, `:296-337`). The action challenge lists `methods` from
  passkey, TOTP and primary only (`ActionConfirmationFilter.cs:1105-1138`),
  and the ticket records the proof's method name
  (`ActionConfirmationEndpoints.cs:342-348`).
- Remembered factors (RFC 0002): issued only after a TOTP or passkey second
  factor (`src/Tasselli.Authentication/LoginFlowService.cs:37-38`,
  `:1981-2015`) and used at login only (`:1906-1975`). Zone step-up
  lengthens the age of the session's own authentication, never of a
  remembered session (`ZoneStepUpOptions.cs:3`).
- `/revoke-all` touches no factor (`SessionEndpoints.cs:637-675`). No
  `tasselli.` rule covers factor failures (`SecurityRules.cs`); each failed
  proof is audited as `Authentication.VerificationRejected`
  (`EfStrongAuthenticationStore.cs:244`, `:553`). Erasure deletes the
  account row and its index rows (`EfSubjectErasure.cs:585-587`, `:454`).

### Decisions

1. Method `DeviceKey = 16`; a `DeviceKeyCredential` in the account payload;
   at most 5 per subject by default, refused beyond it.
2. Enrollment from a native session of a listed client, under the passkey
   enrollment rule, with proof of possession and no system sheet.
3. A fixed ASCII message with a domain separation line, signed with ES256
   in ASN.1 DER.
4. MultiFactor, never PhishingResistant in this RFC.
5. Attestation through a host port, off by default, no new dependency.
6. Counts for factor management on every client; for step-up, action
   confirmation, login and MFA compliance only on its owning client, and
   for compliance only when `AllowedFactors` includes it.
7. Login: an opportunistic upgrade, off by default, on the device that
   names its key; required on the owning client only when MFA is required
   and the key is the subject's only allowed factor. Never a sign-in alone.
8. Recovery: a new key needs MultiFactor from another factor, a Recovery
   replacement or a staff reset.
9. Revoke-all keeps device keys, as it keeps every other factor.

### The method and the credential

```csharp
[Flags]
public enum StrongAuthenticationMethods
{
    None = 0, Passkey = 1, Totp = 2, Recovery = 4, Primary = 8,
    DeviceKey = 16,  // new
}

public sealed record DeviceKeyCredential(
    string Id,            // key id, 43 characters
    string Name,          // 1 to 80, AuthenticationRules.Text
    string PublicKey,     // base64url SubjectPublicKeyInfo DER, P-256 only
    string Algorithm,     // "ES256", the only value in 0.35.0
    string ClientId,      // the owning native client
    DateTimeOffset CreatedAt)
{
    public DateTimeOffset? LastUsedAt { get; init; }
    public DeviceKeyAttestationResult? Attestation { get; init; } // null: none presented
    public override string ToString() => "[device key credential]";
}

public sealed record DeviceKeyAttestationResult(
    string Format,        // as the client sent it, [a-z0-9-], 1 to 32
    string Verdict,       // from the verifier, [a-z0-9.-], 1 to 64
    DateTimeOffset VerifiedAt);
```

`AuthenticationAccount` gains `ImmutableArray<DeviceKeyCredential>
DeviceKeys { get; init; } = []` as an init member, not a positional one, and
a payload written before 0.35.0 reads as empty. `AuthenticationFactor`
(`AuthenticationModels.cs:372`) gains optional `ClientId` and
`Attestation` (the verdict), set only for device keys.
`FactorResetScope` gains `DeviceKeys = 8`, and `All` becomes 15.
`AuthenticationPurpose` gains `DeviceKeyEnrollment`, and
`AuthenticationChallenge` keeps the message bytes in `VerifierState`, with
the key id and, for an action, the action challenge id.

The public key is validated at enrollment: exactly 91 bytes, the fixed
26-byte P-256 SubjectPublicKeyInfo header
`3059301306072a8648ce3d020106082a8648ce3d030107034200`, then `04`, `X` and
`Y`, a point on the curve; any other encoding of the same key, compressed or
with other parameters, is 400 `Authentication.InvalidInput`. The key id is
the SHA-256 of those 91 bytes only, computed by the server and never sent by
the client at enrollment, so one key has one id. It is
indexed in `authentication_credentials` as `Hash("device-key:" + id)`, so
one public key belongs to one account; a second enrollment of the same key
answers 409 `Authentication.FactorAlreadyExists`.

### Options and registration

```csharp
public enum DeviceKeyAttestationMode { None = 0, Optional = 1, Required = 2 }

public sealed class DeviceKeyOptions
{
    public ImmutableArray<string> Clients { get; set; } = [];      // 1 to 20 native client ids
    public int MaximumPerSubject { get; set; } = 5;                // 1 to 20
    public bool AllowLoginSecondFactor { get; set; }               // false
    public DeviceKeyAttestationMode Attestation { get; set; }      // None
    public int MaximumAttestationBytes { get; set; } = 16 * 1024;  // 1 KB to 64 KB
    public AttemptLimit EnrollmentLimit { get; set; } =
        new(TimeSpan.FromHours(1), 10);                            // per subject
}
```

Start fails when:

- `Methods` has `DeviceKey` without `AddTasselliDeviceKeys`, or the reverse;
- a listed client is not in `SessionHttpOptions.NativeClients`, or its id
  does not match `[A-Za-z0-9._-]{1,128}` (the id enters the message, so it
  must be plain ASCII with no separator);
- `Attestation` is not `None` and no `IDeviceKeyAttestationVerifier` is
  registered;
- no `IAuthenticationAttemptLimiter` is registered (the enrollment limit
  needs one, as `FactorRenameLimit` does);
- any value is out of bounds.

`StepUpMethods` may include `DeviceKey` only when `Methods` does, as for the
other methods. `IdentityPolicyRules.Factors` and `ValidFactors` admit
`DeviceKey` in `AllowedFactors`; the default stays `Totp | Passkey`.

### Where a device key counts

| Decision | Counts | Source to change |
| --- | --- | --- |
| Factor management (enroll, remove, recovery codes, bootstrap) | always, on every listed client | `ManagementAsync`, `StrongAuthenticationService.cs:1882-1885` |
| Step-up level and `stepUp.methods` | on sessions of the owning client | `Evaluate`, `AuthenticationPolicyEvaluator.cs:155-210` |
| Action challenge `methods` and the `MfaSetupRequired` check | on sessions of the owning client | `ActionConfirmationFilter.cs:813-835`, `:1105-1138` |
| Login second factor | on the owning client: as an upgrade with `AllowLoginSecondFactor`, or as a requirement (see [Login on this device](#login-on-this-device)) | `LoginAccess.cs:272-287`, `LoginFlowService` |
| MFA compliance (global, roles, tenant) | on the owning client, and only when `AllowedFactors` includes `DeviceKey` | `AuthenticationPolicyEvaluator.cs:600-610` |

Why the split. Management counts everywhere because otherwise a password
thief could enroll TOTP on the web with a fresh Primary session (the
bootstrap rule) and then step up anywhere, which would make the device key
worth no more than the password. Step-up counts only on the owning client
because a web session cannot use the key: counting it there would raise
every web step-up of that person to MultiFactor with no method to meet it.
A web step-up stays what it was before the key existed.

A key of a client that `DeviceKeyOptions.Clients` no longer lists counts
nowhere, factor management included: it is no factor for the bootstrap rule,
the last-factor guard or the recovery codes kept beside a factor, a login or
step-up never asks for it, and it never sets `factorElsewhere`. Nothing can
sign with it, so counting it would keep its owner from enrolling a factor
they can use. The key stays stored and counts again once its client is
listed again.

The owning client is chosen by the caller: `BeginNative` accepts any listed
client id (`SessionHttpTransport.cs:182-193`), so a password holder can open
a session as another listed client, or as a browser, where the key does not
count. A device key therefore raises only two things: endpoints and actions
that declare MultiFactor explicitly (`RequireTasselliAssurance`, an action's
`Assurance`), which no client choice lowers, and sessions on its own client.
The guide tells hosts to declare MultiFactor explicitly on sensitive
endpoints instead of relying on the step-up level that factors imply.

To scope by client, `AuthenticationActor` gains `ClientId` (null for the
browser profile), copied by `TasselliAssurance.SessionActor` from the
session's client, and `AuthenticationFactorState` gains `DeviceKeyCount`
(from a new summary column) and `DeviceKeyClients`, read from the payload
only when the count is above zero and the session is native. `HasFactor`
keeps its meaning (TOTP or passkey); a new `HasFactorFor(clientId)` adds
device keys of that client.

### The signed message

The message is ASCII, one `name:value` per line, every line ending with LF
(0x0A), in this fixed order, with no spaces, no carriage return and no other
line. Version 1 has nine lines:

| Line | Value |
| --- | --- |
| 1 | `tasselli-device-key/1`, the domain separation string and version |
| 2 | `purpose:` `enroll`, `step-up`, `action` or `login` |
| 3 | `client:` the owning native client id |
| 4 | `key:` the key id; `-` for `enroll` |
| 5 | `binding:` `Hash("device-key-binding:" + binding)`, 64 lowercase hex, of the request's native binding |
| 6 | `challenge:` the challenge id, 43 base64url characters from `AuthenticationRules.Token()` |
| 7 | `expires:` the challenge expiry, UTC, `yyyy-MM-ddTHH:mm:ssZ`, seconds truncated |
| 8 | `action:` the RFC 0001 action name for `action`, else `-` |
| 9 | `confirmation:` the 22-character action challenge id for `action`, else `-` |

The binding is `SessionClient.Binding` of the request that began the
challenge: the session's binding for `enroll`, `step-up` and `action`, the
pre-login binding of the continuation for `login`. It is hashed with a
purpose prefix so the value the client sees is useful for nothing else.
The action is bound by its challenge id alone, which names one row bound to
the subject, session, action, request and state digests. The digests stay
out of the message: the client cannot check them, and the state digest is
an unkeyed hash of guessable values (`ActionDigests.cs:76-104`), so showing
it would let a caller test guesses about versions and names.

Example, a `purpose:action` message of 310 bytes:

```text
tasselli-device-key/1
purpose:action
client:ios
key:QgYThLcNFDazubfCXnW3g8Id28fdxm-X9QZ5AukPCbQ
binding:fad93029fa073c363a538979d4562e90edf3560d061f217ec21572f93897700d
challenge:Q2hhbGxlbmdlLWlkLWV4YW1wbGUtMDEyMzQ1Njc4OTA
expires:2026-12-13T10:05:00Z
action:project.delete
confirmation:q3J0Q2xkYm9yZ2l4aWV6Yw
```

Its first 32 bytes are
`74617373656c6c692d6465766963652d6b65792f310a707572706f73653a6163`
(`tasselli-device-key/1`, LF, `purpose:ac`), the last byte is `0a`, and its
SHA-256 is
`7041af853d2d9ef2905e9fa0e433d79176131dcfadb6b4555c50b14bb336f206`. The
binding line comes from the example binding
`3q2-7wAAAAEaB4kS9zLmQ0Vd1cXyRk5pT0hY2Ew6uJg`. With the test public key

```text
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELH4VE0DyE_Adx6AzVN20K8hiZWg2QiXARl8ShH81yYAs0twGo12qFQVQ6ir3iYceQ2Tm6-juMgkICfRk1U_4Xw
```

(91 bytes of DER, key id as on line 4), this 72-byte DER signature verifies:

```text
MEYCIQDUWOb8tYffJKHEn38JVW7SNVquAD1arjMYf0AUSzn96gIhAMwcLcYT6O9RX2068RVhFEFf9q7QyRcBbg8v0d83aJxd
```

Its `s` is above half the curve order, which the server accepts (see below).
The example values go into the test suite as a fixed vector that the server
only verifies: neither this RFC nor the suite holds the private key, so
client authors can check their parsing and the server its verification.

The begin routes return the message as base64url in `message`. Before it
signs, the app checks that line 1 is `tasselli-device-key/1`, line 2 is the
purpose it asked for, line 3 is its own client id, line 4 is its own key id
(except for `enroll`) and, for `action`, line 8 is the action of the 403 it
is answering. It signs the bytes exactly as decoded. It should not refuse on
`expires`, since device clocks drift; the server enforces expiry. A client
that only ever signs messages that pass these checks never turns its key into
a signing oracle for anything else.

### Signature and key encoding

- **Algorithm.** ECDSA on P-256 with SHA-256 over the message bytes (ES256).
  The device hashes; the server verifies with
  `ECDsa.VerifyData(message, signature, SHA256,
  DSASignatureFormat.Rfc3279DerSequence)`.
- **Signature encoding: ASN.1 DER**, `SEQUENCE { INTEGER r, INTEGER s }`, 8 to
  72 bytes, sent as unpadded base64url. iOS
  `SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message)`
  returns this encoding, and so does Android
  `Signature.getInstance("SHA256withECDSA")` used through `BiometricPrompt`
  with a `CryptoObject`. Raw `r || s` (IEEE P1363, as JWS and Web Crypto use)
  would force a conversion on both platforms.
- **Strict parsing.** Before verifying, the server parses the DER itself:
  one SEQUENCE with definite short-form length that consumes every byte, two
  positive INTEGERs in minimal form, each 1 to 32 bytes of value (33 with a
  leading zero), `r` and `s` in `[1, n-1]`. Anything else is 400
  `Authentication.InvalidProof` and spends an attempt.
- **Malleability.** Both `s` and `n - s` verify, and the platforms do not
  normalize to low `s`, so the server accepts either. A signature is never
  used as an identifier, and a challenge is consumed by its first valid use,
  so a second encoding of the same signature has nothing to replay.
- **Public key.** SubjectPublicKeyInfo DER as unpadded base64url. Android
  `PublicKey.getEncoded()` returns it. On iOS,
  `SecKeyCopyExternalRepresentation` returns the 65-byte uncompressed point
  (`04 || X || Y`); the app prepends the fixed 26-byte P-256 header
  `3059301306072a8648ce3d020106082a8648ce3d030107034200` to get the 91-byte
  SPKI.
- **Key creation, guidance only.** iOS: `kSecAttrTokenIDSecureEnclave`,
  `kSecAttrKeyTypeECSECPrimeRandom`, 256 bits, access control
  `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` with `.privateKeyUsage`
  and `.biometryCurrentSet`. Android: `KeyPairGenerator` for `EC` with a
  `KeyGenParameterSpec` for `PURPOSE_SIGN`, `secp256r1`, `DIGEST_SHA256`,
  user authentication required for every use with a strong biometric
  (`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` from API 30,
  `setUserAuthenticationValidityDurationSeconds(-1)` before it),
  `setInvalidatedByBiometricEnrollment(true)`, StrongBox when the device has
  it. Flutter and React Native apps call the same platform APIs through a
  small native module; Tasselli needs nothing from them beyond the bytes
  above. The server cannot see any of these settings without attestation
  (see [Assurance](#assurance)).

### Routes

`MapTasselliIdentity` maps, when `AddTasselliDeviceKeys` is registered:

| Method and path | Body | Answer |
| --- | --- | --- |
| POST `/factors/device-keys/enrollment` | `{name, replaces?}` | `{challengeId, message, expiresAt}` |
| POST `/factors/device-keys/enrollment/complete` | `{challengeId, publicKey, signature, attestation?}` | the enrollment answer, `keyId`, and `recoveryCodes` when issued |
| POST `/step-up/device-key` | `{keyId, actionChallengeId?}` | `{challengeId, message, expiresAt}` |
| POST `/step-up/device-key/complete` | `{challengeId, signature}` | `{proof, assurance, expiresAt}` |

All four need a session of the native profile whose client is in
`DeviceKeyOptions.Clients`; a browser session or another client answers 403
`Authentication.MethodUnavailable` before the body is read. They carry the
same conventions as their passkey neighbours: `RequireAuthorization` on the
session scheme, the native binding header, `no-store`, impersonation refused
(`ImpersonationActions.FactorManagement` for enrollment,
`ImpersonationActions.StepUp` for step-up), the restriction kinds of
`RepairKinds` and `SetupKinds`, `AcceptTasselliStepUp` on enrollment. Bodies
are at most 4 KB, or 4 KB plus the base64url length of
`MaximumAttestationBytes` on enrollment completion, because the evidence
travels as base64url.

**Enrollment begin** runs `ManagementAsync(EnrollFactor)` (freshness and
level as for a passkey, with device keys counted in the bootstrap check). A
bootstrap enrollment, on a Primary session of a subject with no factor, also
needs `DeviceKey` in the subject's `AllowedFactors`, the option's documented
meaning (`TasselliIdentityOptions.cs:33`), else 403
`Authentication.MethodUnavailable`; it then runs
the enrollment limit per subject (429 `Authentication.AttemptsExceeded`),
and the per-subject maximum (409 `Authentication.FactorLimit`). `name` is 1
to 80 characters. `replaces`, when set, names a device key of the same
owning client that the completion removes in the same commit, for the device
whose biometrics changed; an unknown id or another client's key answers 400
`Authentication.InvalidInput`. It creates a challenge with purpose
`DeviceKeyEnrollment` and `EnrollmentLifetime`, records a redeemed step-up
proof as passkey enrollment does, and returns the `enroll` message.

**Enrollment completion** checks the challenge (`BoundChallengeAsync`),
parses the public key, verifies the signature over the stored message (a
failure spends an attempt), runs attestation (below), then commits the key
with `CommitRetryingAsync` under `Authentication.DeviceKeyEnrolled`, or
`Authentication.RecoveryDeviceKeyEnrolled` in a Recovery replacement. The
commit bumps `SecurityVersion` and `CredentialVersion` like every factor
write, emits `SecurityEventKind.FactorEnrolled`, and answers through
`EnrolledAsync`, so the session raise of 0.32.0 applies unchanged; `keyId`
is added to the answer. Outside bootstrap, `AllowedFactors` does not gate
this route (see [Where a device key counts](#where-a-device-key-counts)).
The per-subject maximum is checked again on the fresh read inside
`CommitRetryingAsync`, as for passkeys, so two concurrent completions cannot
pass it.

**Step-up begin** resolves `keyId` among the subject's device keys of the
session's client; any other id answers 403 `Authentication.MethodUnavailable`
and, when the id belongs to another subject or client, raises
`tasselli.device-key.foreign`. It runs the step-up policy
(`AuthenticationOperation.StepUp`) and creates a challenge with purpose
`StepUp`, method `DeviceKey` and `VerificationLifetime`. With
`actionChallengeId` it also loads that RFC 0001 challenge for this subject
and session, open and unexpired (409 `Authentication.ActionChallengeExpired`
otherwise, 400 `Authentication.InvalidInput` when action confirmation is not
registered), stores its id on the challenge and builds the `action` message.
It returns the message; it does not need a biometric and changes nothing on
the account.

**Step-up completion** applies `StepUpAccess.RequireMintAsync` (the RFC 0002
`StepUp` point) first, as the other completions do, then verifies the
signature against the key the challenge names. Success mints a completion
with method `DeviceKey` and assurance MultiFactor through `TicketAsync`,
audited as `Authentication.DeviceKeyVerified`, and sets the key's
`LastUsedAt`. An action-bound challenge mints a completion whose new
`ActionChallengeId` member names the action challenge.

### Action-bound proofs

`AuthenticationCompletion` gains `ActionChallengeId` (string, written only
when set). `RedeemStepUpAsync` gains an optional `actionChallengeId`
argument:

- the assurance wrapper, `/elevate`, enrollment carry and
  `RequireTasselliTenantMfaAsync` pass none, and a proof bound to an action
  answers 400 `Authentication.InvalidProof` there without being spent;
- `POST /action-confirmations/verify` passes its challenge id and accepts a
  bound proof only for that id. A proof of method `DeviceKey` is accepted
  there only when bound to that challenge; an unbound device key proof
  answers 400 `Authentication.InvalidProof` unspent, and stays valid for the
  assurance wrapper and `/elevate`. TOTP and passkey proofs are accepted
  unbound, as today.

So a device key signature for one action cannot be spent on another
endpoint or another action, and every device key confirmation names the
action challenge the app answered. The message names the action and its
challenge id, not the resource or payload; those stay bound by RFC 0001's
digests on that challenge row. An elevation window opened with an unbound
device key proof still satisfies an action whose policy sets
`AllowElevation`, as any window does; such actions accept that trade. `ActionConfirmationEndpoints.MethodName` maps `DeviceKey`
to `deviceKey`, so the ticket and the action audit detail record the method.

### Login on this device

Only with `AllowLoginSecondFactor`. The native password login body gains an
optional `deviceKey` member, the key id the device holds. After the password
is verified, and only then, Tasselli looks the id up among the subject's keys
of the login's client:

- found: the login answers `SecondFactorRequired` with `deviceKey` first in
  `methods` (and the subject's other factors after it), even for a subject
  with no other factor;
- not found, or absent: the member is ignored and the login proceeds exactly
  as without it.

The factor routes are `POST /login/native/second-factor/device-key` with
`{continuation, keyId}`, answering `{challengeId, message, expiresAt}`, and
`.../device-key/complete` with `{continuation, challengeId, signature,
requestId, loginInformation?}`, answering the login answer. They are not
mapped on the browser profile. The challenge purpose is `Login`, the message
purpose `login`, and the binding the continuation's. The attempt limits of
the other second factors (`SecondFactorPairLimit`,
`SecondFactorSubjectLimits`) apply, and the access policy is evaluated at
the factor step as for TOTP. The session gets MultiFactor and
`SessionAuthentication.Method = DeviceKey`.

With `AllowLoginSecondFactor` alone, the device key upgrades a login and
never makes one stricter: a device without the key, or one that does not
name it, signs in as before, Primary for a subject with no other factor,
which a stolen password already allowed.

**When MFA is required.** If MFA is required for the subject (global or role
rule at login, a tenant rule at tenant entry) and `AllowedFactors` counts
device keys, a device key may be the subject's only allowed factor. Session
admission checks compliance, not the session level
(`AuthenticationPolicyEvaluator.cs:727-735`, `:807-814`), so counting the
key account-wide would admit an unrestricted Primary session. Therefore:

- on the owning client, the key is required: the login answers
  `SecondFactorRequired` with `deviceKey` (and `recovery` when allowed)
  whether or not the body names a key, and whatever
  `AllowLoginSecondFactor` says; the login routes above are mapped whenever
  device keys are registered;
- on any other client, or the browser, the key does not count: the subject
  is treated as having no usable factor there and gets what such an account
  gets today, a SetupRequired restricted session or
  `Authentication.MfaSetupRequired` (`LoginFlowService.cs:2044-2061`), and
  at tenant entry `Authentication.MfaSetupRequired` too, since the subject
  is not compliant there (`AuthenticationPolicyEvaluator.cs:269-274`,
  `:332-342`). Enrolling a factor
  there is a dead end (management needs MultiFactor, which that client
  cannot reach), so the answer says where the factor is: see
  [Factor on another client](#factor-on-another-client).

The same rule applies to a RFC 0002 `RequireMultiFactor` outcome at login:
on the owning client the device key is a factor the access policy can ask
for (`LoginAccess.FactorsAsync` includes it for that client), so the login
asks for it and offers `recovery` where the host allows recovery sessions;
elsewhere the subject has no factor to give and gets the
SetupRequired path of RFC 0002. A `Deny` still answers after the factor.
In these modes a second device of the same client without a key needs a
recovery code or another factor to sign in. A recovery-code session under an
RFC 0002 `RequireMultiFactor` rule has Recovery assurance, so it is revoked at
its next refresh, as for TOTP subjects; the person enrolls a replacement key
from it and signs in again with the key.

A blocked subject whose only factor is a key of the login's client is told
that it is blocked only after the key signs, as any subject with a factor is
(`HasSecondFactor` counts a key of that client). On another client or the
browser the key does not count, so the subject is told at once. The deferred
OIDC callback of RFC 0002 has no native client, so it treats a subject whose
only factor is a device key as having none: a `Deny` there ends the callback
as a rejected login instead of after the factor.

A device key never offers or issues a remembered factor (`rememberFactor`
on this completion answers 400 `Authentication.InvalidInput`). When the
login requires the key, a remembered grant never replaces it: a grant counts
only when its factor kind is one of the subject's `AllowedFactors` for this
login, which RFC 0002's `RememberedLoginAsync` receives as the
continuation's methods (`LoginFlowService.cs:1906-1930`), so a TOTP grant of
a subject whose only allowed factor is a device key is refused, audited as
`Authentication.RememberedFactorRejected` reason `policy`.

Where there is no client (directory views and other
`ReadFactorSummariesAsync` consumers, `MfaEnforceFrom` reporting, staff
tools), a device key does not count for compliance. `AuthenticationFactorSummary`
reports `DeviceKeyCount` beside the other counts so such views can show it.

### Factor on another client

A subject under required MFA whose only allowed factor is a device key, on
a client that does not own it, gets the usual refusal with one extra member,
`factorElsewhere: true`, in three places:

- `Authentication.MfaSetupRequired` carries it through a new Kernel
  record, `MfaSetupRequiredError(bool FactorElsewhere)`, a `JsonDerivedType`
  on `Error` like the RFC 0001 records, written only for this case; every
  other `MfaSetupRequired` stays a plain error. It travels as the
  `StrongAuthenticationException.MappedError`, as `AccountBlockedError`
  does, instead of the code-only mapping
  (`AuthenticationModels.cs:464`). Raise sites that attach it: login
  (`LoginFlowService.cs:2061`, `LoginAccess.cs:239`), step-up minting
  (`StepUpAccess.cs:355`), the action confirmation filter
  (`ActionConfirmationFilter.cs:830`), tenant entry
  (`AuthenticationPolicyEvaluator.cs:335`), and impersonation start
  (`ImpersonationEndpoints.cs:165`), which checks the staff member's own
  MFA policy, so the hint describes the caller's own account there too.
  The action confirmation filter attaches it to its MultiFactor refusal
  also when MFA is not required: a device key counts for management on
  every client, so enrolling a second factor elsewhere is a dead end there
  too.
- The session `/login` route (`SessionEndpoints.cs:56`) answers a flat error
  body, so there the hint is a member of that body:
  `{code, factorElsewhere, traceId}`, written only when true.
- `/state` `mfa` gains `factorElsewhere` (written only when true) next to
  `setupRequired`, for a SetupRequired session.

It is a boolean about the caller's own account, shown only after the
password or to the session's subject, and names no client, device or key.
A client reads it to say "finish this in the app" instead of offering an
enrollment that cannot succeed. It is a wire change the Kit reads (see
[Kit](#kit)).

### Wire changes

- `/state`: `stepUp.methods` lists `deviceKey` after `passkey` when the
  session's client owns a key and the method is allowed; `factors` gains
  `deviceKeys`, the subject's count on every client. Both are additive.
  `mfa.allowedFactors` may list `deviceKey`.
- Action challenge: `methods` lists `deviceKey` under the same rule, never at
  PhishingResistant. The `MfaSetupRequired` check counts it.
- Login: `methods` of `SecondFactorRequired` may list `deviceKey`, native
  profile only.
- `GET /factors`: device keys appear with `method: "deviceKey"`, `id` = key
  id, `name`, `createdAt`, `lastUsedAt`, and new `clientId` and
  `attestation` members, written only for device keys. `PATCH` and `DELETE
  /factors/{id}` accept a key id, under their existing rules.
- `deviceKey` never reaches a browser session in a challenge, a login answer
  or `stepUp.methods`. Kit 0.5.0 refuses a challenge whose `methods` hold an
  unknown name (`packages/tasselli-sveltekit-bff/src/ceremonies.ts:1340`,
  `:1538` in the Kit repository), so this rule is tested.

### Errors

One new error record, `MfaSetupRequiredError` (above). Codes reuse the
identity route mapping
(`IdentityEndpoints.cs:1433-1500`), which gains rows for
`Authentication.ActionChallengeExpired` (Conflict, 409),
`Authentication.AttestationRejected` (Failure, 400) and
`Authentication.AttestationUnavailable` (Failure written with an explicit
503, as the action confirmation store failure is) and
`Authentication.RecoveryUnavailable` (Conflict, 409):

| Situation | Code | Status |
| --- | --- | --- |
| Feature off, browser session, unlisted client, unknown key | `Authentication.MethodUnavailable` | 403 |
| Malformed body, key or encoding; bad `replaces` | `Authentication.InvalidInput` | 400 |
| Bad, expired, foreign or used challenge; bad signature | `Authentication.InvalidProof` | 400 |
| Too many keys; same key enrolled | `Authentication.FactorLimit`, `Authentication.FactorAlreadyExists` | 409 |
| Stale or weak session at enrollment | `Authentication.ReauthenticationRequired`, `Authentication.StepUpRequired` | 401 |
| Enrollment limit | `Authentication.AttemptsExceeded` | 429 |
| First key under required MFA with recovery sessions or replacement off | `Authentication.RecoveryUnavailable` (new code) | 409 |
| Action challenge unknown, foreign, expired or verified at step-up begin | `Authentication.ActionChallengeExpired` | 409 |
| Attestation missing under `Required`, or rejected | `Authentication.AttestationRejected` (new code) | 400 |
| Attestation verifier failed or timed out | `Authentication.AttestationUnavailable` (new code) | 503 |

### Assurance

A device key step-up is MultiFactor. What the server verifies is possession
of a private key registered from a fresh session of this client, which is
the same strength as TOTP, a possession factor on top of the password that
admitted the session. The biometric gate and the hardware storage are real
on an honest app, but without attestation the server cannot tell a Secure
Enclave key from a software key in a modified client, so they add nothing to
the level it claims.

It is not PhishingResistant. WebAuthn earns that level because the
authenticator and the platform bind each signature to an origin that the
user cannot be tricked into changing. Here the signature binds a session
binding and a challenge the app asked for itself; that resists relay only
as long as the app code never signs a message it did not request, which the
server cannot check. Reaching PhishingResistant would need all of: an
attestation verdict proving a hardware key that requires user
authentication, app attestation proving an unmodified binary, and a message
the app never accepts from outside its own begin call. That is a separate
RFC, with an explicit host opt-in, if ever (see
[Future possibilities](#future-possibilities)).

### Attestation port

```csharp
public interface IDeviceKeyAttestationVerifier
{
    ValueTask<DeviceKeyAttestationOutcome> VerifyAsync(
        DeviceKeyAttestationRequest request, CancellationToken cancellationToken);
}

public sealed record DeviceKeyAttestationRequest(
    AuthenticationSubject Subject,
    string ClientId, NativePlatform Platform, string ApplicationId,
    ReadOnlyMemory<byte> PublicKey,     // SPKI DER
    ReadOnlyMemory<byte> Message,       // the enroll message
    string Format,                      // "android-key", "apple-app-attest", "apple-app-assert", "play-integrity" or a host name
    ReadOnlyMemory<byte> Evidence);

public sealed record DeviceKeyAttestationOutcome(bool Accepted, string Verdict);
```

The client sends `attestation: {format, data}` on enrollment completion,
`data` as base64url, at most `MaximumAttestationBytes`. The evidence must
commit to SHA-256 of the enroll message, for example as the Android Key
Attestation challenge or the App Attest client data hash. Tasselli parses
none of it.

- `None` (default): an `attestation` member answers 400
  `Authentication.InvalidInput`, so a client cannot believe it was checked.
- `Optional`: evidence is verified when present; no evidence enrolls with
  `Attestation = null`.
- `Required`: no evidence answers `Authentication.AttestationRejected`.

In both checking modes a rejected verdict refuses the enrollment, audited as
`Authentication.DeviceKeyAttestationRejected` with the signal
`tasselli.device-key.attestation`, and a verifier exception or timeout (10
seconds) answers 503 and enrolls nothing: the check fails closed. The
verdict string is stored on the credential and listed in `GET /factors`.

What the platforms can prove differs, and the guide says so. Android Key
Attestation describes the enrolled key itself: hardware or StrongBox, user
authentication required, the app's package and signing certificate. On iOS,
App Attest attests a separate App Attest key, not a Secure Enclave key of the
app's own choosing. Two formats exist: `apple-app-attest`, the one-time
attestation of a new App Attest key over the enroll message, and
`apple-app-assert`, an assertion over the enroll message by an App Attest key
that the verifier already holds from an earlier attestation. Either proves a
genuine app instance on a genuine device sent the enrollment, not how the
device key was created. Play Integrity gives a verdict on the app and device, not the key.

### Composition

- **Step-up proofs.** A device key proof is a completion like any other:
  single use, bound to the session binding and security version, valid for
  `CompletionLifetime`, folded by `AuthenticationActorScope`. Nothing
  changes in `RequireTasselliAssurance`, `AcceptTasselliStepUp` or
  `X-Tasselli-Step-Up`, except that these refuse a proof bound to an action
  and the verification refuses an unbound device key proof (see
  [Action-bound proofs](#action-bound-proofs)). `/elevate` accepts an
  unbound device key proof and opens a MultiFactor window with method
  `deviceKey`.
- **Action confirmation (RFC 0001).** The challenge lists `deviceKey`; the
  verification redeems the proof as today and checks the binding above.
  Tickets, consume, limits and impersonation refusal are unchanged.
- **Remembered factors (RFC 0002).** A device key is a factor, so no
  relaxation replaces it: a grant is issued only after a TOTP or passkey,
  never after a device key, and a grant never satisfies a step-up or an
  action verification, so it cannot stand in for one. A grant issued for a
  subject's TOTP keeps working at login whether or not the subject has a
  device key. Enrolling or removing a device key bumps the versions, so it
  voids the subject's grants, like any factor write.
- **Zone step-up (RFC 0002).** Unchanged: it lengthens the age of a
  session's own authentication inside a listed zone. A session that a device
  key login made gets it like a TOTP login; a device key step-up proof is
  spent at once and has no age to lengthen. Tenant opt-in rules apply as
  written.
- **Tenant MFA.** `RequireTasselliTenantMfaAsync` counts a device key for
  compliance only on its owning client and only when the subject's
  `MfaPolicy.AllowedFactors` for that tenant includes `DeviceKey`, which a
  policy provider decides per tenant.
  The session level is still checked: a Primary session needs a device key
  login or a raised session to pass a tenant that requires MFA.
- **Recovery sessions.** A device key never mints Recovery and never signs
  in alone, so it adds no recovery path.
- **Impersonation.** Enrollment and step-up are refused inside it, as for
  the other factors.
- **Staff reset.** `ResetFactorsAsync` with `FactorResetScope.DeviceKeys`
  removes every device key; `All` includes it.
- **Revoke-all and revoke-others.** They end sessions and keep device keys.
  Removing a factor without MultiFactor would let a password thief strip the
  keys and then enroll a factor of their own through the bootstrap rule. A
  lost phone's key is useless without a session of that client, which needs
  a new sign-in after revoke-all.

### Recovery and re-enrollment

The key is invalidated by design when the person changes their biometrics,
resets the device or loses it. The app learns it from the platform (an
invalidated key error on Android, a failed key lookup or signature on iOS)
and from `GET /factors` no longer listing its key id. Paths, in order:

1. Biometrics changed on the same device, another factor enrolled: step up
   with that factor, enroll a new key with `replaces` set to the old key id.
2. Same device, no other factor: the person signs in again; enrollment needs
   MultiFactor because the old key still counts for management. They use a
   recovery code (a Recovery session, with
   `MfaPolicy.AllowRecoveryFactorReplacement`) or the product's support
   flow, which calls `ResetFactorsAsync`.
3. A new device: the same as 2, or another factor first.
4. A lost phone held by someone whose biometrics are enrolled on it (a
   family member, or someone who added their own face or fingerprint while
   it was unlocked; adding one invalidates the key only on platforms that
   tie it to the current set). The key still signs for them. The person runs
   revoke-all from another device, which ends the phone's sessions, then
   removes the key with another factor, a recovery code or a staff reset.
   Until then the phone needs a new sign-in, so the password, to use it.

Recovery codes are therefore enforced, not advised. When the subject's MFA
is required (global, role or tenant policy as resolved for the session) and
the key being enrolled would be the subject's only allowed factor:

- the enrollment begin needs `MfaPolicy.AllowRecoverySessions` and
  `AllowRecoveryFactorReplacement`, else 409
  `Authentication.RecoveryUnavailable` and nothing is written;
- the completion generates recovery codes in the same commit when the
  account has none (`RecoveryCodeCount` of them, stored as hashes like
  today) and returns them once in `recoveryCodes`; a subject that already
  has codes keeps them. The commit's audit row stays
  `Authentication.DeviceKeyEnrolled`, followed by
  `Authentication.RecoveryRegenerated` and the security event
  `SecurityEventKind.RecoveryCodesRegenerated`, as regeneration writes them
  (`StrongAuthenticationService.cs:583-594`). `CommitRetryingAsync`
  generates new codes on each attempt and the answer returns the codes of
  the commit that won. A lost answer is repaired with
  `POST /factors/recovery-codes`, which the new key's MultiFactor step-up
  allows.

The check uses the global and role policy resolved at enrollment; a
session has no tenant there. The guide tells hosts whose tenants require MFA
to enable recovery sessions and factor replacement for those subjects in
their policy provider, or to issue recovery codes from the product, since a
tenant rule alone does not trigger this check.

Start fails when the host options make this impossible:
`Mfa.AllowedFactors` includes `DeviceKey`, `Mfa.Required` is on or
`Mfa.RequiredRoles` is not empty, and `AllowRecoverySessions` or
`AllowRecoveryFactorReplacement` is off. A policy provider that returns
such a policy at run time gets the 409 above. The guide also shows the
support reset. Allowing a fresh
password alone to enroll a new key when one exists is rejected (see
[Rationale](#rationale-and-alternatives)).

### Audit, detection and metrics

New `authentication_audit` codes, written by the existing commit paths and
chained like the others: `Authentication.DeviceKeyEnrolled`,
`Authentication.RecoveryDeviceKeyEnrolled`, `Authentication.DeviceKeyVerified`
(step-up, action and login) and `Authentication.DeviceKeyAttestationRejected`.
Removal keeps `Authentication.FactorRemoved`, renaming
`Authentication.FactorRenamed`, and a failed signature
`Authentication.VerificationRejected`. Audit rows stay code-only; the
dedicated verified code is what lets a reviewer tell a device key use from a
TOTP one after a stolen unlocked phone.

Signals, under the reserved prefix, one per subject and rule per hour:

| Rule | Severity |
| --- | --- |
| `tasselli.device-key.signature` (well-formed signature that fails for an enrolled key) | Medium |
| `tasselli.device-key.foreign` (a key id of another subject or client at step-up or login) | High |
| `tasselli.device-key.attestation` (evidence rejected, or missing under `Required`) | Medium |

A genuine platform key never produces a well-formed failing signature, so the
first rule points at a modified client or a mismatched key store.

Counters on the `Tasselli.Authentication` meter:
`tasselli.device_key.enrollments{outcome}` (`enrolled`, `invalid`,
`attestation_rejected`, `unavailable`) and
`tasselli.device_key.verifications{purpose,outcome}` with purpose `step-up`,
`action` or `login` and outcome `verified`, `invalid` or `unavailable`. No
key id, subject or client id in tags or logs.

### Limits

- Enrollment: `EnrollmentLimit` per subject (10 an hour), plus
  `MaximumPerSubject` keys.
- Step-up: `MaximumAttempts` per challenge, the 20 outstanding completions
  per account, and the host's HTTP rate limiter, as for TOTP and passkeys.
  A begin writes one challenge row and needs a valid session; no new limiter.
- Login: the existing second-factor limits.

### Persistence and erasure

Keys live in the protected account payload, so they are encrypted at rest
with the account and need no table. Two changes: a nullable `DeviceKeyCount`
summary column on `authentication_accounts`, written by `Summarize` and read
by `ReadFactorSummariesAsync`, and `Hash("device-key:" + id)` rows in
`authentication_credentials`, written by `SynchronizeIndexAsync`. The host
generates its migration for the column, as for every Tasselli column; a row
written before 0.35.0 reads as zero keys. Subject erasure already deletes
the account and its index rows, so it deletes device keys with no new code;
the erasure guide lists them.

### Kit

Not affected. Native apps talk to Tasselli directly or through their own
BFF, and the Kit BFF serves browser sessions, which never see `deviceKey` in
a challenge, a login answer or `stepUp.methods`. The Kit passes `GET
/factors` through as a value, and its security panel shows a factor's name
first and an unknown method as its raw name
(`packages/tasselli-sveltekit-ui/src/SecurityPanel.svelte:636`, `:701`), so
a device key listed on the web reads as "iPhone". Two follow-ups for the Kit:
a label for `deviceKey`, and, when `mfa.factorElsewhere` or a
`MfaSetupRequired` with `factorElsewhere` arrives, hide "add a factor" in
the security panel (`SecurityPanel.svelte:70-71` offer TOTP and passkey
setup today, which would loop) and show "finish setup in the app". Old Kits
ignore the new member and keep today's behavior; Kit 0.5.0 drops it when
it parses `/state` (`packages/tasselli-sveltekit-bff/src/session.ts:533`),
so the follow-up also changes that parser and the `mfa` types
(`packages/tasselli-sveltekit-presentation/src/client.ts:204`, the BFF
`ceremonies.ts:12` import). Without the follow-up the result is the dead end
described in [Factor on another client](#factor-on-another-client).

### Migration notes

Tasselli is 0.x; these break source or behavior and are listed in the
changelog:

- `FactorResetScope.All` changes from 7 to 15.
- `AuthenticationFactorState` and `AuthenticationFactor` gain members; a
  host `IStrongAuthenticationStore` that does not implement summaries keeps
  working through the payload fallback
  (`AuthenticationPolicyEvaluator.cs:538-575`).
- A host `IStrongAuthenticationAuthority` that builds its own policies must
  include `DeviceKey` in the methods it returns for step-up, or device keys
  answer `MethodUnavailable` on that host.
- Code that switches over `StrongAuthenticationMethods` gets a new value.
- `AuthenticationFactorsStateV2` is a positional record
  (`AuthenticationStateService.cs:108-113`); adding `DeviceKeys` changes its
  constructor.

### Test plan

- Unit: the message writer against the fixed vector; DER parsing (long form,
  extra bytes, negative or padded integers, zero, values at `n`, high `s`
  accepted); SPKI parsing (wrong curve, compressed point, off-curve point);
  option validation; key id computation.
- Service over the memory store with `ManualClock`: enrollment with and
  without another factor, bootstrap counting device keys, `replaces`, the
  limits, expired and reused challenges, a signature by another key, a
  browser actor, another client, action binding (right id, wrong id,
  wrapper refusal without spending), versions bumped at enrollment and
  removal, remembered grants voided.
- Policy: step-up level and methods on the owning client and on the web;
  compliance with and without `DeviceKey` in `AllowedFactors`, per tenant
  through a policy provider; login upgrade with a named, unknown and absent
  key; the access policy `RequireMultiFactor` met by a device key login.
- Required MFA with a device key as the only allowed factor, for each policy
  source (global `Required`, `RequiredRoles`, a tenant rule through
  `RequireTasselliTenantMfaAsync`, a custom `IIdentityPolicyProvider`, an
  RFC 0002 `RequireMultiFactor` rule) and each client (owning native client,
  another listed native client, browser): the owning client must sign the
  key or use a recovery code, with or without a named key and with
  `AllowLoginSecondFactor` on and off; the others get a SetupRequired
  session or `MfaSetupRequired` with `factorElsewhere`, at login, step-up,
  the action filter, tenant entry and impersonation start, never an
  unrestricted Primary session or `MfaLoginRequired`. The same with `AllowedFactors` excluding `DeviceKey`: no change
  from today. `factorElsewhere` present in exactly these refusals (the action filter's
  `MfaSetupRequired` also when MFA is not required), the session `/login` flat
  body and `/state`, absent everywhere else.
- A remembered TOTP or passkey grant of a subject whose only allowed factor
  is a device key never skips the required key on the owning client.
- Directory views and `ReadFactorSummariesAsync` consumers never count a
  device key for compliance.
- First enrollment under required MFA: recovery codes issued once in the
  completion with `RecoveryRegenerated` and `RecoveryCodesRegenerated`, the
  winning attempt's codes returned after a concurrency retry, kept when
  present, 409 `RecoveryUnavailable` when recovery
  sessions or replacement are off, start failure for impossible host
  options.
- Client choice: a session opened as another listed client gets no device
  key challenge and an explicit MultiFactor endpoint stays MultiFactor;
  `/action-confirmations/verify` refuses an unbound device key proof
  unspent and accepts a bound one only for its challenge.
- Attestation: each mode with a fake verifier accepting, rejecting, throwing
  and timing out.
- EF store on SQLite, PostgreSQL 16 and SQL Server 2022: payload round trip
  including a payload written before 0.35.0 (no `DeviceKeys`), the summary
  column, the credential index and its uniqueness across accounts,
  concurrent enrollment at the cap, erasure.
- HTTP: golden shapes of the six routes, `/state`, the challenge and
  `GET /factors`; no `deviceKey` on any browser answer; CSRF, binding header,
  body size, impersonation, restricted sessions; the end-to-end action
  confirmation with a device key proof.
- Interop: a signature produced by a test app on an iOS device and an Android
  device (one each), verified by the server test suite from recorded
  vectors.
- Logs and metrics: no key id, subject or client id (test sink).

### Delivery plan

Tasselli 0.35.0, one commit per slice:

1. Contracts: the method, records, options, attestation port, message
   writer, DER and SPKI parsing, with unit tests and the fixed vector.
2. Service: enrollment, step-up, action-bound completions and redemption,
   scoping in the policy evaluator, over the memory store.
3. EF store: payload member, summary column, credential index, with the
   provider tests and a row in the persistence rules table.
4. Routes: enrollment and step-up, `/state`, `GET /factors`, the action
   challenge methods and the ticket method, with HTTP tests.
5. Login second factor behind `AllowLoginSecondFactor`, with its tests.
6. Audit codes, signals, counters; a device key section in the native app
   guide with Swift and Kotlin samples, its Italian copy, and the changelog
   entry naming this RFC.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Stolen unlocked device | Someone holds the phone while it is unlocked | Every signature needs a fresh biometric on a key created with per-use authentication; a passcode does not unlock it on iOS with `.biometryCurrentSet`. The dedicated audit code and `lastUsedAt` show each use. Without attestation this rests on the app's key settings. |
| Rooted or jailbroken device, software key | A modified client keeps the private key in memory or skips the biometric | The level claimed is MultiFactor, a possession factor, which a software key still is for the account it was enrolled to. Hosts that need hardware set `Attestation = Required` with a verifier. |
| Key extraction | Malware copies the private key | Secure Enclave and StrongBox or TEE keys are not exportable; malware on the device can still ask for signatures, each behind a biometric prompt. A copied software key is the residual risk, as for a TOTP seed. |
| Replay | A captured signature is sent again | The challenge is single use, expires with `VerificationLifetime`, is bound to the session binding and purpose, and the message names the challenge. A replay answers `InvalidProof`. |
| Cross-session or cross-client use | A signature or proof is used from another session, client or device | The challenge row holds the session binding and the message repeats its hash and the client id, so a signature serves only the challenge it was made for; proofs stay bound to their session as today. A session of another client never gets a device key challenge for the key. |
| Downgrade by client choice | A password holder opens a session as another listed client, or as a browser, where the key does not count | The key raises only explicit MultiFactor gates and sessions on its own client; an explicit MultiFactor endpoint or action stays MultiFactor whatever the client, and without another factor answers `MfaSetupRequired`. Under required MFA, other clients get SetupRequired sessions. The guide tells hosts to declare MultiFactor on sensitive endpoints. |
| Primary session under required MFA | A device key counted for compliance admits a password-only session elsewhere | Compliance counts the key only on its owning client, where login then requires it; other clients get the no-factor path. |
| Proof spent on the wrong action | A device key proof for one action is used for another | Action-bound proofs are accepted only by the verification of their action challenge, and refused unspent elsewhere. |
| Signature malleability | A second encoding of a valid signature | Accepted, harmless: the challenge is consumed by its first valid use and signatures are never identifiers. Strict DER rejects other byte encodings. |
| Downgrade through enrollment | A stolen session enrolls an attacker's key | Enrollment needs the factor management rule: fresh authentication within `StepUpMaximumAge`, and MultiFactor once any factor, device keys included, exists. A thief with only a stale session cannot enroll; a thief with the password and no factor on the account could already enroll TOTP. `FactorEnrolled` lets the product notify the person. |
| Downgrade through other factors | A password thief enrolls TOTP on the web to bypass the key | Device keys count for management on every client, so the bootstrap rule no longer applies once a key exists. |
| Downgrade through revoke-all | Revoke-all strips the keys, then bootstrap | Revoke-all keeps factors. |
| Lockout | The key is gone and the person cannot reach MultiFactor | Recovery codes, Recovery factor replacement and staff reset; the login upgrade never requires the key, and the required mode lists `recovery` beside it. The guide makes products issue recovery codes. |
| Enumeration via `/state` and challenges | Learning which accounts have device keys | Only the authenticated subject sees its own methods and factors. Login reads the named key only after the password, so an unauthenticated caller learns nothing. |
| Signing oracle | The key signs something meaningful elsewhere | The domain separation line, purpose line and the client checks before signing; the key is created for this use only. |
| Attestation verifier outage | Fail open on a required check | Fails closed with 503 and no enrollment. |

An unauthenticated caller can reach only the login route, which needs a
continuation from a verified password. Every other route needs a valid
session of a listed native client. What an attacker controls is the body
(public key, signature, key id, evidence), all parsed with fixed bounds
before any verification, and the timing of begin and complete, bounded by
the challenge lifetime.

## Drawbacks

- A new factor kind, with its own scoping rule, adds a case to every
  policy decision; the table in
  [Where a device key counts](#where-a-device-key-counts) is the price.
- Under required MFA, a person whose only factor is a device key cannot
  finish setup on the web or another client: the answer says so with
  `factorElsewhere`, and only the app (or support) can move them on.
- A person whose only factor is a device key cannot step up on the web for
  MultiFactor endpoints, and cannot enroll another factor on the web; they
  do it from the app.
- A second device of the same app cannot enroll a key without another
  factor or a recovery code. Its sessions are on the owning client, so
  step-up there asks MultiFactor and lists `deviceKey`, which that device
  cannot give; it steps up with another factor or not at all until it has
  a key. Products that sell "add your tablet" need TOTP,
  a passkey or the cross-device approval listed under future work.
- Without attestation the server trusts the app to have created a hardware
  key behind biometrics; the level claimed reflects that, but product
  copy may promise more.
- A host-generated migration for one column.

## Rationale and alternatives

- **Native passkeys only.** Stronger (PhishingResistant), but they show the
  platform sheet and may sync. Both are kept; a product chooses.
- **Count the local biometric unlock.** The server never sees it.
- **Passwordless primary sign-in with the key.** Changes the recovery story
  and turns a device credential into the account's only secret. Out of scope
  for this RFC; the login upgrade covers "unlock on this device".
- **WebAuthn-shaped data (CBOR, authenticator data) for the key.** Needs a
  CBOR encoder in every client and suggests guarantees (origin, flags) the
  device cannot give. Rejected.
- **A JWS signed by the device, or raw `r || s` signatures.** JWS ES256
  uses raw `r || s`, which neither platform produces, JSON needs canonical
  rules and the `alg` header invites confusion. A fixed line format is
  shorter to specify, readable in tests and parsed with a split.
- **Account-wide counting.** Simpler, but it would raise every web step-up
  to MultiFactor for a person with a device key and no other factor, with no
  web method to meet it. Rejected for step-up and login; kept for
  management, where client scoping would reopen the bootstrap downgrade.
- **Re-enrollment with a fresh password.** Easiest for users, but then a
  password thief enrolls their own key and the device key adds nothing.
  Rejected.
- **Evict the oldest key at the limit.** Silent removal of a factor is a
  security event; refuse and let the person remove one, as passkeys do.
- **Revoke-all removes device keys.** Opens the downgrade described above.
  Rejected.
- **Built-in attestation.** App Attest, Android Key Attestation and Play
  Integrity each need certificate roots, revocation lists or a cloud API key
  and change over time. A port keeps dependencies out and lets the host pick
  a library or service.
- **Doing nothing.** Mobile products keep sensitive actions at a fresh
  password, or ship their own signature check next to Tasselli without
  audit, limits or the step-up composition.

## Prior art

- [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/): origin-bound
  assertions; the reason device keys stop at MultiFactor.
- [RFC 9449, OAuth DPoP](https://datatracker.ietf.org/doc/html/rfc9449):
  proof of possession with a device key over a server nonce, with JWS. This
  RFC differs in encoding (DER, line format) and in being a factor rather
  than a token binding.
- [Apple: protecting keys with the Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave)
  and [App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity).
- [Android Key Attestation](https://developer.android.com/privacy-and-security/security-key-attestation)
  and [Play Integrity](https://developer.android.com/google/play/integrity).
- Many mobile apps bind a device key at activation and confirm sensitive
  operations with a biometric signature, each with its own format; this
  design keeps the pattern inside Tasselli's step-up and audit model.

## Unresolved questions

The four questions raised in the Ideas discussion are answered above: login on this
device ([Login on this device](#login-on-this-device)), remembered factors
and zones ([Composition](#composition)), recovery
([Recovery and re-enrollment](#recovery-and-re-enrollment)) and tenant MFA
counting (`AllowedFactors`). Still open:

- **Recovery codes at first enrollment.** Resolved: enforced when the key
  would be the only factor under required MFA (see
  [Recovery and re-enrollment](#recovery-and-re-enrollment)).
- **A per-client cap.** Recommendation: none until a product needs one;
  `MaximumPerSubject` covers the abuse case.
- **Message versions.** A version 2 would be added beside
  `tasselli-device-key/1`, the server writing one version per challenge.
  Recommendation: no negotiation in 0.35.0.

## Future possibilities

- Passwordless sign-in with a device key, with its own recovery design.
- Cross-device approval: an enrolled device signs the enrollment of a new
  one.
- A PhishingResistant level for attested keys, with a host opt-in.
- Reference attestation verifiers as separate packages.
- A Kit label and icon for `deviceKey`, and the `factorElsewhere` handling,
  in the security panel.
