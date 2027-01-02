# Build a native app with biometric unlock

Sign people in to an iOS or Android app, keep them signed in behind Face ID,
Touch ID or the Android biometric prompt, and keep sensitive actions behind a
real factor. The calls are plain HTTPS, so the
same sequence works from Swift, Kotlin, Flutter, React Native or Capacitor.
Platform code appears only where the platform decides the outcome: secure
storage and cookies.

The route contract is in [browser and Capacitor sessions](/tasselli-dotnet/0.41.0/en/mobile-authentication)
and [the identity routes](/tasselli-dotnet/0.41.0/en/identity-http). This guide puts the calls in the
order an app makes them.

## Understand what a biometric unlock is

A native app holds a **native-profile session**: an opaque bearer access token
that lives 5 minutes by default, a rotating refresh token, and a protected
binding that the app sends in `X-Session-Binding` on every request.

Face ID, Touch ID and the Android biometric prompt do one thing here. They
release the refresh token that the app stored on the device, and the app then
refreshes the session. Tasselli never receives a face or a fingerprint, cannot
tell whether a finger, a face, a PIN or nothing released the token, and does not
count the unlock as a factor.

- A local unlock does not raise the assurance and does not renew the
  authentication time. Every refresh keeps the method, the assurance and the
  original sign-in time of the login that created the session.
- A step-up or an [action confirmation](/tasselli-dotnet/0.41.0/en/action-confirmation) needs a recent
  sign-in or a proof from the step-up routes: a passkey, a TOTP code, a device key
  signature, or a password reauthentication when the requirement is Primary. The
  unlock is none of these.
- A passkey is a different thing. It is a WebAuthn factor that the device also
  unlocks with biometrics, and Tasselli verifies its signature. Use it for
  sign-in on a new device and for step-up. The unlock in this guide does not
  need one.

- A [device key](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor) is a third thing. The app signs a message from Tasselli with a key that the biometric
  check guards, and Tasselli verifies the signature. Use it when the same gesture
  should confirm a sensitive step, with no system sheet at enrollment.

When your product says "Sign in with Face ID", it means "open the stored
session". Word the screen that way if the account also has a passkey, so people
can tell the two apart.

## Before you start

You need a host that already signs people in over HTTP with the Tasselli
identity routes. This guide adds the native parts. The base composition
(`AddStrongAuthentication`, the stores, `AddInteractiveSessions`,
`AddTasselliSessionHttp`, `AddTasselliIdentity`, the account resolver and facts
source, passwords) is in [map the identity routes](/tasselli-dotnet/0.41.0/en/identity-http) and
[browser and Capacitor sessions](/tasselli-dotnet/0.41.0/en/mobile-authentication#required-host-composition).

On the device you need:

- an HTTP client that sends no cookies (see
  [keep cookies out of native requests](/tasselli-dotnet/0.41.0/en/native-app#keep-cookies-out-of-native-requests));
- secure storage that can require a biometric on read;
- for passkeys, the platform passkey API (AuthenticationServices on iOS,
  Credential Manager on Android);
- for device keys, the Secure Enclave on iOS or the Android Keystore with a strong
  biometric.

## Configure the host

### Register the native clients

Each app is a native client. The client id is the value the app puts in the
context route.

```csharp
builder.Services.AddTasselliSessionHttp(options =>
{
    options.BrowserOrigins = ["https://app.example.com"];
    options.NativeClients =
    [
        new NativeSessionClient(
            "ios",
            NativePlatform.Ios,
            "TEAMID.com.example.app",
            [],
            []),
        new NativeSessionClient(
            "android",
            NativePlatform.Android,
            "com.example.app",
            ["AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"],
            []),
    ];
});
```

| Argument | iOS | Android |
| --- | --- | --- |
| `Id` | Your choice, 1 to 128 characters, unique | Same |
| `ApplicationId` | Apple team id, a dot, the bundle id: `TEAMID.com.example.app` | The package name |
| `CertificateFingerprints` | Must be empty | 1 to 5 SHA-256 signing-certificate fingerprints: 32 colon-separated hex pairs |
| `WebViewOrigins` | At most 10; empty for a fully native app | Same |

`ApplicationId` is at most 200 characters of letters, digits, `.`, `-` and `_`,
and contains a dot. Start fails on a value outside these rules, and on more than
20 native clients.

Rules that bite:

- `BrowserOrigins` needs 1 to 10 HTTPS origins even when only native clients
  exist.
- Tasselli copies each fingerprint verbatim into `assetlinks.json`. Write it in
  uppercase, as `keytool` and the Play Console print it. A debug build and a
  release build have different fingerprints: list both while you test, and use
  the Play App Signing key for builds that come from the store.
- A native HTTP stack normally sends no `Origin`. When a request does carry one,
  it must equal a `WebViewOrigins` entry of the client. Otherwise the routes that
  start or end a session (context, login, refresh, logout, and the identity login
  and passkey-login routes) answer 403 `Authentication.ClientRejected`, and every
  route that needs a session answers 401 `Authentication.InvalidSession`. A
  WebView origin is
  an HTTPS origin or `capacitor://localhost`, `ionic://localhost` or
  `http://localhost`. Capacitor serves its WebView from `capacitor://localhost`
  on iOS and `https://localhost` on Android by default.
- The app id and the fingerprints select the client and feed the association
  files. They are not device attestation, and an app id alone does not prove
  which binary is calling.

### Set the session lifetimes

The refresh token is what the biometric prompt protects, so the lifetimes decide
how long a person stays signed in.

```csharp
builder.Services.AddInteractiveSessions(options =>
{
    options.Authority = "app";
    options.ApplicationId = "app";
    options.RefreshLifetime = TimeSpan.FromDays(30);
    options.AbsoluteLifetime = TimeSpan.FromDays(90);
});
builder.Services.AddTasselliIdentity(options =>
{
    options.SessionMaximumAuthenticationAge = TimeSpan.FromDays(90);
});
```

| Option | Default | Range | Effect |
| --- | --- | --- | --- |
| `InteractiveSessionOptions.AccessLifetime` | 5 minutes | 30 seconds to 15 minutes | Access token life |
| `InteractiveSessionOptions.RefreshLifetime` | 14 days | `AccessLifetime` up to `AbsoluteLifetime` | Idle window: each refresh moves it forward |
| `InteractiveSessionOptions.AbsoluteLifetime` | 30 days | 1 minute to 90 days | Hard end, counted from the sign-in; a refresh never extends it |
| `InteractiveSessionOptions.RetryWindow` | 30 seconds | 1 second to 1 minute | How long a refresh can be retried with the same `requestId` |
| `InteractiveSessionOptions.MaximumSessions` | 10 | 1 to 100 | Live sessions per user and application; one more login answers 409 `Authentication.SessionLimit` |
| `TasselliIdentityOptions.SessionMaximumAuthenticationAge` | 30 days | 1 minute to 90 days | Oldest sign-in a session may carry; also the ceiling of a remembered-factor `Lifetime` |

The example sets 30 days idle and 90 days absolute. A person who opens the app
at least once a month stays signed in, and signs in again with a password (and a
second factor) every 90 days at most. 90 days is a hard cap: start
fails if either option is above it, and no setting renews the absolute lifetime
on activity.

**Set `SessionMaximumAuthenticationAge` to at least `AbsoluteLifetime`.** This
is a requirement, not a precaution. Tasselli checks the age of the original
sign-in against it at every refresh and on every authenticated request. Once the
sign-in is older, a refresh answers 401 `Authentication.ReauthenticationRequired`
and a protected call answers 401 `Authentication.InvalidSession`, whatever the
absolute lifetime says. With the defaults (30 days) and a 90-day absolute
lifetime, every session would end on day 30.

The binding that the context route returns before login lives
`SessionHttpOptions.ContextLifetime` (30 days by default, 1 minute to 90 days).
The binding in a login or refresh answer lives as long as the session's absolute
lifetime.

### Decide on passkeys

Passkeys are optional for this guide. If your accounts use a password and TOTP
and the app has no passkey screens, skip `AddNativePasskeys` and leave
`StrongAuthenticationOptions.Methods` without `Passkey`. The identity routes
still start and map their passkey routes (passkey login, the passkey second
factor, passkey step-up and enrollment); they answer 403
`Authentication.MethodUnavailable`. `LoginMethods` and `StepUpMethods` can keep
their defaults, because Tasselli intersects them with `Methods`, and `/state`
then lists no passkey method. Do not leave
`Passkey` in `Methods` without `AddNativePasskeys`: `MapTasselliIdentity` then
throws at start, because no passkey verifier is registered.

To offer passkeys, register them:

```csharp
builder.Services.AddNativePasskeys(options =>
{
    options.RelyingPartyId = "auth.example.com";
    options.Origins = ["https://auth.example.com"];
    options.RelyingPartyName = "Example";
});
```

- `RelyingPartyId` is a domain you control. Passkeys are bound to it, so choose
  it once.
- `Origins` holds 1 to 10 HTTPS origins whose host is the relying-party id or a
  subdomain of it. Tasselli checks the origin that an iOS ceremony reports
  against this list. For an Android client it accepts only the
  `android:apk-key-hash:` origin derived from that client's fingerprints, so
  never put an `android:apk-key-hash:` value in `Origins`.
  `BrowserAndroidOrigins` is only for an Android WebView on browser sessions.
- The app calls your API host, which does not have to be the relying-party host.

The identity answers return the WebAuthn options as `publicKey`. Pass them to the
platform API and send back the credential object it produces, as a JSON object.
Android's Credential Manager takes the JSON options and returns JSON. On iOS you
map the options onto an AuthenticationServices request and map the result back
to the credential JSON, with base64url fields. The options ask for user
verification. A passkey sign-in without it, for an account that has factors,
answers 400 `Authentication.AssuranceInsufficient`.

### Serve the app associations

The operating system checks that your domain trusts your app before it offers a
passkey. With `AddNativePasskeys` registered, map the association files:

```csharp
app.MapTasselliAppAssociations();
```

It serves two files:

| File | Content | Source |
| --- | --- | --- |
| `/.well-known/apple-app-site-association` | `{"webcredentials":{"apps":["TEAMID.com.example.app"]}}` | `ApplicationId` of the iOS entries of `NativeClients` |
| `/.well-known/assetlinks.json` | One `delegate_permission/common.get_login_creds` statement per Android client, with the package name and the fingerprints | The Android entries of `NativeClients` |

Both answer 200 with `Cache-Control: public, max-age=3600` only over HTTPS and
only when the request's host equals `RelyingPartyId` (compared without regard to
case). Any other host, a subdomain included, answers 400. Without
`AddNativePasskeys` the relying-party id is empty and every request answers 400.
If a proxy or tunnel sits in front, route these two paths of the relying-party
host to Tasselli over HTTPS with the original `Host`.

The files carry `webcredentials` and `get_login_creds` only. They do not enable
universal links or App Links (see [limits](/tasselli-dotnet/0.41.0/en/native-app#limits)).

The platform side is Apple's and Google's behaviour, not Tasselli's. On iOS, add
the entitlement `com.apple.developer.associated-domains` with
`webcredentials:auth.example.com`. For development builds append
`?mode=developer` (`webcredentials:auth.example.com?mode=developer`) and turn on
developer mode on the device, so iOS reads the file from your server and not
from Apple's CDN. Remove the suffix for release builds. Add
`NSFaceIDUsageDescription` to `Info.plist`: Face ID needs it.

### Map the tables

Tasselli ships no migrations. Add the configurations to your context and
generate the migration with your own tooling. A host with sessions, passwords,
passkeys, action confirmation and conditional access maps these:

```csharp
modelBuilder.ApplyConfiguration(new AuthenticationAccountConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationCredentialConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationChallengeConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
modelBuilder.ApplyConfiguration(new InteractiveSessionTokenConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationPasswordConfiguration());
modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
modelBuilder.ApplyConfiguration(new LoginContinuationConfiguration());
// With AddTasselliActionConfirmationStore:
modelBuilder.ApplyConfiguration(new ActionConfirmationConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditActionConfiguration());
// With AddTasselliAccessStore:
modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
modelBuilder.ApplyConfiguration(new AccessRuleConfiguration());
modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessConfiguration());
// When the access context captures IP addresses, also:
modelBuilder.ApplyConfiguration(new AuthenticationAuditAccessSourceConfiguration());
// Only with RememberedFactor, also:
modelBuilder.ApplyConfiguration(new RememberedFactorConfiguration());
```

`AuthenticationAccountConfiguration` also maps a nullable
`DeviceKeyCount` column on `authentication_accounts`. Generate a migration for it
even if the app uses no device key: a row with no value reads as zero keys.

The six configurations named in
[browser and Capacitor sessions](/tasselli-dotnet/0.41.0/en/mobile-authentication#required-host-composition)
are the minimum for sessions and strong authentication. The password store, the
login continuations and the action limiter add the next three. Action
confirmation and conditional access list their own tables in
[map the tables](/tasselli-dotnet/0.41.0/en/action-confirmation#map-the-tables) and
[map the tables](/tasselli-dotnet/0.41.0/en/conditional-access#map-the-tables), including the access
chain tables. With `RememberedFactor`, the context of the session store must
reach the same `authentication_remembered_factors` table as the access store:
one context for both does it.

### Map the routes

```csharp
app.UseTasselliExceptionHandler();
app.UseRouting();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();
app.UseTasselliActionConfirmation();

app.MapTasselliSessions();          // /auth/session/*
app.MapTasselliAppAssociations();   // /.well-known/*, with AddNativePasskeys
app.MapTasselliIdentity();          // /auth/identity/*: state, factors, step-up, passkey login and more
app.MapTasselliLogin();             // /auth/identity/login/{browser|native}/*
app.MapTasselliPasswordRoutes();    // password change and policy
```

`MapTasselliIdentity` also maps `/reauthentication/password` (with passwords),
`/action-confirmations/verify` (with `AddTasselliActionConfirmation`) and
`/remembered-factors` (with `RememberedFactor`). `UseTasselliActionConfirmation`
goes after `UseRouting`, and only when a product endpoint declares an action.
With conditional access, place its gate as
[place the gate](/tasselli-dotnet/0.41.0/en/conditional-access#place-the-gate) describes. The session
and identity routes that read the session client need HTTPS and answer with
`Cache-Control: no-store`.

## Follow the client sequence

Two answer shapes appear, and the client must read both:

- `/auth/session/*` answers a bare JSON object, and an error is a flat
  `{ "code": "...", "traceId": "..." }`. Product endpoints that reject the
  session answer the same flat shape.
- `/auth/identity/*` answers a `ResultEnvelope`:
  `{ "isSuccess": true, "value": { ... } }` on success and
  `{ "isSuccess": false, "value": null, "error": { "code": "...", ... }, "traceId": "..." }`
  on failure.

Write one helper that returns `value` for an envelope and the object itself for a
session route, and raises an error with the status and the `code`.

Every request in this section is HTTPS, carries `Content-Type: application/json`
where it has a body, and carries no `Cookie` header.

### Open a context

Before the first sign-in, ask for a binding:

```http
POST /auth/session/native/ios/context
```

```json
{ "binding": "...", "requestId": "..." }
```

`ios` is the client id from `NativeClients`. Send the binding in
`X-Session-Binding` on every later request. `requestId` is a 43-character
identifier for one login or refresh. You can also make your own: 32 random bytes,
base64url without padding.

### Sign in the first time

Start with the primary proof your product uses. This guide shows the password.

```http
POST /auth/identity/login/native/password
X-Session-Binding: <binding from the context call>
Content-Type: application/json

{
  "login": "carol@example.com",
  "password": "...",
  "requestId": "<requestId>",
  "persistent": true,
  "useRememberedFactor": true
}
```

`persistent` and `useRememberedFactor` default to true. Add
`X-Tasselli-Remembered-Factor: <token>` when the device holds a remembered-factor
token (see
[conditional access and native sessions](/tasselli-dotnet/0.41.0/en/native-app#conditional-access-and-native-sessions)).

The answer is one of two shapes, told apart by `value.status`.

**`signedIn`:** the session is open.

```json
{
  "isSuccess": true,
  "value": {
    "status": "signedIn",
    "session": { "id": "...", "absoluteExpiresAt": "..." },
    "accessToken": "...",
    "refreshToken": "...",
    "binding": "...",
    "accessExpiresAt": "2026-12-13T10:05:00+00:00",
    "refreshExpiresAt": "2027-01-12T10:00:00+00:00",
    "rememberedFactor": { "token": "...", "expiresAt": "..." }
  }
}
```

**The binding in this answer replaces the one from the context call.** The login
rotates it: keep the new value and discard the old one. `rememberedFactor`
appears only when the server issued a grant, and only once. A `context` member
appears when the host registers session assertions.

`session` is the session object of the `/auth/session` routes, with more members
than shown. Its enum members,
such as `assurance`, do not use the camelCase names of `/state`, so read the
session's assurance from
[the authentication state](/tasselli-dotnet/0.41.0/en/native-app#read-the-authentication-state).

**`secondFactorRequired`:** the account has a factor, so the password is not
enough.

```json
{
  "isSuccess": true,
  "value": {
    "status": "secondFactorRequired",
    "continuation": "...",
    "methods": ["totp", "passkey", "recovery"],
    "expiresAt": "2026-12-13T10:05:00+00:00",
    "rememberFactorOffered": true,
    "rememberFactorScope": "anyNetwork"
  }
}
```

`rememberFactorOffered` and `rememberFactorScope` appear only with the
`RememberedFactor` option. Continue with one of the methods listed. Each call
carries `X-Session-Binding` and the `continuation`, which lives 5 minutes by
default and allows 5 attempts.

| Method | Calls | Body |
| --- | --- | --- |
| TOTP | `POST /auth/identity/login/native/second-factor/totp` | `{continuation, code, requestId, rememberFactor?}` |
| Passkey | `POST .../second-factor/passkey`, run the platform ceremony with `publicKey`, then `POST .../second-factor/passkey/complete` | `{continuation}`, then `{continuation, challengeId, credential, requestId, rememberFactor?}` |
| Device key | `POST .../second-factor/device-key`, sign the `message`, then `POST .../second-factor/device-key/complete` | `{continuation, keyId}`, then `{continuation, challengeId, signature, requestId}`; see [sign in on this device](/tasselli-dotnet/0.41.0/en/native-app#sign-in-on-this-device) |
| Recovery code | `POST .../second-factor/recovery` | `{continuation, code, requestId}`: signs in a degraded Recovery session, only when the host allows recovery sessions |

Use a new `requestId` for the second-factor call, as for any new operation. To
retry a lost answer, send the same call with the same `requestId`. The signed-in
answer has the same shape as above. Offer "remember this device" only when
`rememberFactorOffered` is true, and pass `rememberFactor: true` when the person
agrees. The offer is not a promise: only a `rememberedFactor` member in the
signed-in answer says a grant exists.

Once an account has a passkey, a password sign-in on a new device asks for a
second factor, and the passkey is one of the methods. The passkey must reach the
new device (platform sync), or the person needs another factor or a recovery
path.

**Sign in with a passkey alone** once the account has one. `LoginMethods` must
include `Passkey` (the default) and `StrongAuthenticationOptions.Methods` too:

```http
POST /auth/identity/passkey-login/native/begin
X-Session-Binding: <binding>
Content-Type: application/json

{}
```

Run the ceremony with the returned `publicKey`, then:

```http
POST /auth/identity/passkey-login/native/complete
X-Session-Binding: <binding>
Content-Type: application/json

{ "challengeId": "...", "credential": { }, "requestId": "<requestId>" }
```

The answer is a session grant with the same tokens and no `status` member. This
route is not replayable: after a lost answer, start again from `begin` with a new
`requestId`.

### Store the session behind biometrics

After a signed-in answer, offer to turn on biometric unlock. If the person
accepts, store:

- the refresh token,
- the binding from the latest grant,
- the remembered-factor token and its expiry, when there is one.

Keep the access token in memory only. Never store any of these in `localStorage`,
shared preferences or a plain file. The refresh token and the binding together
are a bearer credential for the session.

The storage code below relies on Apple's and Google's APIs. What it does on a
device is platform behaviour, not Tasselli's: test it on the devices you support.

#### iOS

Use a Keychain item whose access control requires the biometrics that are
enrolled now.

```swift
import Foundation
import LocalAuthentication
import Security

enum Vault {
    private static let service = "com.example.app.vault"
    private static let account = "session"

    private static var query: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    /// Writing never shows the biometric prompt, so a rotated refresh token can be saved right after a refresh.
    static func save(_ data: Data) -> OSStatus {
        SecItemDelete(query as CFDictionary)
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil
        ) else { return errSecParam }
        var item = query
        item[kSecAttrAccessControl as String] = access
        item[kSecValueData as String] = data
        return SecItemAdd(item as CFDictionary, nil)
    }

    /// Reading shows Face ID or Touch ID. Call it off the main thread: it blocks until the person answers.
    static func read(reason: String) -> (status: OSStatus, data: Data?) {
        let context = LAContext()
        context.localizedReason = reason
        var item = query
        item[kSecReturnData as String] = true
        item[kSecMatchLimit as String] = kSecMatchLimitOne
        item[kSecUseAuthenticationContext as String] = context
        var out: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &out)
        return (status, out as? Data)
    }

    static func remove() {
        SecItemDelete(query as CFDictionary)
    }
}
```

- `.biometryCurrentSet` ties the item to the biometrics enrolled at save time.
  When someone adds or removes a fingerprint or a face, the item becomes
  unreadable and `read` returns `errSecItemNotFound`. Treat that as "no stored
  session" and ask for a sign-in.
- `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` removes the item when the
  device passcode is removed, keeps it out of backups and never syncs it to
  another device.
- `SecItemAdd` fails when the device has no passcode or no enrolled biometrics.
  Show the reason and keep the session in memory.
- `errSecUserCanceled` is a cancelled prompt and `errSecAuthFailed` a failed one.
  Keep the app locked and let the person try again. After a biometric lockout
  the person unlocks the device with the passcode before the prompt works again,
  because `.biometryCurrentSet` offers no passcode fallback.

#### Android

Use a Keystore key that requires a strong biometric for every use and is
invalidated by a new enrollment, through `BiometricPrompt` with a `CryptoObject`.

A symmetric Keystore key that needs user authentication needs it for encryption
too, which would prompt on every refresh, because every refresh rotates the
stored token. Avoid that with two layers:

1. Encrypt the data with a fresh AES-GCM data key.
2. Wrap that data key with an **RSA key pair** whose private half needs the
   biometric. Wrapping uses the public half, which needs no authentication, so a
   write is silent. Only unwrapping, which opens the app, shows the prompt.

The sample needs `minSdk` 30 (for `setUserAuthenticationParameters`) and
`androidx.biometric:biometric` in your Gradle dependencies.

```kotlin
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

object Vault {
    private const val ALIAS = "app_vault_rsa"

    // OAEP with SHA-256 and MGF1 with SHA-1: the pairing the Keystore accepts for decryption.
    private val oaep = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun ensureKey() {
        if (keyStore().containsAlias(ALIAS)) return
        val spec = KeyGenParameterSpec.Builder(
            ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
            .apply { initialize(spec) }
            .generateKeyPair()
    }

    /** Deletes the key. Delete the sealed file with it. */
    fun reset() {
        keyStore().deleteEntry(ALIAS)
    }

    /** No prompt. Returns the bytes to write to a private file. */
    fun seal(plain: ByteArray): ByteArray {
        ensureKey()
        val stored = keyStore().getCertificate(ALIAS).publicKey
        // Re-import the public key so the OAEP parameters below apply outside the Keystore provider.
        val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(stored.encoded))
        val random = SecureRandom()
        val dataKey = ByteArray(32).also(random::nextBytes)
        val iv = ByteArray(12).also(random::nextBytes)
        val wrapped = Cipher.getInstance("RSA/ECB/OAEPPadding").run {
            init(Cipher.ENCRYPT_MODE, publicKey, oaep)
            doFinal(dataKey)
        }
        val body = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(dataKey, "AES"), GCMParameterSpec(128, iv))
            doFinal(plain)
        }
        val bytes = ByteArrayOutputStream()
        DataOutputStream(bytes).apply {
            writeShort(wrapped.size)
            write(wrapped)
            write(iv)
            write(body)
        }
        return bytes.toByteArray()
    }

    /** Shows BiometricPrompt. Calls onResult with the plain bytes, or null when the vault cannot be opened. */
    fun open(activity: FragmentActivity, sealed: ByteArray, onResult: (ByteArray?) -> Unit) {
        val input = DataInputStream(ByteArrayInputStream(sealed))
        val wrapped = ByteArray(input.readUnsignedShort()).also(input::readFully)
        val iv = ByteArray(12).also(input::readFully)
        val body = input.readBytes()
        val unwrap = try {
            val privateKey = keyStore().getKey(ALIAS, null) as? PrivateKey ?: return onResult(null)
            Cipher.getInstance("RSA/ECB/OAEPPadding").apply { init(Cipher.DECRYPT_MODE, privateKey, oaep) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            // A new fingerprint or face was enrolled: the key is dead. Delete it, delete the
            // sealed file in onResult(null) and ask for a sign-in.
            reset()
            return onResult(null)
        }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val plain = try {
                    val dataKey = result.cryptoObject!!.cipher!!.doFinal(wrapped)
                    Cipher.getInstance("AES/GCM/NoPadding").run {
                        init(Cipher.DECRYPT_MODE, SecretKeySpec(dataKey, "AES"), GCMParameterSpec(128, iv))
                        doFinal(body)
                    }
                } catch (e: Exception) {
                    null
                }
                onResult(plain)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                // Tell ERROR_USER_CANCELED, ERROR_LOCKOUT and the rest apart if the screen needs to.
                onResult(null)
            }
        }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(unwrap))
    }
}
```

- `AUTH_BIOMETRIC_STRONG` with a timeout of 0 demands a strong biometric for
  every use of the private key. Device credentials (PIN, pattern) are not
  accepted.
- With no enrolled strong biometric, `BiometricManager.canAuthenticate(BIOMETRIC_STRONG)`
  does not return `BIOMETRIC_SUCCESS`. Check it before you offer the feature, and
  keep the session in memory when it fails.
- `open` answers null both for a cancelled prompt and for a vault that is gone.
  Tell them apart with the file and the key: when `reset` ran or the file is
  missing, go to the sign-in screen; otherwise stay locked.

### Unlock the app

Lock the app on a cold start and after a time in the background that you choose.
A common default is 30 seconds. When the app locks, clear the access token and
the in-memory copy of the refresh token and binding.

To unlock:

1. Read the vault. This is the biometric prompt.
2. If the read fails, stay locked: a cancelled or failed prompt is not a
   sign-out.
3. If the vault item is gone (invalidated by a new enrollment, or deleted), go to
   the sign-in screen.
4. Refresh the session (next section). Show the app only after the refresh
   succeeds.

While a system sheet is on screen (the biometric prompt, a passkey ceremony), the
app goes to the background on some platforms. Pause the background lock timer
while the sheet is open, or the app locks under it.

### Refresh and rotate

```http
POST /auth/session/native/refresh
X-Session-Binding: <stored binding>
Content-Type: application/json

{ "refreshToken": "<stored refresh token>", "requestId": "<requestId>" }
```

The answer is a grant with the members of a login (`session`, `accessToken`,
`refreshToken`, `binding`, `accessExpiresAt`, `refreshExpiresAt`), without
`status`. A refresh does not carry the remembered-factor token. Keep the one you
stored.

Rotation rules:

1. **Store before you use.** The old refresh token is spent the moment the server
   rotates it. Write the new refresh token and the new binding to the vault first,
   then use the new access token. If the write fails, keep the new values in
   memory and retry the write, because the vault now holds a spent token.
2. **One refresh at a time.** Serialize refreshes inside the app. A second
   request with a different `requestId` for the same token, within the retry
   window, answers 409 `Authentication.RefreshConflict`.
3. **Reuse the `requestId` to retry an uncertain result** (a timeout, a dropped
   connection, a 5xx) with the same token and binding. Within `RetryWindow` (30
   seconds by default) the server answers the same grant. A retry that arrives
   after the window, once the first request rotated the token, is a replay: the
   server revokes that session and the person signs in again. A 503 from the
   refresh means nothing rotated, so the same request is safe to send again.
4. **Never loop on 409.** `RefreshConflict` and `RefreshSuperseded` mean another
   request already rotated this token. A new `requestId` with the old token gets
   409 again within the window and is a replay after it. Stop, wait for the other
   refresh to finish and read its result, or ask for a sign-in.
5. Generate a new `requestId` for the next refresh once the previous one reached
   a definite answer.

Refresh when the access token is within a few seconds of `accessExpiresAt`, or
when a protected call answers 401 `Authentication.InvalidSession`. Refresh once
and repeat the call once. A second 401 means sign in again.

A refresh moves the idle window forward and leaves the absolute end where it
was. It keeps the method, the assurance and the original authentication time of
the sign-in.

### Handle errors

| Answer | Seen on | What it means | What the app does |
| --- | --- | --- | --- |
| 401 `Authentication.MfaLoginRequired` | Refresh, tenant endpoints | The server ended a remembered session whose grant no longer holds, or a rule now asks for a second factor. On refresh the session family is revoked | Delete the stored session. Show the sign-in screen. Send `useRememberedFactor: false` on that sign-in |
| 401 `Authentication.ReauthenticationRequired` | Refresh | The original sign-in is older than `SessionMaximumAuthenticationAge`. No step-up renews it | Delete the stored session and sign in again |
| 401 `Authentication.InvalidSession` | Refresh, any protected call | The session expired, was revoked, a policy refused it, or the access token ran out | On a protected call: refresh once. On a refresh: delete the stored session and sign in again |
| 403 `Authentication.ClientRejected` | Context, login, refresh and logout, and the identity login and passkey-login routes | A `Cookie` header, an `Origin` outside `WebViewOrigins`, a missing, malformed or expired binding, a repeated header, or plain HTTP. A route that needs a session, Tasselli's or the product's, answers the same causes with 401 `Authentication.InvalidSession` | A client bug in most cases. Do not retry. If the binding expired, open a new context and sign in |
| 409 `Authentication.RefreshConflict`, `Authentication.RefreshSuperseded` | Refresh | Another refresh used this token | Do not retry with a new id. Stop and read the other result, or sign in |
| 409 `Authentication.SessionLimit` | Login | The user has `MaximumSessions` live sessions | Ask the person to sign out of another device |
| 429 `Authentication.AttemptsExceeded` | Login routes | A limit is full; `Retry-After` says when | Show the wait |
| 503, network error | Any | The server or the policy store is unreachable. Nothing rotated on a refresh | Stay locked, offer "Retry", reuse the same `requestId` and token |
| 5xx other than 503 | Any | An uncertain result | Treat as a network error: retry with the same `requestId` |

`Authentication.MfaLoginRequired` is the one code that tells the app the problem
is the factor, not the session. Do not offer a step-up for it: a step-up cannot
raise a session's own assurance, so the app would loop. Sign in again with the
second factor.

The login routes add 400 `Authentication.InvalidCredentials` and
`Authentication.InvalidProof`, 403 `Authentication.AccountBlocked` and
`Authentication.MethodUnavailable`, and 409 `Authentication.Conflict` (send the
same `requestId` again). The full list is in
[read the login answers](/tasselli-dotnet/0.41.0/en/identity-http#read-the-login-answers).

### Sign out and revoke

**Sign out this device:**

```http
POST /auth/session/native/logout
X-Session-Binding: <binding>
Content-Type: application/json

{ "refreshToken": "<refresh token>" }
```

The answer is 204. It needs no access token, so it works after the access token
expired. Delete the vault item and the in-memory copies even when the call fails.
A failed call leaves the session alive on the server until it expires, so retry
it when the network returns if you can, or revoke the session from another
device.

Logout does not revoke the remembered-factor grant. To make the next password
sign-in on this device ask for the second factor, call
`DELETE /auth/identity/remembered-factors` (below) before you log out.

With [the push](/tasselli-dotnet/0.41.0/en/native-app#wake-the-phone), send `handle: null` before you log out,
while the access token still works, and delete the handle at the relay or at your push
service too. When either call fails, go on: the server wakes no phone for a session that
has ended.

**Sign out the other devices:**

```http
POST /auth/session/native/revoke-others
Authorization: Bearer <access token>
X-Session-Binding: <binding>
X-Tasselli-Remembered-Factor: <token, when this device has one>
```

The answer is 204. This session stays. Sessions elsewhere end, and with
`RememberedFactor` so do the remembered-factor grants of other devices. Send the
header so this device keeps its own grant.

**Sign out everywhere:** `POST /auth/session/native/revoke-all` with the bearer
token and the binding. It answers 204, ends every session including this one, and
revokes every remembered-factor grant of the account. Clear local storage after
it.

Revoke-others, revoke-all and the single revoke below need an active access token
and a recent sign-in. With the default `SessionRevocationPolicy` (Primary, 10
minutes), an older sign-in answers 401 `Authentication.StepUpRequired`. Get a
proof (see [step up](/tasselli-dotnet/0.41.0/en/native-app#step-up-and-confirm-an-action)) and repeat
the call with `X-Tasselli-Step-Up: <proof>`. A proof is spent even when the
revocation is then refused.

**List sessions** for a security screen with `GET /auth/session/native/sessions`
(bearer and binding). The answer is `{ "sessions": [ ... ] }`, and each entry
holds `id`, `profile`, `clientId`, `createdAt`, `lastRefreshedAt`,
`absoluteExpiresAt`, `refreshExpiresAt`, `persistent`, `current`,
`impersonation` and `loginInformation` (the captured user agent, device name and
client version, or null). Revoke one with
`POST /auth/session/native/revoke/{sessionId}`. This is also how a person ends a
session whose vault item a new fingerprint invalidated.

**Forget this device's remembered factor:**

```http
DELETE /auth/identity/remembered-factors
Authorization: Bearer <access token>
X-Session-Binding: <binding>
X-Tasselli-Remembered-Factor: <token>
```

The answer is `{ "isSuccess": true, "value": { "revoked": 1 } }`. Without the
header it revokes nothing and answers `{ "revoked": 0 }`. Delete the stored token
afterwards. `DELETE /auth/identity/remembered-factors/all` forgets every device
of the account and needs a MultiFactor sign-in or proof no older than 5 minutes.

### Read the authentication state

`GET /auth/identity/state` tells the app what to show: the session's assurance,
the step-up methods the account can use, the sign-in methods, the factors, and
with conditional access `access.rememberedFactor`. Send the bearer token and the
binding. Add the remembered-factor header to see a grant that did not admit the
current session.

```json
{
  "version": 2,
  "session": { "id": "...", "assurance": "primary", "authenticatedAt": "...", "absoluteExpiresAt": "...", "endsAt": "..." },
  "factors": { "password": true, "totp": false, "passkeys": 1, "recoveryCodes": false, "deviceKeys": 0 },
  "stepUp": { "assurance": "multiFactor", "methods": ["passkey"] },
  "features": { "actionConfirmation": true },
  "serverTime": "..."
}
```

The values here are invented and the real answer has more members: see
[read the authentication state](/tasselli-dotnet/0.41.0/en/identity-http#read-the-authentication-state).
Read `features.actionConfirmation` before you send a write that the person has
not confirmed yet: a host without action confirmation omits it.

`session.endsAt` is when the person must sign in again even if the app keeps
refreshing. Compare it with `serverTime`, not with the clock of the device. A
session that is idle for `RefreshLifetime` ends earlier.

`factors.deviceKeys` counts the account's device keys on every client.
`stepUp.methods` lists `deviceKey` after `passkey` only for a session of a client
that owns a key, and `mfa.allowedFactors` may list `deviceKey`. For a SetupRequired
session, `mfa.factorElsewhere` is written only when true: the subject's factor is a
device key of another client (see
[let another client say where the key is](/tasselli-dotnet/0.41.0/en/native-app#let-another-client-say-where-the-key-is)).

## Keep cookies out of native requests

The context, login, refresh and logout routes, and the identity login and
passkey-login routes, reject any request that carries a `Cookie` header with 403
`Authentication.ClientRejected`. A route that needs a session, Tasselli's or the
product's, answers the same request with 401 `Authentication.InvalidSession`, so
an app that refreshes and repeats on that 401 reaches the 403 on its first
refresh.
The error looks like a client misconfiguration, and it is one: something in the
HTTP stack attached a cookie.

Cookies reach your requests when the HTTP layer shares the system cookie store. A
proxy or CDN in front of the API can set one (a bot-protection cookie, for
example) and the next call sends it back. Make the HTTP stack unable to send one.
The settings below are the platforms' and libraries' behaviour, not Tasselli's:
check the headers that actually leave the device.

**iOS.** Use an ephemeral configuration and refuse cookies on each request:

```swift
let configuration = URLSessionConfiguration.ephemeral
configuration.httpShouldSetCookies = false
configuration.httpCookieAcceptPolicy = .never
configuration.httpCookieStorage = nil
let session = URLSession(configuration: configuration)

func request(_ url: URL) -> URLRequest {
    var request = URLRequest(url: url)
    request.httpShouldHandleCookies = false
    return request
}
```

**Android.** OkHttp sends cookies only when you install a `CookieJar`, so build
the client without one. `HttpURLConnection` sends cookies only when a default
`CookieHandler` is set: leave it unset, or call `CookieHandler.setDefault(null)`
if a library set one.

```kotlin
val client = OkHttpClient.Builder().build() // no cookieJar(...): OkHttp sends no cookies
```

**Cross-platform bridges.** Some HTTP plugins build their `URLSession` over the
shared cookie storage and copy `Set-Cookie` from every response into the WebView,
and others install a cookie handler on Android. Do not use `fetch` from a WebView
for these routes either: it sends the WebView's cookies and an `Origin` header.
Send the native routes through a small plugin of your own that uses the settings
above, or turn the bridge's cookie handling off for the API host, and test it by
reading the request headers that leave the device. Check the HTTP logs on the
server: a 403 `Authentication.ClientRejected` on a context call usually means a
cookie.

Also keep `Origin` absent or equal to a `WebViewOrigins` entry, and strip any
`Cookie` header the caller passes to your HTTP wrapper.

## Step up and confirm an action

The app asks for a factor when an endpoint needs more than the session has. The
biometric unlock never answers that call.

When the session's level is too low or its sign-in is too old, a protected
endpoint answers 401 `Authentication.StepUpRequired` or 401
`Authentication.ReauthenticationRequired`. Do not read the cause or the method
from the code: treat both as "get a proof of a method the account can use, then
repeat the request". The methods are in
`/auth/identity/state` under `stepUp.methods` and, for an action, in the
challenge.

| Method | Calls | Proof level |
| --- | --- | --- |
| Passkey | `POST /auth/identity/step-up/passkey` with `{}`, run the ceremony, `POST .../step-up/passkey/complete` with `{challengeId, credential}` | PhishingResistant; Primary without user verification |
| TOTP | `POST /auth/identity/step-up/totp` with `{}`, then `POST .../step-up/totp/complete` with `{challengeId, code}` | MultiFactor |
| Device key | `POST /auth/identity/step-up/device-key` with `{keyId}`, sign the `message`, `POST .../step-up/device-key/complete` with `{challengeId, signature}` | MultiFactor |
| Password | `POST /auth/identity/reauthentication/password` with `{password}` | Primary |

Each completion route answers `{ "proof": "...", "assurance": "...", "expiresAt": "..." }`.
Send the proof in `X-Tasselli-Step-Up` (the default header name) on the one
request that needs it. A proof is single use and expires after
`StrongAuthenticationOptions.CompletionLifetime`, 1 minute by default: read
`expiresAt`. Two proofs in one request answer 400 `Authentication.InvalidInput`.

A password proof resolves a **Primary** requirement only. When the endpoint
needs MultiFactor, the repeat with a password proof answers 401 again, and the
app must use a passkey, TOTP or device key.

A TOTP code is accepted in its own 30-second step, and the code of the previous
step during the first 10 seconds of the next one; a code of the next step never
is. Ask for a fresh code when the person types one near the end of a step. An
account with no passkey answers 403 `Authentication.MethodUnavailable` on the
passkey begin; fall back to the methods the state lists.

A session that a remembered factor admitted counts as MultiFactor, but its
authentication time is the older of the password and the remembered factor. An
endpoint with an explicit maximum age, factor management and action
confirmation therefore ask it for a live factor once the remembered factor is
older than the age each accepts, and a remembered login never stands in for a
step-up proof or an action verification. In a tenant that did not accept the
relaxations it counts as Primary.

### Confirm an action

An endpoint marked with an action answers a 403 challenge until the person
confirms. The sequence for a delete with a typed phrase and a fresh factor:

1. Send the write with `X-Tasselli-Action-Expected: 1` and, when the endpoint
   uses an operation key, an `Idempotency-Key` of 16 to 128 characters from
   `[A-Za-z0-9_-]`. With `UseTasselliActionConfirmation` in the pipeline, the
   expected header makes an endpoint that declares no action fail with 400
   `Authentication.ActionConfirmationNotConfigured` instead of running the write.
2. The 403 body is an envelope, and the challenge members are inside `error`
   (abridged here; the full list is in
   [the challenge](/tasselli-dotnet/0.41.0/en/action-confirmation#the-challenge)):

   ```json
   {
     "isSuccess": false,
     "value": null,
     "error": {
       "challengeId": "q3J0Q2xkYm9yZ2l4aWV6Yw",
       "action": "project.delete",
       "reason": "required",
       "resource": { "kind": "project", "displayName": "Billing API" },
       "phrase": { "text": "Billing API", "caseSensitive": false },
       "assurance": { "level": "multiFactor", "maximumAgeSeconds": 300 },
       "methods": ["passkey"],
       "attemptsLeft": 5,
       "code": "Authentication.ActionConfirmationRequired",
       "type": 5
     },
     "traceId": "..."
   }
   ```

   `type` is the numeric error type 5 (`ErrorType.RequireAuthConfirmation`), as
   on every error envelope.
3. Show `resource.displayName`, ask for `phrase.text` when `phrase` is not null,
   and, when `assurance` is not null, get a proof from one of `methods`.
4. `POST /auth/identity/action-confirmations/verify` with
   `{ "challengeId": "...", "phrase": "..." }` (omit `phrase` when the challenge
   has none) and `X-Tasselli-Step-Up: <proof>`. The answer is
   `{ "ticket": "...", "expiresAt": "..." }`.
5. Repeat the original write with the same `Idempotency-Key` and
   `X-Tasselli-Action-Ticket: <ticket>`.

A 409 `Authentication.ActionAlreadyCompleted` on step 5 means the first answer was
lost and the action ran: read the state, do not send it again. A 409
`Authentication.ActionChallengeExpired` on step 4 means start again from step 1.
See [confirm a sensitive action](/tasselli-dotnet/0.41.0/en/action-confirmation) for every code.

## Use a device key as a factor

Defined in RFC 0006. A **device key** is a P-256 key pair that the app
creates in the iOS Secure Enclave or the Android Keystore, that the platform
releases only after a biometric check, and that the app registers with the
account as a factor with the method name `deviceKey`. Tasselli verifies a
signature from that key, so the factor is a real one: a verified signature
mints the same one-use proof as a TOTP code, at MultiFactor, and
`X-Tasselli-Step-Up`, `RequireTasselliAssurance` and action confirmation tickets
work unchanged.

Use it when the app already keeps its session behind Face ID, Touch ID or the
Android prompt and the same gesture should confirm a sensitive step ("confirm
the export with Face ID"). Compared with a passkey, it shows no system sheet at
enrollment, and it proves this device, not the account holder wherever the
passkey synced.

- It is MultiFactor, never PhishingResistant.
- It counts only on the native client it was enrolled from (the owning client),
  and on a browser only through
  [an approval in the app](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app),
  when the host registers it.
- It is never a sign-in on its own. At login it can only be a second factor, after
  the password.
- Tasselli needs no SDK on the device. The calls are JSON over HTTPS with the
  binding header, and the platform work is one key generation and one signature.

### Configure the host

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
    // Needed with Mfa.Required or RequiredRoles: start fails otherwise.
    options.AllowRecoveryFactorReplacement = true;
});
builder.Services.AddTasselliDeviceKeys(options =>
{
    options.Clients = ["ios", "android"]; // native client ids, at least one
    options.MaximumPerSubject = 5;
    // options.AllowLoginSecondFactor = true;                       // off by default
    // options.Attestation = DeviceKeyAttestationMode.Optional;     // None by default
});
```

Whenever `AddTasselliDeviceKeys` is registered, `MapTasselliIdentity` maps the four
enrollment and step-up routes and `MapTasselliLogin` maps the two native login
routes. The login routes answer a key only as
[described below](/tasselli-dotnet/0.41.0/en/native-app#sign-in-on-this-device).

| Option | Default | Meaning |
| --- | --- | --- |
| `Clients` | none | 1 to 20 native client ids of `SessionHttpOptions.NativeClients`, each 1 to 128 characters of `[A-Za-z0-9._-]` (the id is a line of the signed message) |
| `MaximumPerSubject` | 5 | 1 to 20 keys per account, across clients |
| `AllowLoginSecondFactor` | false | Lets a password login that names a key ask for it as a second factor |
| `Attestation` | `None` | `None`, `Optional` or `Required`; see [attestation](/tasselli-dotnet/0.41.0/en/native-app#add-attestation-optional) |
| `MaximumAttestationBytes` | 16 KB | 1 KB to 64 KB of attestation evidence |
| `EnrollmentLimit` | 10 an hour | Enrollment begins per subject; needs an `IAuthenticationAttemptLimiter`, which the password store registers |

Start fails when `DeviceKey` is in `StrongAuthenticationOptions.Methods` without
`AddTasselliDeviceKeys` or the reverse, when a listed client is not a native
client, when an attestation mode other than `None` has no
`IDeviceKeyAttestationVerifier`, when no `IAuthenticationAttemptLimiter` is
registered, or when a value is out of bounds. `DeviceKey` in `StepUpMethods`
needs it in `Methods`.

Adding `DeviceKey` to `Mfa.AllowedFactors` lets a person whose account has no
factor yet enroll a key from a fresh password session. Without it that first
enrollment answers 403 `Authentication.MethodUnavailable`. It also makes the key
count for MFA compliance on its owning client. The bootstrap enrollment needs the
identity policy evaluator that `AddTasselliIdentity` registers: a host without it
answers 403 `Authentication.MethodUnavailable` there too.

Keys live in the protected account payload with the other factors, so there is no
new table. `authentication_accounts` gains one nullable `DeviceKeyCount` summary
column: generate a migration for it with your own tooling. A row with no value
reads as zero keys, and the backfill of the factor summaries fills the
column.

### Know where a key counts

| Decision | Counts |
| --- | --- |
| Factor management (enroll, rename, remove, recovery codes, the bootstrap check) | On every client |
| Step-up level, `stepUp.methods`, the methods of an action challenge | On sessions of the owning client |
| Login second factor | On the owning client, as an upgrade or as a requirement |
| MFA compliance (global, roles, tenant) | On the owning client, and only when `AllowedFactors` includes `DeviceKey` |
| Directory views and `ReadFactorSummariesAsync` | Never: they report `DeviceKeyCount` and have no client |

Management counts everywhere so that a password thief cannot enroll a TOTP on
the web with a fresh Primary session and then step up anywhere. Step-up counts
only on the owning client because a web session cannot use the key: the key does
not raise a web step-up of that person to MultiFactor. The one exception is
[an approval in the app](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app),
off unless the host registers it and the subject's `AllowedFactors` includes
both `DeviceKey` and `DeviceKeyApproval`. It raises the step-up level of a
browser only under required MFA.

The client of a session is chosen by the caller: a password holder can open a
session as another listed client, or as a browser, where the key does not count.
So the key raises only two things: endpoints and actions that declare MultiFactor
explicitly (`RequireTasselliAssurance`, an action's `Assurance`), which no client
choice lowers, and sessions on its own client. Declare MultiFactor explicitly on
sensitive endpoints instead of relying on the step-up level that enrolled
factors imply.

### Read the signed message

Every begin route returns `message`, the unpadded base64url of the bytes to
sign. The message is ASCII, one `name:value` per line, every line ending with LF
(0x0A), nine lines in this order, with no spaces and no carriage return:

| Line | Value |
| --- | --- |
| 1 | `tasselli-device-key/1`, the domain separation string and version |
| 2 | `purpose:` then `enroll`, `step-up`, `action` or `login` |
| 3 | `client:` the owning native client id |
| 4 | `key:` the key id, or `-` for `enroll` |
| 5 | `binding:` 64 lowercase hex characters, a hash of the session binding that the client never sees |
| 6 | `challenge:` the challenge id, 43 base64url characters |
| 7 | `expires:` the expiry, UTC, `yyyy-MM-ddTHH:mm:ssZ` |
| 8 | `action:` the action name for `action`, else `-` |
| 9 | `confirmation:` the 22-character action challenge id for `action`, else `-` |

An `action` message, 310 bytes:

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

Before it signs, the app checks that line 1 is `tasselli-device-key/1`, line 2
is the purpose it asked for, line 3 is its own client id, line 4 is its own key
id (except for `enroll`) and, for `action`, line 8 is the action of the 403 it is
answering. It then signs the bytes exactly as decoded. It should not refuse on
`expires`, because device clocks drift: the server enforces expiry. An app that
signs only messages that pass these checks never turns its key into a signing
oracle for anything else.

The encodings are strict, so one key has one id and one signature has one
accepted byte form:

- **Algorithm.** ECDSA on P-256 with SHA-256 over the message bytes (ES256). The
  device hashes; do not hash first.
- **Signature.** ASN.1 DER, `SEQUENCE { INTEGER r, INTEGER s }`, 8 to 72 bytes,
  as unpadded base64url. iOS `SecKeyCreateSignature` with
  `.ecdsaSignatureMessageX962SHA256` and Android `Signature` with
  `SHA256withECDSA` both return it. A raw `r || s` pair is refused with 400
  `Authentication.InvalidProof`. Tasselli accepts both `s` and `n - s`.
- **Public key.** SubjectPublicKeyInfo DER, exactly 91 bytes, as unpadded
  base64url: the fixed 26-byte header
  `3059301306072a8648ce3d020106082a8648ce3d030107034200`, then `04`, `X` and `Y`.
  Android's `PublicKey.encoded` returns it. iOS returns the 65-byte point
  (`04 || X || Y`) from `SecKeyCopyExternalRepresentation`, so the app prepends the
  header. A compressed point, other parameters or another curve answer 400
  `Authentication.InvalidInput`.
- **Key id.** The unpadded base64url SHA-256 of those 91 bytes, 43 characters.
  Tasselli computes it at enrollment and returns it as `keyId`; the client never
  sends it then. It is also the factor id in `GET /auth/identity/factors`.

### Create the key and enroll it

Enroll from a signed-in session of a listed client, for example on the screen
where the person turns on biometric unlock. The sequence has four steps:

1. `POST /auth/identity/factors/device-keys/enrollment` with `{ "name": "iPhone" }`
   (1 to 80 characters, and optionally `replaces`, see
   [replace a key](/tasselli-dotnet/0.41.0/en/native-app#replace-a-key-and-recover)). The answer is
   `{ "challengeId", "message", "expiresAt" }`; the challenge lives 5 minutes by
   default (`EnrollmentLifetime`).
2. Create the key pair in hardware and check the message.
3. Sign the message with the new key. The biometric prompt appears once.
4. `POST /auth/identity/factors/device-keys/enrollment/complete` with
   `{ "challengeId", "publicKey", "signature", "attestation"? }`.

The completion answer is the usual enrollment answer plus `keyId`, and
`recoveryCodes` when codes were issued. When the enrollment raises the session, it
carries new tokens and a new binding that the app stores, exactly as for TOTP and
passkeys (see [onboard a new user](/tasselli-dotnet/0.41.0/en/native-app#onboard-a-new-user)).

**Authentication.** The begin needs a fresh authentication, within
`StepUpMaximumAge`. Once the account holds any factor it needs a MultiFactor proof
in `X-Tasselli-Step-Up` on the begin, as a passkey enrollment does. A subject with
no factor at all enrolls under a fresh Primary session when `DeviceKey` is in its
`AllowedFactors`. The routes need a session of a listed client: a browser session,
another client or an unknown route state answers 403
`Authentication.MethodUnavailable` before the body is read.

#### iOS

The key lives in the Secure Enclave and needs a biometric match for every
signature. `.biometryCurrentSet` invalidates the key when the enrolled fingerprints
or faces change, by design.

```swift
import Foundation
import LocalAuthentication
import Security

enum DeviceKeyError: Error {
    case missing
    case unexpectedMessage
    case system(String)
}

struct DeviceKey {
    // The SubjectPublicKeyInfo header of an uncompressed P-256 point.
    static let spkiHeader = Data(
        hex: "3059301306072a8648ce3d020106082a8648ce3d030107034200"
    )
    static let tag = Data("com.example.app.device-key".utf8)

    static func create() throws -> SecKey {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &error
        ) else { throw DeviceKeyError.system("\(error!.takeRetainedValue())") }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: access,
            ],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error)
        else { throw DeviceKeyError.system("\(error!.takeRetainedValue())") }
        return key
    }

    // The biometric prompt shows reason when the key signs.
    static func load(reason: String) throws -> SecKey {
        let context = LAContext()
        context.localizedReason = reason
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: context,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess
        else { throw DeviceKeyError.missing }
        return item as! SecKey
    }

    static func publicKey(of key: SecKey) throws -> String {
        guard let publicKey = SecKeyCopyPublicKey(key)
        else { throw DeviceKeyError.system("no public key") }
        var error: Unmanaged<CFError>?
        guard let point = SecKeyCopyExternalRepresentation(publicKey, &error) as Data?
        else { throw DeviceKeyError.system("\(error!.takeRetainedValue())") }
        return (spkiHeader + point).base64URL
    }

    // message is the "message" member of a begin answer.
    static func sign(_ message: String, with key: SecKey) throws -> String {
        let bytes = Data(base64URL: message)!
        var error: Unmanaged<CFError>?
        guard let der = SecKeyCreateSignature(
            key,
            .ecdsaSignatureMessageX962SHA256,
            bytes as CFData,
            &error
        ) as Data? else { throw DeviceKeyError.system("\(error!.takeRetainedValue())") }
        return der.base64URL
    }

    // Lines 1 to 4 and, for an action, line 8.
    static func check(
        _ message: String,
        purpose: String,
        client: String,
        keyId: String?,
        action: String? = nil
    ) throws {
        let lines = String(decoding: Data(base64URL: message)!, as: UTF8.self)
            .split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count == 10, // nine lines and the empty rest after the last LF
              lines[0] == "tasselli-device-key/1",
              lines[1] == "purpose:\(purpose)",
              lines[2] == "client:\(client)",
              lines[3] == "key:\(keyId ?? "-")",
              lines[7] == "action:\(action ?? "-")"
        else { throw DeviceKeyError.unexpectedMessage }
    }
}

extension Data {
    var base64URL: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    init?(base64URL text: String) {
        var value = text
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while value.count % 4 != 0 { value += "=" }
        self.init(base64Encoded: value)
    }

    init(hex: String) {
        self.init(
            stride(from: 0, to: hex.count, by: 2).map {
                let start = hex.index(hex.startIndex, offsetBy: $0)
                return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
            }
        )
    }
}
```

Enroll with it. `api.post` stands for your HTTP helper that sends the binding
header and returns `value` of the envelope:

```swift
func enrollDeviceKey(name: String, client: String) async throws -> String {
    let begin = try await api.post(
        "/auth/identity/factors/device-keys/enrollment", ["name": name]
    )
    let message = begin["message"] as! String
    try DeviceKey.check(message, purpose: "enroll", client: client, keyId: nil)

    let key = try DeviceKey.create()
    let done = try await api.post(
        "/auth/identity/factors/device-keys/enrollment/complete",
        [
            "challengeId": begin["challengeId"] as! String,
            "publicKey": try DeviceKey.publicKey(of: key),
            "signature": try DeviceKey.sign(message, with: key), // one biometric prompt
        ]
    )
    // Store the new tokens and binding when the answer carries them, and show
    // recoveryCodes once when it has them.
    return done["keyId"] as! String
}
```

Store the returned `keyId` next to the refresh token: the app names it in every
later call. If the enrollment fails after `create()`, delete the key with
`SecItemDelete` so a retry starts clean.

#### Android

The key lives in the Keystore, in StrongBox when the device has it, and every use
needs a strong biometric. `setInvalidatedByBiometricEnrollment(true)` invalidates
the key when a fingerprint or face is added.

```kotlin
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

object DeviceKey {
    private const val ALIAS = "com.example.app.device-key"
    private val base64Url = Base64.getUrlEncoder().withoutPadding()
    private val base64UrlDecoder = Base64.getUrlDecoder()

    fun create(): String {
        fun generate(strongBox: Boolean): java.security.PublicKey {
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .setIsStrongBoxBacked(strongBox)
                .build()
            val generator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore"
            )
            generator.initialize(spec)
            return generator.generateKeyPair().public
        }
        val publicKey = try {
            generate(strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
        // PublicKey.encoded is the SubjectPublicKeyInfo DER of 91 bytes.
        return base64Url.encodeToString(publicKey.encoded)
    }

    // Lines 1 to 4 and, for an action, line 8.
    fun check(message: String, purpose: String, client: String, keyId: String?, action: String? = null) {
        val lines = String(base64UrlDecoder.decode(message), Charsets.US_ASCII).split("\n")
        require(
            lines.size == 10 && // nine lines and the empty rest after the last LF
                lines[0] == "tasselli-device-key/1" &&
                lines[1] == "purpose:$purpose" &&
                lines[2] == "client:$client" &&
                lines[3] == "key:${keyId ?: "-"}" &&
                lines[7] == "action:${action ?: "-"}"
        ) { "Unexpected device key message" }
    }

    // One biometric prompt; the signature is DER, which is what Tasselli wants.
    suspend fun sign(activity: FragmentActivity, message: String, title: String): String {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = store.getKey(ALIAS, null) as PrivateKey
        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        val signed = suspendCancellableCoroutine<ByteArray> { continuation ->
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val bound = result.cryptoObject!!.signature!!
                            bound.update(base64UrlDecoder.decode(message))
                            continuation.resume(bound.sign())
                        } catch (error: Exception) {
                            continuation.resumeWithException(error)
                        }
                    }

                    override fun onAuthenticationError(code: Int, text: CharSequence) {
                        continuation.resumeWithException(IllegalStateException(text.toString()))
                    }
                }
            )
            prompt.authenticate(info, BiometricPrompt.CryptoObject(signature))
        }
        return base64Url.encodeToString(signed)
    }
}
```

Enroll with it. `api.post` is your HTTP helper that sends the binding header and
returns the `value` of the envelope as a map:

```kotlin
suspend fun enrollDeviceKey(activity: FragmentActivity, name: String, client: String): String {
    val begin = api.post("/auth/identity/factors/device-keys/enrollment", mapOf("name" to name))
    val message = begin["message"] as String
    DeviceKey.check(message, purpose = "enroll", client = client, keyId = null)

    val publicKey = DeviceKey.create()
    val done = api.post(
        "/auth/identity/factors/device-keys/enrollment/complete",
        mapOf(
            "challengeId" to begin["challengeId"],
            "publicKey" to publicKey,
            "signature" to DeviceKey.sign(activity, message, "Turn on biometric unlock"),
        )
    )
    // Store the new tokens and binding when the answer carries them, and show
    // recoveryCodes once when it has them.
    return done["keyId"] as String
}
```

Store the returned `keyId`. If the enrollment fails after `create()`, delete the
alias with `KeyStore.deleteEntry` so a retry starts clean. `AUTH_BIOMETRIC_STRONG`
with a timeout of 0 and a `CryptoObject` is what makes every signature need its own
prompt. `setUserAuthenticationParameters` needs API 30; before it, use
`setUserAuthenticationValidityDurationSeconds(-1)`. After the person changes their
biometrics, `initSign` throws `KeyPermanentlyInvalidatedException` (on iOS the load
or the signature fails): treat it as a lost key and enroll a new one.

### Sign to step up or confirm an action

Two calls give a proof, with or without an action:

1. `POST /auth/identity/step-up/device-key` with `{ "keyId", "actionChallengeId"? }`
   answers `{ "challengeId", "message", "expiresAt" }`. The challenge lives
   `VerificationLifetime`, 3 minutes by default. It needs a session of the owning
   client and a `keyId` of that client; any other id answers 403
   `Authentication.MethodUnavailable`.
2. Check the message, sign it (the biometric prompt shows the action and the
   resource from the 403 challenge), then
   `POST /auth/identity/step-up/device-key/complete` with
   `{ "challengeId", "signature" }`. The answer is
   `{ "proof", "assurance": "multiFactor", "expiresAt" }`, like the other
   step-up completions.

**Step up without an action.** Leave `actionChallengeId` out. Send the proof in
`X-Tasselli-Step-Up` on the request that needs MultiFactor.

**Confirm an action.** The 403 challenge of
[confirm an action](/tasselli-dotnet/0.41.0/en/native-app#confirm-an-action) lists `deviceKey` in
`methods` when the session's client owns a key. Send the challenge's
`challengeId` as `actionChallengeId`, check that line 8 of the message is the
challenge's `action`, sign, and send the proof to
`POST /action-confirmations/verify` in `X-Tasselli-Step-Up`:

```swift
func proveAction(challenge: [String: Any], keyId: String, client: String) async throws -> String {
    let actionId = challenge["challengeId"] as! String
    let action = challenge["action"] as! String
    let begin = try await api.post(
        "/auth/identity/step-up/device-key",
        ["keyId": keyId, "actionChallengeId": actionId]
    )
    let message = begin["message"] as! String
    try DeviceKey.check(message, purpose: "action", client: client, keyId: keyId, action: action)
    let key = try DeviceKey.load(reason: "Confirm \(action)")
    let done = try await api.post(
        "/auth/identity/step-up/device-key/complete",
        [
            "challengeId": begin["challengeId"] as! String,
            "signature": try DeviceKey.sign(message, with: key),
        ]
    )
    return done["proof"] as! String
}
```

```kotlin
suspend fun proveAction(
    activity: FragmentActivity, challenge: Map<String, Any?>, keyId: String, client: String
): String {
    val actionId = challenge["challengeId"] as String
    val action = challenge["action"] as String
    val begin = api.post(
        "/auth/identity/step-up/device-key",
        mapOf("keyId" to keyId, "actionChallengeId" to actionId)
    )
    val message = begin["message"] as String
    DeviceKey.check(message, purpose = "action", client = client, keyId = keyId, action = action)
    val done = api.post(
        "/auth/identity/step-up/device-key/complete",
        mapOf(
            "challengeId" to begin["challengeId"],
            "signature" to DeviceKey.sign(activity, message, "Confirm $action"),
        )
    )
    return done["proof"] as String
}
```

An action proof is bound to its challenge: `POST /action-confirmations/verify`
accepts it only for that `challengeId`, and every other redemption (the
assurance wrapper, `/elevate` with the EF store, an enrollment carry, tenant MFA)
answers 400 `Authentication.InvalidProof` without spending it. The reverse holds too: the
verification refuses a device key proof that was not signed for its challenge, so
a signature for one action cannot be spent on another. The message names the
action and its challenge, not the resource or the payload, which stay bound by
the digests of the action challenge. An elevation window opened with an unbound
device key proof still satisfies an action whose policy sets `AllowElevation`,
like any window. A host that wants a fresh gesture for every action leaves
`AllowElevation` off.

A begin with an `actionChallengeId` that is unknown, belongs to another subject or
session, is expired, or was already verified answers 409
`Authentication.ActionChallengeExpired`; with action confirmation not registered it
answers 400 `Authentication.InvalidInput`.

A signature that fails, or a message that is not the one issued, answers 400
`Authentication.InvalidProof` and spends one of the challenge's attempts
(`MaximumAttempts`). A challenge that is used, expired, or begun for another
session, client or purpose answers the same code.

### Sign in on this device

This is off unless `AllowLoginSecondFactor` is on, except where a key is
required (below). Add the key id to the password login:

```http
POST /auth/identity/login/native/password
X-Session-Binding: <binding>
Content-Type: application/json

{ "login": "carol@example.com", "password": "...", "requestId": "<requestId>", "deviceKey": "<keyId>" }
```

Tasselli reads `deviceKey` only after the password verified, and only looks it up
among the keys of this login's client. If the subject holds it, the answer is
`secondFactorRequired` with `deviceKey` first in `methods` (and the subject's
other factors after it), even for a subject with no other factor. If the key is
unknown, belongs to another client, or the member is absent, it is ignored and
the login goes on exactly as without it, so the member cannot be used to probe
for keys.

Continue as for the other second factors:

| Step | Call | Body |
| --- | --- | --- |
| Begin | `POST /auth/identity/login/native/second-factor/device-key` | `{continuation, keyId}`; answers `{challengeId, message, expiresAt}` |
| Complete | `POST .../second-factor/device-key/complete` | `{continuation, challengeId, signature, requestId, loginInformation?}`; answers the login answer |

The message purpose is `login` and its binding line is that of the continuation.
The routes exist on the native profile only. The attempt limits of the other
second factors apply (`SecondFactorPairLimit`, `SecondFactorSubjectLimits`), and
the access policy is evaluated at the factor step as for TOTP. The session gets
MultiFactor and `SessionAuthentication.Method` is `DeviceKey`. A device key never
offers or issues a remembered factor: `rememberFactor` on the completion answers
400 `Authentication.InvalidInput`.

With `AllowLoginSecondFactor` alone, a key upgrades a login and never makes one
stricter. A device that does not hold or name the key signs in as before: Primary
for a subject with no other factor, which a stolen password already allowed.

**When the key is required.** If MFA is required for the subject (global or role
rule at login, a tenant rule at tenant entry, or an access rule with
`RequireMultiFactor`) and `AllowedFactors` counts device keys, the key may be the
subject's only allowed factor. Then, on the owning client, the login answers
`secondFactorRequired` with `deviceKey` (and `recovery` when the host allows
recovery sessions) whether or not the body names a key, and whatever
`AllowLoginSecondFactor` says. The device must sign, or use a recovery code. A
second device of the same client without a key needs a recovery code or another
factor. A remembered TOTP or passkey grant never replaces the key: a grant counts
only when its kind is among the subject's `AllowedFactors`, and otherwise the
login is audited as `Authentication.RememberedFactorRejected` with the reason
`policy`.

A subject who is blocked and whose only factor is a key of this client is told
that it is blocked only after the key signs, like any subject with a factor. On
another client the key does not count, so the subject is told at once. So it is
on a browser, unless the browser login offers the subject
[an approval](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app).

### Let another client say where the key is

Under required MFA, a subject whose only allowed factor is a device key, on a
client that does not own it, has no factor it can give there and cannot enroll one
(management needs MultiFactor, which that client cannot reach). It gets what an
account without a factor gets today, a SetupRequired restricted session or 403
`Authentication.MfaSetupRequired`, with one extra member, `factorElsewhere: true`:

- on the `error` of an envelope, from login, step-up, the action filter, tenant
  entry and impersonation start;
- in the flat body of the session `/login` route, next to `code` and `traceId`;
- on `/state` as `mfa.factorElsewhere`, written only when true, next to
  `setupRequired`.

The member is written only for this case, and it names no client, device or key.
On a browser, a subject whose policy allows
[the approval](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app) does not
get the member: the factor is usable there. The member is a boolean about the caller's own account. Read it to say "finish this in the
app" instead of offering an enrollment that cannot succeed. The action filter's
`MfaSetupRequired` answer carries it also when MFA is not required: a key counts for
management on every client, so enrolling a second factor elsewhere is a dead end
there too.

### Replace a key and recover

The key is invalidated on purpose when the person changes their biometrics. The
app then asks for another factor, or a recovery code, and enrolls a new key.

- **Same device, another factor.** Step up with a TOTP or a passkey, or a recovery
  code of a recovery session, then enroll. Send `replaces` (the old key id, of the
  same client) in the begin to remove the old key in the same commit as the new
  one is added. An unknown id or another client's key answers 400
  `Authentication.InvalidInput`.
- **Recovery codes.** Under required MFA, the first key that becomes a subject's only
  allowed factor issues recovery codes in the same completion, when the account has
  none (`recoveryCodes` in the answer, shown once), with the audit rows
  `Authentication.RecoveryRegenerated` and the security event
  `RecoveryCodesRegenerated`. An account that already has codes keeps them. When
  recovery sessions or factor replacement are off, that first enrollment answers 409
  `Authentication.RecoveryUnavailable` and writes nothing, and a host that sets
  those options impossible at run time gets the same answer.
- **Recovery sessions.** A recovery-code session enrolls the replacement key as it
  would a TOTP, audited as `Authentication.RecoveryDeviceKeyEnrolled`. When the
  begin names `replaces`, the commit also ends every other session of the subject,
  as the other recovery replacements do (see
  [replace a lost factor](/tasselli-dotnet/0.41.0/en/strong-authentication#replace-a-lost-factor-from-a-recovery-session)).
  Under an RFC 0002 `RequireMultiFactor` rule, a session at Recovery assurance is
  revoked at the next refresh, as for TOTP subjects: enroll the replacement key
  from it before then and sign in again with it.
- **Staff reset.** `FactorResetScope.DeviceKeys` is 8 and `All` is 15, so a trusted
  factor reset removes keys with the other factors.
- **A lost phone.** Someone who holds an unlocked phone with the person's
  biometrics enrolled can sign. The dedicated audit code and `lastUsedAt` show each
  use. Revoke the key from another factor with `DELETE /auth/identity/factors/{keyId}`.

`/revoke-all` touches no factor, so it keeps the keys.

### Add attestation (optional)

Attestation is off by default (`Attestation = None`): an `attestation` member then
answers 400 `Authentication.InvalidInput`, so a client cannot believe it was
checked. Without it the server cannot tell a Secure Enclave key from a software key
in a modified client, and the key is a possession factor of the same strength as
TOTP.

Register a verifier and choose a mode:

```csharp
builder.Services.AddSingleton<IDeviceKeyAttestationVerifier, MyVerifier>();
builder.Services.AddTasselliDeviceKeys(options =>
{
    options.Clients = ["ios", "android"];
    options.Attestation = DeviceKeyAttestationMode.Optional; // or Required
});
```

- `Optional`: evidence is verified when present; no evidence enrolls the key with no
  verdict.
- `Required`: no evidence answers 400 `Authentication.AttestationRejected`.
- In both modes a rejected verdict answers the same code, spends an attempt and is
  audited as `Authentication.DeviceKeyAttestationRejected`; a verifier that throws,
  fails, runs over 10 seconds or returns an invalid verdict answers 503
  `Authentication.AttestationUnavailable`, is audited as
  `Authentication.DeviceKeyAttestationUnavailable` once per failed request and
  enrolls nothing: the check fails closed.

The app sends `attestation: { "format", "data" }` on the completion, with `format`
1 to 32 characters of `[a-z0-9-]` and `data` as unpadded base64url of at most
`MaximumAttestationBytes`. Tasselli parses none of it: your verifier receives the
subject, client, platform, public key, enroll message, format and evidence bytes,
and returns accepted or not with a verdict of 1 to 64 characters of `[a-z0-9.-]`.
The evidence must commit to the enroll message, and your verifier must also check that
it is about `PublicKey`: the message does not contain the key. How differs by platform,
as shown below. The verdict is stored on
the key and shown as `attestation` in `GET /factors`.

On Android, ask for attestation when you generate the key, after the begin so the
challenge is the hash of the message:

```kotlin
val challenge = java.security.MessageDigest.getInstance("SHA-256")
    .digest(Base64.getUrlDecoder().decode(message))
// Add .setAttestationChallenge(challenge) to the KeyGenParameterSpec.Builder of create(),
// then read the chain after generation:
val chain = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    .getCertificateChain("com.example.app.device-key")
// Send the certificates in an encoding your verifier reads, with format "android-key".
```

Your verifier checks the challenge against the SHA-256 of `Message`, and compares the
public key of the first certificate with `PublicKey`, byte for byte. Without that
comparison the chain can describe another key than the one being enrolled.

Key Attestation describes the enrolled key itself: hardware or StrongBox backed, user
authentication required, and the app's package and signing certificate.

On iOS, App Attest attests a separate App Attest key, not a Secure Enclave key of the
app's own choosing. So the app signs the message together with the public key it
enrolls, and the verifier computes the same hash from `Message` and `PublicKey`. Two
formats exist: `apple-app-attest`, the one-time attestation of a new App Attest key over
that hash, and `apple-app-assert`, an assertion over it by an App Attest key your
verifier already holds:

```swift
import CryptoKit
import DeviceCheck

// publicKey: the 91 bytes the completion sends as "publicKey".
func attest(message: String, publicKey: Data) async throws -> [String: String] {
    let service = DCAppAttestService.shared
    let attestKey = try await service.generateKey()
    let hash = Data(SHA256.hash(data: Data(base64URL: message)! + publicKey))
    let object = try await service.attestKey(attestKey, clientDataHash: hash)
    return ["format": "apple-app-attest", "data": object.base64URL]
}
```

Either proves that a genuine app instance on a genuine device sent the enrollment of
this key, not how the device key was created. Tasselli does not read the evidence, so the
hash is an agreement between your app and your verifier. If apps in use hash the message
alone, let the verifier accept both for a while, with a different verdict for each. Play Integrity gives a verdict on the app and
the device, not on the key.

### Handle device key errors

| Situation | Code | Status |
| --- | --- | --- |
| Feature off, browser session, unlisted client, unknown key, `DeviceKey` missing from `AllowedFactors` at bootstrap | `Authentication.MethodUnavailable` | 403 |
| Malformed body, key or encoding, bad `replaces`, an `attestation` with `Attestation = None` | `Authentication.InvalidInput` | 400 |
| Bad, expired, foreign or used challenge, bad signature, unbound proof sent to a verification, bound proof sent elsewhere | `Authentication.InvalidProof` | 400 |
| Too many keys, same key already enrolled | `Authentication.FactorLimit`, `Authentication.FactorAlreadyExists` | 409 |
| Stale or weak session at enrollment | `Authentication.ReauthenticationRequired`, `Authentication.StepUpRequired` | 401 |
| Enrollment limit | `Authentication.AttemptsExceeded` | 429 |
| First key under required MFA with recovery sessions or replacement off | `Authentication.RecoveryUnavailable` | 409 |
| Action challenge unknown, foreign, expired or already verified at step-up begin | `Authentication.ActionChallengeExpired` | 409 |
| Attestation missing under `Required`, or rejected | `Authentication.AttestationRejected` | 400 |
| Attestation verifier failed or timed out | `Authentication.AttestationUnavailable` | 503 |

The bodies are at most 4 KB, or 4 KB plus the base64url length of
`MaximumAttestationBytes` on the enrollment completion. All four routes carry the
conventions of their passkey neighbours: the session scheme, the binding header,
`Cache-Control: no-store`, impersonation refused, and restricted sessions admitted
by the same kinds (`RepairKinds` for enrollment, `SetupKinds` for step-up).

### Read what the server records

Each use is visible without a key id in the logs or metrics:

- The audit rows are `Authentication.DeviceKeyEnrolled` (or
  `Authentication.RecoveryDeviceKeyEnrolled` in a Recovery replacement),
  `Authentication.DeviceKeyVerified` for a step-up, an action confirmation or a
  login, `Authentication.DeviceKeyAttestationRejected`,
  `Authentication.DeviceKeyAttestationUnavailable`, `Authentication.FactorRemoved`
  and `Authentication.FactorRenamed`. A failed signature is
  `Authentication.VerificationRejected`.
- The signals are `tasselli.device-key.signature`, `tasselli.device-key.foreign`,
  `tasselli.device-key.attestation` and `tasselli.device-key.attestation-unavailable`,
  and the counters are
  `tasselli.device_key.enrollments` and `tasselli.device_key.verifications`. The
  [intrusion detection](/tasselli-dotnet/0.41.0/en/intrusion-detection#device-key-signals) and
  [observability](/tasselli-dotnet/0.41.0/en/observability#device-key-counters) guides list them.
- `GET /auth/identity/factors` lists a key as `method: "deviceKey"` with its
  `id`, `name`, `createdAt`, `lastUsedAt`, and the extra members `clientId` and
  `attestation` (the verdict, null when none). `PATCH` and `DELETE
  /auth/identity/factors/{id}` accept a key id under their existing rules.

### Know the limits of a device key

- A device key is not a passkey: no sign-in with it alone, and no PhishingResistant
  level.
- It counts only on its owning client for step-up, actions, login and compliance,
  and on a browser only through
  [an approval](/tasselli-dotnet/0.41.0/en/native-app#approve-a-browser-request-from-the-app) the host
  registers and the subject's policy allows. A key of a client that the option no
  longer lists counts nowhere.
- A browser session never sees `deviceKey` in a challenge, a login answer or
  `stepUp.methods`.
- Without attestation, the server cannot see the key's hardware or biometric
  settings.
- The Kit does not serve device keys. Its security panel lists a key by its name,
  for example "iPhone", and does not read `mfa.factorElsewhere` yet.

## Approve a browser request from the app

Defined in RFC 0011. A person whose factor is a device key can finish a browser
sign-in, step-up, action confirmation or account change from the app that holds
the key. The browser shows a QR code and a two-digit number; the app scans the
code, takes the number and signs a message with the same key. The approval is
MultiFactor, never PhishingResistant, and it can be relayed in real time: do not
describe it to people as phishing resistant. The host side is in
[approve a browser request with a device key](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key)
and the browser routes are in
[the identity routes](/tasselli-dotnet/0.41.0/en/identity-http#device-key-approval-routes).

### Read the link

The QR code and the "Open in the app" link of the browser carry one string,
`DeviceKeyApprovalOptions.Link`, then `#`, then the approval id:

```text
https://app.example.com/approve#Q2hhbGxlbmdlLWlkLWV4YW1wbGUtMDEyMzQ1Njc4OTA
```

- Accept a scanned or received link only when it starts with the exact `Link`
  the app was built for followed by `#`, and the rest is 43 base64url
  characters. A check of `Link` alone would also accept another path that
  begins with it.
- Show nothing from the link, and never contact a host because a code names it.
  What the app displays comes from the open call, sent to the host the person is
  signed in to.
- For a tap on the same device to open the app, associate the path of `Link`
  with the app through Universal Links and Android App Links. The files of
  `MapTasselliAppAssociations` carry no such entry (see
  [serve the app associations](/tasselli-dotnet/0.41.0/en/native-app#serve-the-app-associations)), so
  your host serves it. The fragment never reaches a server, so the page at
  `Link` only has to say that the code is for the app.

### Answer it

These calls need a session of a client in `DeviceKeyOptions.Clients` and the
binding header. A restricted session and an impersonation session are refused.
The session's own assurance does not matter: the signature is the factor.

| Call | Body | Answer |
| --- | --- | --- |
| `POST /auth/identity/device-key-approvals/pending` | `{}` | `{requests: [{approvalId, purpose, requestedAt, expiresAt}]}`; see [find a request without a scan](/tasselli-dotnet/0.41.0/en/native-app#find-a-request-without-a-scan) |
| `POST /auth/identity/device-key-approvals/open` | `{approvalId}` | `{approvalId, purpose, origin, action, requestedAt, expiresAt, location}` |
| `POST /auth/identity/device-key-approvals/begin` | `{approvalId, keyId, number}` | `{message, expiresAt}` |
| `POST /auth/identity/device-key-approvals/complete` | `{approvalId, signature}` | 204 |
| `POST /auth/identity/device-key-approvals/refuse` | `{approvalId, reason}` | 204; `reason` is `notMe` or `cancelled` |

1. **Open.** The first session that opens a code is the only one that can answer
   it, and it can open it again. Show `origin`, `requestedAt` and what `purpose`
   names. `action` is the RFC 0001 action name for `action`, such as
   `project.delete`, and null otherwise; the answer names no resource.
   `location` is where the browser seems to be, or null; see
   [show the location](/tasselli-dotnet/0.41.0/en/native-app#show-the-location).

   | `purpose` | What the app asks |
   | --- | --- |
   | `sign-in` | Sign in to `origin` |
   | `step-up` | Confirm it is you on `origin` |
   | `action` | Approve `action` on `origin` |
   | `account-change` | Change the password or the sign-in methods of the account on `origin`, in a style distinct from a sign-in |

2. **Take the number** the browser shows, in a text field. The server never
   sends it to the app. It is exactly two digits: anything else answers 400
   `Authentication.InvalidInput` and costs no attempt. A wrong number answers 400
   `Authentication.ApprovalMismatch`; ask again. The last wrong one
   (`MaximumNumberAttempts`, 3 by default) answers 409
   `Authentication.ApprovalRefused` and ends the approval.
3. **Check the message**, then sign it behind the biometric prompt, naming the
   purpose and the origin in the prompt, and call complete.
4. **"This wasn't me"** is a button of its own on the same screen, not a menu
   item. It calls refuse with `notMe`, which works before or after the number.
   "Cancel" calls it with `cancelled`.

The browser writes the request as `purpose: "accountChange"`; the message, the
list and the open answer name it `account-change`.

### Find a request without a scan

`pending` lists the requests of the person that this session could open now, the
newest first and at most 3. It works on every host with approvals, also without a
push. It opens and changes nothing, and never answers the number, the origin, the
action or the location.

- Call it each time the app comes to the front, and every 5 seconds while the list is
  on screen. An empty list is `{"requests": []}`.
- Call `open` only when the person taps a request: the first session that opens it is
  the only one that can answer it. Never open one by yourself, even when it is alone.
  A tap on the notification counts as that tap when exactly one request waits; with
  more than one, show the list.
- A request that ended between the two calls answers 400 `Authentication.InvalidProof`:
  say that it has ended.
- Ask for the number as after a scan. It is what stops a person from approving a
  request that somebody else began, so tell them to type only a number that they see
  on their own screen.

### Wake the phone

On a host with [the push](/tasselli-dotnet/0.41.0/en/strong-authentication#wake-the-app-for-an-approval) the
app gives the host a handle, and a request then wakes the phone:

| Call | Body | Answer |
| --- | --- | --- |
| `POST /auth/identity/device-key-approvals/push` | `{keyId, handle}` | 204; `handle: null` stops the wake-ups |

- `handle` is 43 base64url characters that mean this phone to the relay, or to the
  service your product uses in its place. It is a secret, and never the token of Apple or
  Google. Make one for each account.
- `keyId` is a key of this client. Send the handle after the enrollment, again when it
  changes, and `null` when the person turns the notifications off. The same handle
  again changes nothing. A handle that is not valid any more is removed by the host, so
  send it again at each start of the app.
- The handle belongs to the session that sent it. A refresh keeps it. A sign-out, a
  revocation, from another device too, and the end of the session's lifetime stop the
  wake-ups, so send it again after each sign-in, also when it is the same.
- 400 `Authentication.InvalidInput` is a handle of another form, 403
  `Authentication.MethodUnavailable` a key of another client, or a host whose own
  `IStrongAuthenticationAuthority` gives no `AuthenticationActor.SessionId`. A host without the push
  has no such route: 404.
- The wake-up says nothing about the request. Show a fixed text, such as "A request is
  waiting", and call `pending` when the person opens it.
- It can arrive late or never. The QR code always works, so keep the scan in the app.

### Show the location

`location` is null unless the host
[registers a source](/tasselli-dotnet/0.41.0/en/strong-authentication#approve-a-browser-request-with-a-device-key),
and also when the lookup found nothing or failed:

```json
{
  "country": "IT",
  "region": "Lombardy",
  "city": "Milan",
  "radiusKilometers": 50,
  "latitude": 45.5,
  "longitude": 9.2
}
```

- Every field except `country` and `radiusKilometers` can be null. `latitude` and
  `longitude` come together or not at all.
- Write "Approximate location: near Milan, Lombardy, Italy (within 50 km)" with the
  parts that are there, and "Location unavailable" for null. Never block the approval on
  it, and never tell the person that a request is safe because the place looks right:
  it is wrong often enough.
- On a map, draw a circle of `radiusKilometers` around the center. It is an area, never
  a pin: the center is rounded to about 11 km and is nobody's position. Without
  coordinates show the words alone, and do not look up the city to place it.
- A map provider sees the coordinates the app asks it to draw, together with the
  address of the phone. Name it in your privacy notice, or show the words alone.
- Do not store the location or send it to analytics. It is not in the message the key
  signs.

### Check the approval message

`message` is unpadded base64url. The bytes are ASCII, one `name:value` per line,
every line ending with LF, twelve lines in this order:

| Line | Value | The app checks |
| --- | --- | --- |
| 1 | `tasselli-device-key-approval/1` | Exact |
| 2 | `purpose:` `sign-in`, `step-up`, `action` or `account-change` | The purpose of the open answer |
| 3 | `client:` the app's native client id | Its own |
| 4 | `key:` the key id | Its own |
| 5 | `binding:` a hash of the app's session binding, as in [the device key message](/tasselli-dotnet/0.41.0/en/native-app#read-the-signed-message) | Present |
| 6 | `approval:` the approval id | The id in the link |
| 7 | `expires:` the expiry, UTC | Present; the server enforces it |
| 8 | `requester:` a hash of the browser's binding, which the app cannot compute | Present |
| 9 | `origin:` `DeviceKeyApprovalOptions.Origin` | The origin it showed |
| 10 | `number:` the two digits | What the person typed |
| 11 | `action:` the action name, or `-` | The action it showed, or `-` |
| 12 | `confirmation:` the action challenge id for `action`, else `-` | `-` unless the purpose is `action` |

Refuse to sign anything that fails a check, and sign the decoded bytes exactly.
The first line differs from the `tasselli-device-key/1` of the other device key
messages, so one is never accepted as the other. The signature has the encoding
of [the device key message](/tasselli-dotnet/0.41.0/en/native-app#read-the-signed-message).

### Approve in Swift

`DeviceKey` and `api.post` are those of
[create the key and enroll it](/tasselli-dotnet/0.41.0/en/native-app#create-the-key-and-enroll-it), and
`ApiError` or `ApiException` stands for what your helper throws, with the `code`
of the envelope. `approvalLink` is the `Link` the app was built for. `askChoice`
shows the details, the number field, "This wasn't me" and "Cancel", and returns
what the person did. A wrong number keeps the same approval, so the sample asks
again until the server refuses it.

```swift
func approvalId(from scanned: String) -> String? {
    let prefix = approvalLink + "#"
    guard scanned.hasPrefix(prefix) else { return nil }
    let id = String(scanned.dropFirst(prefix.count))
    let valid = id.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression)
    return valid == nil ? nil : id
}

extension DeviceKey {
    static func checkApproval(
        _ message: String, purpose: String, client: String, keyId: String,
        approvalId: String, origin: String, number: String, action: String?
    ) throws {
        let lines = String(decoding: Data(base64URL: message)!, as: UTF8.self)
            .split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count == 13, // twelve lines and the empty rest after the last LF
              lines[0] == "tasselli-device-key-approval/1",
              lines[1] == "purpose:\(purpose)",
              lines[2] == "client:\(client)",
              lines[3] == "key:\(keyId)",
              lines[4].hasPrefix("binding:"),
              lines[5] == "approval:\(approvalId)",
              lines[6].hasPrefix("expires:"),
              lines[7].hasPrefix("requester:"),
              lines[8] == "origin:\(origin)",
              lines[9] == "number:\(number)",
              lines[10] == "action:\(action ?? "-")",
              lines[11].hasPrefix("confirmation:"),
              (purpose == "action") == (lines[11] != "confirmation:-"),
              lines[12].isEmpty
        else { throw DeviceKeyError.unexpectedMessage }
    }
}

// What the person did on the screen that shows the request.
enum Choice {
    case number(String)
    case refuse(String) // "notMe" or "cancelled"
}

func approve(scanned: String, keyId: String, client: String) async throws {
    guard let id = approvalId(from: scanned) else { return }
    let open = try await api.post("/auth/identity/device-key-approvals/open", ["approvalId": id])
    let purpose = open["purpose"] as! String
    let origin = open["origin"] as! String
    let action = open["action"] as? String

    var number = ""
    var message: String?
    while message == nil {
        switch await askChoice(open) {
        case .number(let typed): number = typed
        case .refuse(let reason):
            try await refuse(approvalId: id, reason: reason)
            return
        }
        do {
            let begin = try await api.post(
                "/auth/identity/device-key-approvals/begin",
                ["approvalId": id, "keyId": keyId, "number": number]
            )
            message = begin["message"] as? String
        } catch let error as ApiError where error.code == "Authentication.ApprovalMismatch" {
            // Ask again: the same approval, with one attempt less.
        }
    }
    try DeviceKey.checkApproval(
        message!, purpose: purpose, client: client, keyId: keyId,
        approvalId: id, origin: origin, number: number, action: action
    )
    let key = try DeviceKey.load(reason: "Approve \(action ?? purpose) on \(origin)")
    _ = try await api.post(
        "/auth/identity/device-key-approvals/complete",
        ["approvalId": id, "signature": try DeviceKey.sign(message!, with: key)]
    )
}

// reason is "notMe" or "cancelled".
func refuse(approvalId: String, reason: String) async throws {
    _ = try await api.post(
        "/auth/identity/device-key-approvals/refuse",
        ["approvalId": approvalId, "reason": reason]
    )
}
```

### Approve in Kotlin

```kotlin
fun approvalId(scanned: String): String? {
    val prefix = "$APPROVAL_LINK#"
    if (!scanned.startsWith(prefix)) return null
    return scanned.removePrefix(prefix).takeIf { Regex("[A-Za-z0-9_-]{43}").matches(it) }
}

fun checkApproval(
    message: String, purpose: String, client: String, keyId: String,
    approvalId: String, origin: String, number: String, action: String?
) {
    val lines = String(Base64.getUrlDecoder().decode(message), Charsets.US_ASCII).split("\n")
    require(
        lines.size == 13 && // twelve lines and the empty rest after the last LF
            lines[0] == "tasselli-device-key-approval/1" &&
            lines[1] == "purpose:$purpose" &&
            lines[2] == "client:$client" &&
            lines[3] == "key:$keyId" &&
            lines[4].startsWith("binding:") &&
            lines[5] == "approval:$approvalId" &&
            lines[6].startsWith("expires:") &&
            lines[7].startsWith("requester:") &&
            lines[8] == "origin:$origin" &&
            lines[9] == "number:$number" &&
            lines[10] == "action:${action ?: "-"}" &&
            lines[11].startsWith("confirmation:") &&
            (purpose == "action") == (lines[11] != "confirmation:-") &&
            lines[12].isEmpty()
    ) { "Unexpected device key approval message" }
}

// What the person did on the screen that shows the request.
sealed interface Choice
data class Typed(val number: String) : Choice
data class Refuse(val reason: String) : Choice // "notMe" or "cancelled"

suspend fun approve(activity: FragmentActivity, scanned: String, keyId: String, client: String) {
    val id = approvalId(scanned) ?: return
    val open = api.post("/auth/identity/device-key-approvals/open", mapOf("approvalId" to id))
    val purpose = open["purpose"] as String
    val origin = open["origin"] as String
    val action = open["action"] as String?

    var number = ""
    var message: String? = null
    while (message == null) {
        when (val choice = askChoice(open)) {
            is Refuse -> return refuse(id, choice.reason)
            is Typed -> number = choice.number
        }
        try {
            val begin = api.post(
                "/auth/identity/device-key-approvals/begin",
                mapOf("approvalId" to id, "keyId" to keyId, "number" to number)
            )
            message = begin["message"] as String
        } catch (error: ApiException) {
            if (error.code != "Authentication.ApprovalMismatch") throw error
            // Ask again: the same approval, with one attempt less.
        }
    }
    checkApproval(message, purpose, client, keyId, id, origin, number, action)
    api.post(
        "/auth/identity/device-key-approvals/complete",
        mapOf(
            "approvalId" to id,
            "signature" to DeviceKey.sign(activity, message, "Approve ${action ?: purpose} on $origin"),
        )
    )
}

// reason is "notMe" or "cancelled".
suspend fun refuse(approvalId: String, reason: String) {
    api.post(
        "/auth/identity/device-key-approvals/refuse",
        mapOf("approvalId" to approvalId, "reason" to reason)
    )
}
```

### Handle approval errors

| Situation | Code | Status |
| --- | --- | --- |
| Browser session, unlisted client, no key of this client at open, a `keyId` that is not of this client | `Authentication.MethodUnavailable` | 403 |
| Restricted session | `Authentication.SessionRestricted` | 403 |
| Unknown id, another account's, expired, replaced, refused or already approved, opened by another session, bad signature, no signature attempt left | `Authentication.InvalidProof` | 400 |
| Malformed body, a number that is not two digits, another `reason` | `Authentication.InvalidInput` | 400 |
| Wrong number, attempts left | `Authentication.ApprovalMismatch` | 400 |
| Last wrong number | `Authentication.ApprovalRefused` | 409 |

The bodies are at most 4 KB and unknown members are rejected. If the answer to
complete is lost, sending it again answers `Authentication.InvalidProof` although
the approval succeeded: tell the person to look at the browser, not that the
request was refused. A signature that does not verify spends one of
`MaximumAttempts`; the last one ends the approval, and the browser is told that it
was refused. A host without the registration does not map these routes.

## Conditional access and native sessions

Zone rules read the client address, and
[the address source](/tasselli-dotnet/0.41.0/en/conditional-access#say-where-the-client-address-comes-from)
decides what a native request has:

- Under `SocketPeer`, a native app that reaches the API directly has its socket
  address, and zones work as for a browser. Behind a load balancer without a BFF
  the address is the load balancer's.
- Under `BffAuthenticated`, the address is what a BFF proved with the shared
  secret, from a socket peer in `BffPeers`. A native app that calls the API
  directly sends no such proof, so its request has **no address**.

A request with no address is outside every zone. This means:

- A zone-bound remembered factor is never offered to it, never issued and never
  honored.
- `ZoneStepUp` does not lengthen a step-up for it.
- A rule on `OutsideAll` or `OutsideZone` matches it, and a rule on `InsideAny`
  or `InsideZone` never does. A tenant that admits only its own zone refuses it
  (reason `unknownAddress`).
- A host rule such as `RequireMultiFactor` for `ZoneCondition.OutsideAll` at
  `Login` and `Refresh` matches every such request. A session below MultiFactor
  then ends at refresh with 401 `Authentication.MfaLoginRequired`.
- With `EvaluateEveryRequest` the host rules of `Refresh` apply to every request of
  the app: 403 `Authentication.AccessDenied` refuses the request and leaves the
  session as it is. Keep the tokens, do not refresh because of it, and try again when
  the network changes (see
  [check every request](/tasselli-dotnet/0.41.0/en/conditional-access#check-every-request)).

A grant with `AnyNetwork` works without an address. A trusted proxy that you list
in `BffPeers` and that sends `X-Bff-Client-IP` and `X-Bff-Secret` gives native
requests an address as well. Without one, rely on `AnyNetwork` grants and write
rules that do not depend on a zone.

With `RememberedFactor`, a native client:

- sends `X-Tasselli-Remembered-Factor: <token>` on the password sign-in (and on
  `/state`, `revoke-others` and `DELETE /remembered-factors`);
- asks for a grant with `rememberFactor: true` on the TOTP or passkey
  second-factor call, when `rememberFactorOffered` is true;
- stores `rememberedFactor.token` next to the refresh token, because the secret
  is shown once.

The session that a grant admits is clamped to the grant: it ends at the grant's
expiry (`Lifetime`, 1 hour to 30 days, never slides) even when the refresh window
is longer. A refresh ends it with `Authentication.MfaLoginRequired` when the
grant was revoked, expired or voided by a password or factor change. The header
is a secret: redact it in logs.

## Onboard a new user

Tasselli has no registration route and no way to create an account from a
passkey. Your product creates the account and the first credential. The first
native session then comes from one of:

| First sign-in | Notes |
| --- | --- |
| Password | The product sets it with `PasswordCredentialService.SetPasswordAsync`. Works on the routes in this guide |
| Email link | `POST /auth/identity/login/native/email-link` and `.../complete` exist when an `IEmailLinkLoginMailer` is registered. The generated association files include neither `applinks` nor `handle_all_urls`, so the emailed link opens the browser, not the app. Your host must serve those entries and the app must read the token from the link |
| OIDC | See [native OIDC exchange](/tasselli-dotnet/0.41.0/en/oidc-login#native-token-exchange-and-authenticated-bffs) |

A typical mobile path is: password sign-in, then "Turn on biometric unlock"
(store the session behind biometrics), then optionally enroll a passkey or a
[device key](/tasselli-dotnet/0.41.0/en/native-app#use-a-device-key-as-a-factor). Passkey enrollment
needs a session: call `POST /auth/identity/factors/passkeys/enrollment`
with `{}`, run the creation ceremony, then `.../enrollment/complete` with
`{challengeId, credential, name}`.

- A sign-in younger than `StepUpMaximumAge` (10 minutes by default) needs no
  proof. Later, the begin call answers 401 (`Authentication.StepUpRequired` or
  `Authentication.ReauthenticationRequired`) and wants a proof in
  `X-Tasselli-Step-Up`. Send it on the begin: Tasselli records it on the
  enrollment challenge, so the completion needs no second proof.
- A Primary proof (a password reauthentication) on the begin also raises the
  session to MultiFactor when the enrollment completes. The completion answer
  then carries `signInAgainForMfa: false` and new tokens and a new binding that
  the app must store, because the old ones stop working. Without that proof the
  answer is only `{ "signInAgainForMfa": ... }` and the session keeps its
  assurance.

Once an account has a passkey, a password sign-in on a new device asks for a
second factor.

## Check before you ship

- [ ] `RefreshLifetime` and `AbsoluteLifetime` are set on purpose, and `SessionMaximumAuthenticationAge` is at least `AbsoluteLifetime`.
- [ ] `NativeClients` lists every build you ship: debug and release fingerprints, the right app id.
- [ ] The association files answer 200 on the relying-party host over HTTPS, and the app has the entitlement or asset link.
- [ ] No request leaves the device with a `Cookie` header. Check it on a device, not in a simulator alone.
- [ ] The vault write happens before the new access token is used, after every refresh.
- [ ] One refresh runs at a time, and a 409 on refresh never triggers a retry with a new `requestId`.
- [ ] An invalidated vault item (new fingerprint) leads to the sign-in screen and not a crash.
- [ ] Step-up and confirmation use a passkey, TOTP, device key or password proof. No code path treats the biometric unlock as proof.
- [ ] With device keys: the app checks lines 1 to 4 (and line 8 for an action) of each message before it signs, and signs the decoded bytes as received.
- [ ] With device keys: sensitive endpoints declare MultiFactor explicitly, and the migration for `DeviceKeyCount` is applied.
- [ ] With device keys: a lost key (biometrics changed) leads to another factor or a recovery code and a new enrollment, and the account has recovery codes.
- [ ] Logout, revoke-others and revoke-all clear local storage, and revoke-others sends the remembered-factor header.
- [ ] With the push: the handle is sent after each sign-in, and before a logout `handle: null` is sent and the handle is deleted at the relay.
- [ ] The server logs redact `X-Session-Binding`, `Authorization` and `X-Tasselli-Remembered-Factor`.
- [ ] Face ID, Touch ID, the Android prompt and the passkey ceremonies were run on physical devices.

## Limits

- The session lifetime is capped at 90 days, and no option slides the absolute
  end on activity.
- A refresh after `SessionMaximumAuthenticationAge` answers
  `Authentication.ReauthenticationRequired`, and no step-up renews the session:
  only a new sign-in does.
- Tasselli has no registration route and no passkey-first sign-up: a mobile-only
  app bootstraps the account with another primary (password, email link or
  OIDC).
- The generated association files carry only `webcredentials` and
  `get_login_creds`, so the native email-link login has no way back into the app.
- Under `BffAuthenticated`, a native request without a trusted proxy has no
  address: zone-bound remembered factors and `ZoneStepUp` do not apply to it.
- No route lists the remembered devices of an account. The client can forget its
  own device or all of them.

Physical acceptance stays with your product, as in
[browser and Capacitor sessions](/tasselli-dotnet/0.41.0/en/mobile-authentication#native-association-and-acceptance):
software tests do not establish Face ID, Touch ID, the Android prompt or a
passkey ceremony.
