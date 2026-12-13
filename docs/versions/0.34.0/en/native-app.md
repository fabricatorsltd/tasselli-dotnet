# Build a native app with biometric unlock

Sign people in to an iOS or Android app, keep them signed in behind Face ID,
Touch ID or the Android biometric prompt, and keep sensitive actions behind a
real factor. This guide uses Tasselli 0.34.0. The calls are plain HTTPS, so the
same sequence works from Swift, Kotlin, Flutter, React Native or Capacitor.
Platform code appears only where the platform decides the outcome: secure
storage and cookies.

The route contract is in [browser and Capacitor sessions](/tasselli-dotnet/0.34.0/en/mobile-authentication)
and [the identity routes](/tasselli-dotnet/0.34.0/en/identity-http). This guide puts the calls in the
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
- A step-up or an [action confirmation](/tasselli-dotnet/0.34.0/en/action-confirmation) needs a recent
  sign-in or a proof from the step-up routes: a passkey, a TOTP code, or a
  password reauthentication when the requirement is Primary. The unlock is
  neither.
- A passkey is a different thing. It is a WebAuthn factor that the device also
  unlocks with biometrics, and Tasselli verifies its signature. Use it for
  sign-in on a new device and for step-up. The unlock in this guide does not
  need one.

When your product says "Sign in with Face ID", it means "open the stored
session". Word the screen that way if the account also has a passkey, so people
can tell the two apart.

## Before you start

You need a host that already signs people in over HTTP with the Tasselli
identity routes. This guide adds the native parts. The base composition
(`AddStrongAuthentication`, the stores, `AddInteractiveSessions`,
`AddTasselliSessionHttp`, `AddTasselliIdentity`, the account resolver and facts
source, passwords) is in [map the identity routes](/tasselli-dotnet/0.34.0/en/identity-http) and
[browser and Capacitor sessions](/tasselli-dotnet/0.34.0/en/mobile-authentication#required-host-composition).

On the device you need:

- an HTTP client that sends no cookies (see
  [keep cookies out of native requests](/tasselli-dotnet/0.34.0/en/native-app#keep-cookies-out-of-native-requests));
- secure storage that can require a biometric on read;
- for passkeys, the platform passkey API (AuthenticationServices on iOS,
  Credential Manager on Android).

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
second factor) every 90 days at most. 90 days is a hard cap in 0.34.0: start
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
`Passkey` in `Methods` without `AddNativePasskeys`: the passkey routes then have
no verifier and fail with a server error.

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
universal links or App Links (see [limits](/tasselli-dotnet/0.34.0/en/native-app#limits-in-0340)).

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

The six configurations named in
[browser and Capacitor sessions](/tasselli-dotnet/0.34.0/en/mobile-authentication#required-host-composition)
are the minimum for sessions and strong authentication. The password store, the
login continuations and the action limiter add the next three. Action
confirmation and conditional access list their own tables in
[map the tables](/tasselli-dotnet/0.34.0/en/action-confirmation#map-the-tables) and
[map the tables](/tasselli-dotnet/0.34.0/en/conditional-access#map-the-tables), including the access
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
[place the gate](/tasselli-dotnet/0.34.0/en/conditional-access#place-the-gate) describes. The session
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
[conditional access and native sessions](/tasselli-dotnet/0.34.0/en/native-app#conditional-access-and-native-sessions)).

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
[the authentication state](/tasselli-dotnet/0.34.0/en/native-app#read-the-authentication-state).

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
[read the login answers](/tasselli-dotnet/0.34.0/en/identity-http#read-the-login-answers).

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
proof (see [step up](/tasselli-dotnet/0.34.0/en/native-app#step-up-and-confirm-an-action)) and repeat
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
  "session": { "id": "...", "assurance": "primary", "authenticatedAt": "...", "absoluteExpiresAt": "..." },
  "factors": { "password": true, "totp": false, "passkeys": 1, "recoveryCodes": false },
  "stepUp": { "assurance": "multiFactor", "methods": ["passkey"] },
  "features": { "actionConfirmation": true }
}
```

The values here are invented and the real answer has more members: see
[read the authentication state](/tasselli-dotnet/0.34.0/en/identity-http#read-the-authentication-state).
Read `features.actionConfirmation` before you send a write that the person has
not confirmed yet: a host without action confirmation omits it.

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
| Password | `POST /auth/identity/reauthentication/password` with `{password}` | Primary |

Each completion route answers `{ "proof": "...", "assurance": "...", "expiresAt": "..." }`.
Send the proof in `X-Tasselli-Step-Up` (the default header name) on the one
request that needs it. A proof is single use and expires after
`StrongAuthenticationOptions.CompletionLifetime`, 1 minute by default: read
`expiresAt`. Two proofs in one request answer 400 `Authentication.InvalidInput`.

A password proof resolves a **Primary** requirement only. When the endpoint
needs MultiFactor, the repeat with a password proof answers 401 again, and the
app must use a passkey or TOTP.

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
   [the challenge](/tasselli-dotnet/0.34.0/en/action-confirmation#the-challenge)):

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
See [confirm a sensitive action](/tasselli-dotnet/0.34.0/en/action-confirmation) for every code.

## Conditional access and native sessions

Zone rules read the client address, and
[the address source](/tasselli-dotnet/0.34.0/en/conditional-access#say-where-the-client-address-comes-from)
decides what a native request has:

- Under `SocketPeer`, a native app that reaches the API directly has its socket
  address, and zones work as for a browser. Behind a load balancer without a BFF
  the address is the load balancer's.
- Under `BffAuthenticated`, the address is what a BFF proved with the shared
  secret, from a socket peer in `BffPeers`. A native app that calls the API
  directly sends no such proof, so its request has **no address**.

A request with no address is outside every zone. In 0.34.0 this means:

- A zone-bound remembered factor is never offered to it, never issued and never
  honored.
- `ZoneStepUp` does not lengthen a step-up for it.
- A rule on `OutsideAll` or `OutsideZone` matches it, and a rule on `InsideAny`
  or `InsideZone` never does. A tenant that admits only its own zone refuses it
  (reason `unknownAddress`).
- A host rule such as `RequireMultiFactor` for `ZoneCondition.OutsideAll` at
  `Login` and `Refresh` matches every such request. A session below MultiFactor
  then ends at refresh with 401 `Authentication.MfaLoginRequired`.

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
| OIDC | See [native OIDC exchange](/tasselli-dotnet/0.34.0/en/oidc-login#native-token-exchange-and-authenticated-bffs-0190) |

A typical mobile path is: password sign-in, then "Turn on biometric unlock"
(store the session behind biometrics), then optionally enroll a passkey.
Enrollment needs a session: call `POST /auth/identity/factors/passkeys/enrollment`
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
- [ ] Step-up and confirmation use a passkey, TOTP or password proof. No code path treats the biometric unlock as proof.
- [ ] Logout, revoke-others and revoke-all clear local storage, and revoke-others sends the remembered-factor header.
- [ ] The server logs redact `X-Session-Binding`, `Authorization` and `X-Tasselli-Remembered-Factor`.
- [ ] Face ID, Touch ID, the Android prompt and the passkey ceremonies were run on physical devices.

## Limits in 0.34.0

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
[browser and Capacitor sessions](/tasselli-dotnet/0.34.0/en/mobile-authentication#native-association-and-acceptance):
software tests do not establish Face ID, Touch ID, the Android prompt or a
passkey ceremony.
