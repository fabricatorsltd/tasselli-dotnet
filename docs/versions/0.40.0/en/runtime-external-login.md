# Configure external login providers at runtime

Existing
[Google/Apple/Microsoft integration](/tasselli-dotnet/0.40.0/en/oidc-login) remains unchanged.

Use `Tasselli.Authentication.OpenIdConnect` for two additive code-flow drivers:
OIDC validates signed identity tokens using discovery and public signing keys;
OAuth obtains a stable identity through authenticated provider APIs. Both use
maintained ASP.NET Core protocol handlers. Neither signs the provider principal
into your application's session. Your completion adapter creates the existing
[local session/MFA handoff](/tasselli-dotnet/0.40.0/en/strong-authentication).

## Separate trusted host policy from tenant configuration

The host registers `ExternalProviderDriver` definitions at startup. A driver
selects OIDC or OAuth, default scopes, client-secret POST or Basic authentication,
and separate approved HTTPS origins for authorization, discovery, signing keys,
token exchange and UserInfo. These policies are executable-host configuration;
tenant data cannot install drivers or expand network access. OAuth drivers also
approve exact authorization, token and self-profile URLs. Origin approval alone
is insufficient: `/users/somebody-else` on a trusted API must not replace the
authenticated self-profile endpoint. Extra API reads remain host-adapter code.

`IExternalProviderSource` resolves current `ExternalProviderDefinition` data for
an already admitted `ExternalProviderKey(TenantId, ProviderId)`. An empty tenant
ID means host-wide configuration. Use `StaticExternalProviderSource` for startup
configuration, or implement the source against your database for runtime tenant
settings. Both paths use the same bridge, without a restart. The source must not
hide a current disable or revision change behind stale configuration caching.

A definition contains no credential: client ID, stable client-instance namespace,
revision, issuer, endpoints and scopes are separate from
`IExternalProviderSecretSource`. Resolve the secret for the **exact binding and
revision**. Use the existing [secret protection facilities](/tasselli-dotnet/0.40.0/en/secret-protection)
for product-owned persistence; do not put secrets in definitions, state or logs.

An unset scope list uses the driver's defaults (`openid email` for OIDC, an empty
list for OAuth); an explicit list replaces them. OIDC must include `openid`.
PKCE is enabled by default. For an OIDC provider that refuses it, set
`AllowPkceDisabled` on the driver and `UsePkce = false` in the definition: the nonce of
the ID token still ties the code to the browser that asked for it. OAuth has no nonce, so
an OAuth driver with `AllowPkceDisabled` stops the start with an `ArgumentException`, and
a definition that turns PKCE off is refused. A server that does not know PKCE ignores
the extra parameters, as the OAuth specification asks.

Both settings are part of the fingerprint of the binding. When you change either, a
sign-in under way begins again, and links stay. If your `IExternalProviderSecretSource`
compares the fingerprint, save the definition with a new `Revision` and its secret for the
new binding, or sign-ins fail for lack of a secret.
The driver must also explicitly permit OIDC reauthentication before a tenant
configuration can enable it. OAuth never supplies fresh authentication evidence.

## Register a reusable OAuth driver

For example, a GitHub driver can use the standard JSON reader:

```csharp
services.AddTasselliExternalProviders(
    new OidcBffOptions(new Uri("https://app.example.test"), "/api"),
    new ExternalProviderDriver("github", ExternalLoginProtocol.OAuth2)
    {
        AuthorizationOrigins = [new Uri("https://github.com")],
        AuthorizationEndpoints = [new Uri("https://github.com/login/oauth/authorize")],
        TokenOrigins = [new Uri("https://github.com")],
        TokenEndpoints = [new Uri("https://github.com/login/oauth/access_token")],
        UserInfoOrigins = [new Uri("https://api.github.com")],
        UserInfoEndpoints = [new Uri("https://api.github.com/user")],
        DefaultScopes = ["read:user", "user:email"],
    });
services.AddKeyedSingleton<IExternalOAuthIdentityReader>(
    "github",
    new JsonOAuthIdentityReader(
        subjectProperty: "id",
        pictureProperty: "avatar_url"));
```

Register product implementations of `IExternalProviderSource`,
`IExternalProviderSecretSource`, `IExternalLoginIntentStore` and
`IExternalLoginCompletion`. A tenant definition selects the registered `github`
driver and configures `https://github.com/login/oauth/authorize`,
`https://github.com/login/oauth/access_token` and `https://api.github.com/user`.
Use a stable `ClientNamespace` for this provider application; recreating an
unrelated provider application must not silently reuse old external-account keys.
Changing driver/identity authority also creates a distinct account-link namespace;
secret rotation does not change that stable authority.

The reader accepts string or unsigned integer subject IDs, never display names as
identity. Its email-verification default is false. GitHub private-email selection
requires a consumer adapter that checks the authenticated `/user/emails` response;
requesting `user:email` alone does not prove a public profile email is verified.
Discord avatar URL composition is likewise adapter behavior. A custom keyed
reader uses `ExternalOAuthIdentityContext.GetAsync` for bounded, role-approved
provider API requests, without exposing the access token. API requests carry a
stable Tasselli User-Agent. Returned pictures are validated but never fetched.

For a generic OIDC driver, configure metadata, key, authorization and token origin
policies and set the tenant definition's exact `Issuer` and `MetadataAddress`.
Discovery must return that exact issuer and approved endpoints. A scope list such
as `openid profile email` requests optional signed name/picture data. Scope and
profile availability remain provider-specific. The driver also
maps signed `xms_edov` and `is_private_email` claims to
`ExternalLoginIdentity.EmailDomainOwnerVerified` and `IsPrivateEmail` under the
[same rules](/tasselli-dotnet/0.40.0/en/oidc-scopes-profile#read-optional-email-claims). OAuth
identities leave both null. A tenant-configured issuer can send either claim
name, so check the identity's `Issuer` first: `xms_edov` is meaningful only from
Microsoft and `is_private_email` only from Apple.

## Bind the BFF flow and complete locally

Install `UseTasselliOidcBff` with verified server-to-server provenance on a
BFF-only pipeline. Install product `UseAuthentication` when configured, then
`UseTasselliExternalLoginCallbacks` before authorization/endpoints. This lets
a product completion adapter inspect its current session without requiring a
local login for the external-login callback. The shared callback is `/auth/external/callback`, prefixed by
the configured public BFF path base: the example registers
`https://app.example.test/api/auth/external/callback` with the provider. A provider can
also have [a return address of its own](/tasselli-dotnet/0.40.0/en/runtime-external-login#give-a-provider-its-own-return-address), which is
the right choice for every new definition.
See [BFF transport](/tasselli-dotnet/0.40.0/en/bff-authentication); arbitrary forwarded browser headers
cannot establish the public origin or an admitted tenant.

A product-owned, CSRF-protected JSON POST resolves the tenant/provider key after
current admission and calls `ExternalLoginBridge.BeginAsync(http, key, context)`.
Do not map an anonymous tenant header directly to that trusted key. The
`OidcLoginContext` carries a product intent, purpose and local return path.
Account linking requires the product's existing fresh-authentication policy.

The protected protocol state and durable intent bind tenant, provider,
client namespace, revision, effective configuration and trusted driver policy.
Both protocol correlation and the separate host-only browser-binding cookie are
required. Current configuration is rechecked before callback network access,
credential retrieval and completion; altered or disabled configurations fail
closed. Configuration rotation requires a new login attempt, without an implicit
old-secret fallback. Unrelated tenant flows remain independent.

A provider answers on the address its definition uses, shared or own, and the bridge
refuses an answer that arrived on another one. An authorization response can also
name its issuer in the `iss` parameter
([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), and the bridge compares it
with the definition of the provider before it uses the code:

- For OIDC, `iss` must equal the definition's `Issuer`, character for character.
  A response without it is refused when the discovery document says
  `authorization_response_iss_parameter_supported`, and goes on otherwise.
- For OAuth, no metadata proves the definition's `Issuer`. An `iss` must equal it,
  or be an HTTPS address on the origin of the definition's
  `AuthorizationEndpoint`. A response without `iss` goes on, because nothing says
  whether the provider sends one. For a new definition, set `Issuer` to the
  issuer the provider publishes, for GitHub `https://github.com/login/oauth`.
  Keep the value of an existing one: account links are keyed by it.

An empty, repeated or different `iss` answers `Authentication.ExternalRejected`
like every other refusal, without a call to the token endpoint.

Between two definitions on the shared address, a response that goes on without `iss` is
not checked: only an own address tells them apart. Nothing proves the
definition itself. Before you save a definition that somebody else supplies, make
sure that its `Issuer` belongs to that provider.

`IExternalLoginIntentStore` must match this complete binding, browser hash and UTC
lifetime **atomically** before one-use consumption. Use shared durable storage,
prune expired intents and enforce product pending-flow quotas. The real PostgreSQL
consumer fixture tests wrong tenant/client/revision/fingerprint and concurrent
consumption; Tasselli supplies no process-local production fallback.

`IExternalLoginCompletion.AuthorizeAsync` runs before redirect and completion.
`CompleteAsync` must atomically compare the current provider revision/enablement
and current tenant/user/link/session admission when persisting the local result
and audit. A second resolver read alone cannot close a disable race. If the
configuration store and completion store cannot share a transaction, the product
must implement an equivalent fencing protocol. Stable external-account keys
include protocol, trusted driver, provider scope/client namespace, issuer and subject; matching email
never grants linking or membership.

For explicit OIDC reauthentication, fresh signed `auth_time`, the expected issuer
and external subject, current session/action binding and maximum authentication
age are mandatory. The product must recheck session epochs and action admission.
OAuth cannot satisfy this purpose: use the account's local passkey/TOTP or another
approved fresh-authentication method instead. Provider `amr`/`acr` does not confer
local MFA. Keep mail/CRM consent and stored grants separate from login consent.

## Let the person choose the account

On a shared computer the provider may still know another person. A provider that documents
`prompt=select_account` can show its account chooser first. Say so in the definition, for
OIDC and for OAuth:

```csharp
definition with { SupportsAccountChoice = true };
```

A link then asks for the chooser. A sign-in asks only when the host says so:

```csharp
await bridge.BeginAsync(http, key, context, new OidcBeginOptions { ChooseAccount = true });
```

`ChooseAccount = false` leaves it out of a link. The other rules are those of the
[fixed providers](/tasselli-dotnet/0.40.0/en/oidc-login#let-the-person-choose-the-account).

- The default is false, because a provider may answer a `prompt` it does not know with an
  error. [GitHub](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps),
  for example, documents the value. Without the flag a link sends nothing, and
  `ChooseAccount = true` throws `InvalidOperationException` before anything is stored.
- If you copy definitions into a table of your own, store the flag too.
- A definition that does not set the flag keeps its fingerprint. Turning it on or off
  changes the fingerprint, so a sign-in under way at that moment has to begin again.
  If your secret source looks up the whole binding, store the secret under a new
  `Revision` first, then save the definition with that revision and the flag.
- The connection test does not ask for the chooser. After you turn the flag on, try one
  link too.

The chooser is a request, not a proof. After a link, show which account was linked, with
its address, and a way to undo it, such as
[the unlink route](/tasselli-dotnet/0.40.0/en/identity-http#unlink-a-login-provider).

## Give a provider its own return address

A definition with `UseOwnCallback` answers on a return address (redirect URI) of its own.
An answer that arrives on another address is refused before its code is used, also when it
carries no `iss`:

```csharp
new ExternalProviderDefinition(
    new("acme", "entra"), "oidc", "app-1", "4", clientId, issuer)
{
    MetadataAddress = metadata,
    UseOwnCallback = true,
};
```

Use it for every new definition, and above all for those that somebody else supplies. A
host that takes definitions from its customers sets the option itself, for example in its
`IExternalProviderSource`, and does not offer it as a choice. It applies to sign-in,
account linking, reauthentication and the connection test. A definition that does not set
it keeps the shared address and its fingerprint.

The BFF has to forward the new path before you turn the option on: see
[forward the runtime provider callback](/tasselli-dotnet/0.40.0/en/bff-authentication#forward-the-runtime-provider-callback).
On the SvelteKit Kit this is the route of `oidcOwnCallback`.

### Show the address to register

The administrator [registers this address with the provider](/tasselli-dotnet/0.40.0/en/provider-applications):

```text
https://app.example.test/api/auth/external/return/2535f027bd2100c17b063c72c27286a547fcec3c81488d14f5a7358f53d0a31a
```

The last segment is the SHA-256 of the tenant id, a zero byte and the provider id. It
depends on nothing else, so the page can show the address before there is a client id, and
a new secret, revision or client keeps it. Show it next to the button of the
[connection test](/tasselli-dotnet/0.40.0/en/runtime-external-login#test-a-provider-before-you-enable-it):

```csharp
string path = definition.UseOwnCallback
    ? ExternalLoginBridge.CallbackPathFor(definition.Key)
    : "/auth/external/callback";
string address = new Uri(publicOrigin, publicPathBase + path).AbsoluteUri;
```

The page has to show the address in use, so it follows the option; during a move it shows
both. An application with several public origins shows and registers one address for each.
`CallbackPathFor` throws `Authentication.ExternalRejected` for a key that a sign-in would
refuse, and for an id that is not valid Unicode.

The address is not a secret and gives no access, but it appears in the browser, at the
provider and in logs, and whoever can guess both ids can confirm the guess. Use random ids
where they must stay private.

**Register exact addresses, and switch off an existing wildcard**, also for a definition
that stays on the shared address. GitHub, for example, [keeps wildcard matching on for older
apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#redirect-urls)
until somebody turns it off. A wildcard on a higher path or on the whole site includes every
address of the application, the own ones too.

### Move a provider in use

1. Update the BFF and mount its new route. Then update every .NET node.
2. At the provider, register the own address **next to** the shared one, and switch off a
   wildcard if there is one.
3. Store the secret under a new `Revision`. Then save the definition with that revision and
   `UseOwnCallback = true`. If you copy definitions into a table of your own, store the option
   too: without it the provider stays on the shared address, and no error says so.
4. When every node reads the new definition, run the connection test on it. If it fails,
   turn the option off: the shared address still works. A test that crosses two nodes with
   different copies ends with `Configuration`, and one on old copies alone tries the shared
   address: run it again later.
5. **Remove the shared address** from the registration at the provider.

**Without step 5 the protection is not there:** the provider would still answer on the
shared address, which stays open for the definitions that use it. Tasselli cannot see what
is registered, so no test finds a forgotten address.

With the own address registered correctly, people can sign in during the whole move. Two
kinds of sign-in are refused once and have to begin again: those under way at step 3, for at
most five minutes, and those that cross two nodes while only one has read the change. A mistake in step 2 stops the sign-ins of this
provider from step 3 until step 4 finds it, so choose a quiet moment.

Before you go back to a .NET release or a BFF without this feature, register the shared
address again and turn the option off.

### Change the issuer or the ids

The address stays the same when a definition gets another issuer or driver under its old
key, and the old provider may still have it registered. Give the new issuer a new key, or
first remove the address at the old provider.

Another tenant or provider id is another address: register it before you use the new key.
The account links change too, because they contain both ids.

## Sign in through Tasselli

A runtime provider can end in the same Tasselli login as the
[fixed providers](/tasselli-dotnet/0.40.0/en/oidc-login#sign-in-through-tasselli): the same
`ILoginProviderLinks`, login continuation, blocked-account and second-factor
handling, registration handle and finish route. It works for every registered
driver, OIDC with discovery or plain OAuth2 with pinned endpoints.

```csharp
services.AddTasselliExternalProviders(publicOptions, drivers);
services.AddSingleton<IExternalProviderSource, ProductProviderSource>();
services.AddTasselliExternalProviderSecrets(configuration.GetSection("Tasselli:ExternalProviders"));
services.AddTasselliExternalLoginIntentStore<ProductDbContext>();
services.AddTasselliIdentityExternalLogin();
services.AddScoped<ILoginProviderLinks, ProductLoginProviderLinks>();

app.UseTasselliExternalLoginCallbacks();
app.MapTasselliLogin();   // POST /auth/identity/login/browser/oidc/complete

app.MapPost("/auth/external/{provider}/begin", async (
    HttpContext http, string provider, ExternalLoginBridge bridge) =>
{
    ExternalProviderKey key = await AdmitAsync(http, provider); // product admission
    await bridge.BeginAsync(http, key, TasselliOidcLogin.CreateContext(http, "/dashboard"));
    // Turn the 302 into { authorizationUrl } as on the fixed path.
});
```

`AddTasselliIdentityExternalLogin()` calls `AddTasselliIdentityOidcLogin()` and
registers `TasselliExternalLoginCompletion` as `IExternalLoginCompletion` unless
the host registered its own. It handles Login contexts made by
`TasselliOidcLogin.CreateContext` and refuses every other context with
`Authentication.ExternalRejected`: Link and Reauthenticate stay product-owned,
as on the fixed path. A product completion that owns Link calls
`TasselliExternalLogin.AuthorizeLogin(context)` from `AuthorizeAsync` and
`TasselliExternalLogin.CompleteLoginAsync(http, login)` from `CompleteAsync`
for the Login contexts it does not handle itself. The bridge calls
`AuthorizeAsync` at begin and again at the callback before `CompleteAsync`, so
`TasselliExternalLoginCompletion` refuses a foreign context there, without an
audit row. Only a product completion that calls
`TasselliExternalLogin.CompleteLoginAsync` with such a context gets the fixed
path's single `Authentication.ExternalLoginRejected` row.

The begin, callback and finish steps are those of the fixed path. The callback is
`/auth/external/callback`, or the provider's own address; the completion turns the validated identity into an
`OidcExternalIdentity` and calls `ILoginProviderLinks.ResolveAsync`:

| Member | Value |
| --- | --- |
| `ProviderId` | `ExternalAccount.LinkProviderId`: `external.` and 43 base64url characters |
| `ExternalAccount` | `ExternalAccountNamespace(Protocol, DriverId, TenantId, ProviderId, ClientNamespace)` |
| `Issuer`, `Subject` | the configured issuer and the stable provider subject |
| `Email`, `EmailVerified`, `DisplayName`, `PictureUrl` | what the provider says, see below |
| `ProviderAuthenticatedAt` | signed `auth_time` for OIDC; always null for OAuth |

`EmailVerified` is the word of the provider, and a provider that a customer configures
can say it of any address. Use it to fill in a sign-up form or to skip the confirmation
mail for a provider you trust yourself, such as Google. From the provider of a customer
it proves nothing outside that customer: confirm the address with a mail of your own
before you treat it as verified, and never find, link or merge an account by it.

Key the link by `ProviderId`, `Issuer` and `Subject`, never by email. The
`LinkProviderId` is a SHA-256 of protocol, driver, tenant, provider and client
namespace, so a product that already keys fixed links by provider id, issuer and
subject separates tenants and client namespaces without a new column, and a fixed
provider id (lowercase letters, digits and `-`) can never equal it. It carries no
revision or fingerprint: configuration and secret rotation keep the links, and a
new client namespace starts new ones. `ListLinkedProvidersAsync`, `UnlinkAsync`
and `DELETE /login-providers/{providerId}` take the same `LinkProviderId`. A
subject that is not linked answers 403 `Authentication.AccountNotLinked` with a
registration handle; the registered identity keeps `ExternalAccount`, so the
product links it under the same key.

### Limit what a customer's provider can open

Whoever runs the provider of a customer decides who signs in through it, so they can
sign in as every account linked to it. No check in Tasselli can tell the difference. Keep
that power inside the customer:

- Let a provider of tenant A open sessions for tenant A only. Read
  `ExternalAccount.TenantId` of the identity in `ILoginProviderLinks.ResolveAsync`,
  answer null for an account that does not belong to that tenant, and admit no other
  tenant in your access rules for a session that began there.
- For a person who belongs to several tenants, ask for another sign-in, or for a factor
  the person holds with you, before the session reaches a second tenant.
- Do not let your own staff sign in through the provider of a customer.

### Store the intents

`AddTasselliExternalLoginIntentStore<TContext>()` registers
`EfExternalLoginIntentStore` on `authentication_external_login_intents`, and
`AddTasselliOidcLoginIntentStore<TContext>()` registers `EfOidcLoginIntentStore`
on `authentication_oidc_login_intents` for the fixed providers. Apply
`ExternalLoginIntentConfiguration` and `OidcLoginIntentConfiguration` (each takes
an optional schema) and generate the migration with the EF tools, for example
`dotnet ef migrations add TasselliLoginIntents`; Tasselli ships no migration.
Consumption reads the row by id, compares the provider binding, the browser
binding and the lifetime with ordinal comparisons, and then marks it consumed in
one conditional `UPDATE`: a mismatch consumes nothing, a case-insensitive
collation never widens the match, and concurrent callers on any instance have one
winner. A consumed or expired intent never returns again. Register
[`AddTasselliIdentityCleanup`](/tasselli-dotnet/0.40.0/en/one-time-intents#clean-up) to delete expired
rows, or call `PurgeAsync` on your own schedule: without either they stay. Any
browser session client can start a login, so also limit the begin route per client
and network with the [action limiter](/tasselli-dotnet/0.40.0/en/action-limits).
A Reauthenticate intent records the subject key,
and [subject erasure](/tasselli-dotnet/0.40.0/en/subject-erasure) deletes those rows.

### Read the client secrets from configuration

`AddTasselliExternalProviderSecrets(section)` registers
`ConfigurationExternalProviderSecretSource`. Each entry names `TenantId` (empty
for host-wide), `ProviderId`, `ClientNamespace`, `Revision` and `Secret`; the
lookup needs exactly one entry for the binding's exact revision, with no fallback
to another one. `AddTasselliOidcClientSecrets(section)` registers
`ConfigurationOidcClientSecretSource` with a `ClientSecrets` object keyed by fixed
provider id. Both read the current options on every token exchange, fail closed
when a secret is missing, blank or ambiguous, and never put it in an error,
log or `ToString`. Keep the values in a secret store or environment variables.
Apple needs a signed client-secret JWT: implement `IOidcClientSecretSource` with
`AppleClientSecret.Create` for it.

```json
{
  "Tasselli": {
    "ExternalProviders": {
      "ClientSecrets": [
        { "TenantId": "", "ProviderId": "discord", "ClientNamespace": "app-1", "Revision": "3", "Secret": "<from a secret store>" }
      ]
    }
  }
}
```

### Disable a provider during a login

The bridge rechecks the provider's enablement and revision before it consumes the
intent and before the completion runs. After the callback, the login can still
take a while: the finish, a second factor (up to `ContinuationLifetime`) or a
registration handle (up to `OidcRegistrationLifetime`), all bounded by
`StepUpMaximumAge` after the provider login. So Tasselli checks the provider again
through `IExternalAccountAdmission` right before it issues the session, after a
second factor too, and when a registration handle is looked at or redeemed.
`AddTasselliExternalProviders` registers the default, which reads
`IExternalProviderSource` and requires the namespace's provider to be configured,
enabled, under the same driver, protocol and client namespace; a host can
register its own first. A provider disabled or recreated in between answers 403
`Authentication.MethodUnavailable` at the finish or second-factor route and ends
the continuation. `TasselliOidcRegistration.RedeemAsync` throws
`StrongAuthenticationException` with the same code and registers nothing;
`UseTasselliExceptionHandler` answers 403, so the product's route needs no filter.
`PeekAsync` throws the same and leaves the handle, which works again if the provider is
enabled in time. Two cases are deliberate:
- When the finish hands off to a second factor, the provider is checked only
  when the factor completes, so a user may enter the factor and be refused then.
  No session is issued; it costs only that extra step.
- A retry of a lost finish response within `RetryWindow` (at most 1 minute)
  returns the session already issued without a new check. That session passed
  the check when it was issued, and a replay creates nothing new.

A session already issued stays valid: revoke the sessions of the provider's links
when a disable must end them too. A product `ILoginContinuationStore` must
round-trip `OidcExternalIdentity.ExternalAccount` in full, as the EF store does;
a store that drops it skips the recheck.

## Test a provider before you enable it

An administrator who enters an issuer, a client id and a secret can try them before
anyone signs in with them, also while the definition is disabled. The test is a real
sign-in at the provider. It ends on a page of your application with the name, the
email and the sign-in methods that the provider sent, or with the step that failed. It
opens no session, links no account and keeps no token.

```csharp
app.MapPost("/settings/sign-in/{provider}/test", async (
    HttpContext http, string provider, ExternalLoginBridge bridge) =>
{
    Admin admin = await AdmitAdminAsync(http, provider); // product admission
    ExternalLoginTestStart start = await bridge.BeginTestAsync(http, new(
        admin.ProviderKey,
        Owner: admin.SessionId,
        ReturnPath: $"/settings/sign-in/{admin.ProviderKey.ProviderId}/result"));
    return start.Failed is null
        ? Results.Ok(new { start.AuthorizationUrl })
        : Results.UnprocessableEntity(TestView.Of(start.Failed));
});

app.MapGet("/settings/sign-in/{provider}/test", async (
    HttpContext http, string provider, ExternalLoginBridge bridge) =>
{
    Admin admin = await AdmitAdminAsync(http, provider);
    ExternalLoginTest? test = bridge.ReadTest(http, admin.ProviderKey, admin.SessionId);
    return test is null ? Results.NotFound() : Results.Ok(TestView.Of(test));
});
```

The page posts JSON with `fetch` and opens `authorizationUrl`. The provider sends the
browser to the same address as for a sign-in, shared or own, the bridge redirects it to `ReturnPath`,
and that page reads the second route. `TestView` is a type of your own, with your texts.

- **Who may test** is your decision. Admit the people who may change the provider, and
  give both routes the limits of your other settings routes: each test sends a few
  requests to the provider.
- **`Owner`** is a stable value for the person and their session, 1 to 128 characters.
  Only the same owner in the same browser reads the result, for five minutes. A new test
  replaces it.
- **`IExternalProviderSource` returns disabled definitions too.** Sign-in keeps refusing
  them. If your source hides them, their test ends with `Configuration`.
- **The secret** is read for the exact revision, as in a sign-in, so store it for a
  disabled definition as well.
- **`Revision`** says what was tested. Compare it with the current one, so that a good
  result does not show after somebody edited the definition.

`Failure` is null when the sign-in worked. Otherwise it names the step:

| `Failure` | Meaning | What the page can say |
| --- | --- | --- |
| `Configuration` | No definition, one that its driver refuses, or one that changed during the test | "Check the settings, save them and test again." |
| `Discovery` | The discovery document or the signing keys cannot be read, or name an address that the driver does not allow | "We cannot read the settings of the provider. Check the address." |
| `Issuer` | The provider names another issuer than the definition | "The provider names another issuer than the one you entered." |
| `Refused` | The provider sent the browser back with an error, for example `access_denied` | "The sign-in was cancelled, or the directory does not allow this application." |
| `Credentials` | There is no secret for this revision, your store could not read it, or the provider answered `invalid_client` | "The provider does not accept the client id or the secret. The secret may be wrong or expired." |
| `Exchange` | The token endpoint gave another error, or no usable answer | "The provider did not complete the sign-in. Look at its log." |
| `IdToken` | The ID token is missing or not valid | "The answer of the provider is not valid for this application." |
| `Profile` | The claims or the profile do not form a valid identity | "The provider sent no usable profile. Check what the application may read there." |
| `Other` | Anything else | "The test did not finish. Try again." |

`Other` at every test of a definition with its own return address means that the BFF does not
forward the answer on [the path where it arrived](/tasselli-dotnet/0.40.0/en/bff-authentication).

`ProviderError` is the error code that the provider sent, such as `invalid_client`, or
null. The name, the email, the methods and the code are text from outside: escape them on
the page.

**Some mistakes never come back.** When the client id or the callback address is wrong,
the provider shows an error page of its own and does not send the browser back. Next to
the button, show [the address to register](/tasselli-dotnet/0.40.0/en/runtime-external-login#show-the-address-to-register), and say that an error on the page of
the provider usually means one of these two values.

`Methods` is what the provider signed in `amr`, and an empty list is a normal result.
Microsoft Entra sends the claim when the administrator [adds it to the app
registration](https://learn.microsoft.com/entra/identity-platform/optional-claims-reference),
and an OAuth provider never does. The list is for display: Tasselli does not count it as
a second factor. `DisplayName` is null when the definition does not ask for the name,
because the default scopes are `openid email`.

To try a new secret while people sign in with the old one, return the draft under a key
of its own, such as `entra-draft`, with `Enabled` false. After a good test, copy the
values to the definition in use and give it a new `Revision`. A test links no account,
so nothing is tied to the key of the draft.

A draft with `UseOwnCallback` has an address of its own, because its key is another one.
Register that address for the test and remove it afterwards. The draft proves the client and
the secret, not the registration of the address in use: for that, test the definition in use
once more after the change.

For the provider the test is a sign-in like any other. It appears in the log there, a
consent given during it remains, and the tokens stay valid until they expire. A site
on the SvelteKit Kit needs Kit 0.10.0 to run a test through its BFF.

## Revoke provider tokens with a keyed adapter

A driver can keep the tokens its provider issues and revoke
them later: see [keep and revoke provider tokens](/tasselli-dotnet/0.40.0/en/oidc-login#keep-and-revoke-provider-tokens)
for retention, the sink and the outcomes. A driver whose provider publishes an RFC 7009
`revocation_endpoint` lists it in `RevocationEndpoints` and Tasselli calls it. A provider
with its own revocation API needs a keyed `IProviderTokenRevocationAdapter`, registered
under the driver id.

GitHub is such a provider. Its OAuth app tokens do not expire and no refresh token is
issued, so retention `Revocation` delivers the access token. GitHub revokes the grant with
`DELETE /applications/{client_id}/grant`, basic authentication with the client id and
secret, and the access token in a JSON body. The path holds the client id, so the driver
lists `RevocationOrigins` and leaves `RevocationEndpoints` empty. A driver that lists only
origins needs the adapter, and the host fails at start without it.
`RevocationAuthentication` keeps its default because the adapter authenticates itself and
Tasselli does not read it.

```csharp
services.AddTasselliExternalProviders(
    new OidcBffOptions(new Uri("https://app.example.test"), "/api"),
    new ExternalProviderDriver("github", ExternalLoginProtocol.OAuth2)
    {
        AuthorizationOrigins = [new Uri("https://github.com")],
        AuthorizationEndpoints = [new Uri("https://github.com/login/oauth/authorize")],
        TokenOrigins = [new Uri("https://github.com")],
        TokenEndpoints = [new Uri("https://github.com/login/oauth/access_token")],
        UserInfoOrigins = [new Uri("https://api.github.com")],
        UserInfoEndpoints = [new Uri("https://api.github.com/user")],
        DefaultScopes = ["read:user", "user:email"],
        TokenRetention = ProviderTokenRetention.Revocation,
        RevocationOrigins = [new Uri("https://api.github.com")],
    });
services.AddKeyedSingleton<IProviderTokenRevocationAdapter, GitHubRevocation>("github");
services.AddScoped<IProviderTokenSink, MyTokenSink>();
```

```csharp
public sealed class GitHubRevocation : IProviderTokenRevocationAdapter
{
    public async Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationContext context,
        CancellationToken cancellationToken)
    {
        ProviderTokenRevocationRequest request = context.Request;
        string secret = await context.ClientSecretAsync(cancellationToken);
        using var message = new HttpRequestMessage(
            HttpMethod.Delete,
            new Uri("https://api.github.com/applications/"
                + Uri.EscapeDataString(request.OAuthClientId) + "/grant"))
        {
            Content = JsonContent.Create(new { access_token = request.RevealToken() }),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes(
                request.OAuthClientId + ":" + secret)));
        using HttpResponseMessage response =
            await context.Client.SendAsync(message, cancellationToken);
        return (int)response.StatusCode switch
        {
            204 => new(ProviderTokenRevocationOutcome.Revoked),
            429 or >= 500 => new(ProviderTokenRevocationOutcome.Unavailable),
            // 422 is GitHub's documented validation failure.
            _ => new(ProviderTokenRevocationOutcome.Rejected),
        };
    }
}
```

`context.Client` is pinned to `https://api.github.com`, refuses redirects and private
addresses, and carries a stable Tasselli User-Agent. The secret comes from your
`IExternalProviderSecretSource` for the current binding. GitHub documents 204 for success
and 422 for a validation failure. It does not document the answer for a grant that is
already deleted, so the sample leaves it `Rejected`; if you map such an answer to
`AlreadyInvalid`, say in a comment that you observed it and did not read it in a
specification. The adapter result is bounded like a built-in one, and an exception is
`Unavailable`.

## Network and supported-protocol boundaries

Consumers can reuse the same HTTP protections outside Tasselli
login through public `ExternalHttpClientPolicy` and
`ExternalHttpClientFactory.Create(policy)`. Explicit HTTPS `AllowedOrigins` are
required; optional `PinnedEndpoints` restrict every request to exact URLs.
The returned client is caller-owned and keeps DNS/socket SSRF checks, redirect,
proxy and cookie restrictions, TLS validation, and the same response/time budgets.
Policies belong to trusted host configuration. Host/SNI overrides, HTTP/3 and
protocol-upgrade policies are rejected so requests cannot bypass the approved
origin or TCP connection guard. HTTP/1.1 and HTTP/2 remain supported.
For URLs that tenants or customers choose, with no fixed origin list, use the
[guarded client](/tasselli-dotnet/0.40.0/en/guarded-http) instead; both share the connect core and the address
rule.
Runtime OAuth requests use this same HTTP layer. Initial self-profile selection
stays pinned in the provider definition; extra API reads from a trusted adapter
retain their origin policy and may run in the adapter's required order.
Discovery/JWKS remain bounded by dedicated origin policies because their URLs
come from discovery. An approved origin alone must not authorize an arbitrary
public profile path as the initial signing-in identity.

For multiple public frontends, see [the BFF origin and cookie contract](/tasselli-dotnet/0.40.0/en/bff-authentication#serve-several-public-frontends).
Existing external-link persistence remains product-owned: an explicit adapter can
retain a reviewed legacy key format without a migration, provided it preserves
the approved provider/client/issuer separation and never links by email alone.

All destinations require HTTPS and role-specific host allowlists. Redirects and
automatic proxies are disabled. DNS results are checked and the selected IP is
used for the actual connection; private destinations require a trusted-host
`AllowPrivateNetwork` opt-in, with certificate validation retained. Responses are
bounded to 1 MiB and requests to 15 seconds. Metadata/key caches contain only
public data, have 128 entries with five-minute sliding/fifteen-minute absolute
expiry, and are isolated by complete configuration binding. With more than 128 providers
in use at once, sign-ins stay correct, but those that find no place in the cache read
the discovery document and the keys again each time. Named authentication
options are request-local and do not accumulate tenant schemes globally.

Confidential clients support `client_secret_post` and `client_secret_basic`.
`private_key_jwt`, public clients, OAuth 1.0, device authorization and arbitrary
client-supplied access-token/native exchanges are outside this additive path.
The existing native OIDC APIs retain their own explicit audience/nonce policies.
Normal errors disclose only a safe code. Framework challenge/token-error logging
is suppressed on these request-local handlers because it can contain state,
cookies and provider response bodies. Products should log sanitized admission
outcomes and their own audit without serializing the server-only records.

A refused callback of a sign-in leaves one line in the log category
`Tasselli.Authentication.OpenIdConnect.ExternalLoginBridge`, with the provider id, the
tenant id and one fixed reason:

| Reason | Meaning | Level |
| --- | --- | --- |
| `Credentials` | The client secret is missing or the provider refused it | Warning |
| `Exchange` | The provider did not exchange the code | Warning |
| `Issuer` | The answer names another issuer, or lacks the one the metadata promise | Warning |
| `IdToken` | The ID token is missing or not valid | Warning |
| `Profile` | The provider gave no usable identity | Warning |
| `Configuration` | The provider was disabled, changed or removed meanwhile | Warning |
| `Refused` | The person or the provider declined | Information |
| `Other` | Everything else: a page opened twice, a missing cookie, a completion that refused | Information |

An answer whose state this host did not write, or that came too late, names no provider
and writes no line. For the exact error code of the provider, run a
[connection test](/tasselli-dotnet/0.40.0/en/runtime-external-login#test-a-provider-before-you-enable-it).

A logout that the provider starts, OpenID Connect front-channel or back-channel logout, is
not supported: Tasselli maps no address for it, and a person removed at the provider keeps
the session here until it ends. Keep the sessions of these accounts short, or revoke them
from your own code when the provider tells you, for example through its provisioning API.
