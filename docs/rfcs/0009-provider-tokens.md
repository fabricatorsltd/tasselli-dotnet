# RFC 0009: Provider token retention and revocation

- Status: Implemented
- Target version: 0.36.0
- Created: 2026-12-16
- Discussion: [#14](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/14)
- Tracking issue: [#15](https://github.com/fabricatorsltd/tasselli-dotnet/issues/15)
- Supersedes: None
- Superseded by: None

## Summary

Tasselli 0.36.0 lets a host keep the OAuth tokens an external sign-in
provider issues, and revoke them later, for any provider Tasselli signs in
with: the fixed OIDC profiles (Apple, Google, Microsoft) and runtime
providers defined through `ExternalProviderDriver`. Four parts, all opt-in:

1. A provider-neutral token sink, called once after a login or link
   completed, in the redirect flow and in the native flow. Tasselli stores
   nothing by default.
2. An optional authorization code on the native exchange, which Tasselli
   redeems at the provider when the provider retains tokens, so a native app
   gets the same refresh token as a web login.
3. Client secrets per OAuth client id, so a native client whose id differs
   from the web client (an Apple bundle id) can redeem and revoke.
4. A revocation service with one result vocabulary for every provider: RFC
   7009 for providers that publish a revocation endpoint (Apple and Google
   are profiles of it), a keyed adapter for providers with their own API,
   and an explicit `Unsupported` for providers with no revocation, such as
   Microsoft.

A second, separate opt-in, delivered as a later phase of this RFC, adds a
Tasselli-owned encrypted grant store that keeps only what revocation needs,
one row per account and OAuth client, binds it to the local subject and
revokes on subject erasure and on unlink. A host that registers none of
this sees no change. The Kit is not affected.

## Motivation

An application that signs people in with an external provider sometimes has
to act on that provider's grant after the login, and today it cannot.

- **Account deletion.** A mobile app that offers Sign in with Apple and lets
  people delete their account must revoke the person's Apple tokens when the
  account is deleted (App Store Review Guideline 5.1.1(v)). Revocation is a
  POST to `https://appleid.apple.com/auth/revoke` with the token, a token
  type hint, the client id and a signed client secret. Without a refresh or
  access token there is nothing to revoke, and Tasselli discards both.
- **Unlink.** When a person unlinks a provider, the grant they gave the
  application stays live at the provider. Google revokes the whole grant when
  either of its tokens is revoked, which is what "disconnect" should mean.
- **Provider APIs and offline access.** Some products call the provider's
  API on the person's behalf after sign-in (a calendar, a repository list)
  and need a refresh token to do it later.

The same need exists across providers, with different capabilities:

| Provider | Revocation | How |
| --- | --- | --- |
| Apple | Yes | RFC 7009 style endpoint, listed as `revocation_endpoint` in Apple's discovery document; `client_secret_post` with an ES256 client secret JWT |
| Google | Yes | `revocation_endpoint` in Google's discovery document (`https://oauth2.googleapis.com/revoke`); revoking either token drops the grant |
| Microsoft Entra ID | No per-grant revocation | The v2.0 discovery document (`common` tenant) has no `revocation_endpoint`. Microsoft Graph `POST /users/{id}/revokeSignInSessions` and `POST /me/revokeSignInSessions` invalidate a user's refresh tokens for every application, under Graph permissions the application must hold; that is a per-user sign-out, not a revocation of this application's grant |
| GitHub (OAuth app, runtime driver) | Yes, not RFC 7009 | `DELETE /applications/{client_id}/grant` with basic client authentication and the access token in a JSON body |
| Other runtime OIDC drivers | Depends | RFC 7009 when the issuer's discovery lists `revocation_endpoint` |

Tasselli discards every provider token on purpose. The redirect flow sets
`SaveTokens = false` for fixed providers and for runtime providers, and the
login result carries only the intent and the identity. The native exchange
takes an ID token, never an authorization code, so a native app cannot hand
Tasselli anything that yields a refresh token. The client secret port is
keyed by provider only, so a native client whose OAuth client id differs from
the web client's (an Apple bundle id against an Apple services id) has no way
to get a secret for its own id. And no part of Tasselli calls a revocation
endpoint. A product that must revoke today has to run its own second OAuth
exchange next to Tasselli's, outside its validation, limits and redaction.

## Guide-level explanation

### Terms

- **Provider tokens:** the refresh token and access token a provider's token
  endpoint returns at an authorization code exchange. Not the ID token, which
  Tasselli validates and discards as today.
- **Retention:** whether Tasselli hands a provider's tokens to the host.
  `None` (the default), `Revocation` (only what revocation needs) or
  `ApiAccess` (both tokens, the access token's expiry and the granted
  scopes).
- **Provider account key:** the provider id, issuer and provider subject of
  an external account, the same triple `ILoginProviderLinks` keys links by.
  For a runtime provider the provider id is the namespace's `LinkProviderId`
  and the key also carries the `ExternalAccountNamespace`.
- **OAuth client id:** the client id the tokens were issued to, taken from
  the validated ID token. For a web login it is the provider's `ClientId`;
  for a native login it may be another id, such as an Apple bundle id.
- **Token sink:** a host service that receives provider tokens once, after a
  completed login or link, and stores them as it sees fit.
- **Grant store:** the optional Tasselli store that keeps the revocation
  material of each account, encrypted, and revokes it on erasure and unlink.

### Keep tokens with your own store

```csharp
builder.Services.AddTasselliOidc(
    new OidcProvider("apple", OidcProviderProfile.Apple,
        "com.example.web", publicOrigin)
    {
        TokenRetention = ProviderTokenRetention.Revocation,
        NativeClients =
        [
            new OidcNativeClient("ios", ["com.example.app"])
            {
                NonceMode = OidcNonceMode.Sha256Hex,
                CodeRedemptionClientId = "com.example.app",
            },
        ],
    },
    new OidcProvider("google", OidcProviderProfile.Google,
        googleWebClientId, publicOrigin)
    {
        TokenRetention = ProviderTokenRetention.Revocation,
    });
builder.Services.AddSingleton<IOidcClientSecretSource, AppleSecrets>();
builder.Services.AddScoped<IProviderTokenSink, MyTokenSink>();
```

`MyTokenSink.AcceptAsync` receives a `ProviderTokens` value after each
completed login or link and writes what it needs, encrypted, keyed by the
provider account key and the OAuth client id. `AppleSecrets` implements
both `GetAsync` members of `IOidcClientSecretSource` with
`AppleClientSecret.Create`, one for the services id and one for the bundle
id.

To revoke, the product resolves `IProviderTokenRevocation`:

```csharp
ProviderTokenRevocationResult result = await revocation.RevokeAsync(
    new ProviderTokenRevocationRequest(
        account, oauthClientId, refreshToken,
        ProviderTokenType.RefreshToken),
    ct);
switch (result.Outcome)
{
    case ProviderTokenRevocationOutcome.Revoked:
    case ProviderTokenRevocationOutcome.AlreadyInvalid:
    case ProviderTokenRevocationOutcome.Unsupported:
        await store.DeleteAsync(account, oauthClientId, ct);  // nothing more to do
        break;
    default:
        throw new RetryLaterException();       // Rejected or Unavailable
}
```

### Or let Tasselli keep and revoke them

```csharp
builder.Services.AddTasselliProviderGrantStore(options =>
{
    // options.UnboundLifetime = TimeSpan.FromHours(1);
    // options.DeleteUnrevokedOnErasure = false;
});
```

The grant store is itself an `IProviderTokenSink`. It keeps only the
revocation material, encrypted with the host's secret protector, and binds
each grant to the local subject: when Tasselli identity resolves the login,
or when the product's own completion names the subject (required for
links).
Subject erasure (`ISubjectEraser`) then revokes and deletes the subject's
grants, and `DELETE /auth/identity/login-providers/{providerId}` revokes the
grant of the unlinked provider. The host generates a migration for one new
table.

### Native client sequence

1. The app calls the product's native begin route, as today, and receives
   the challenge id and nonce.
2. It runs the platform sign-in. Sign in with Apple returns an identity token
   and an authorization code in one call. On Android, Google's current SDKs
   split the two: Credential Manager returns the ID token, and a separate
   authorization request (`AuthorizationClient`) returns a server auth code
   for the web client id; the app makes both calls and asks for the `openid`
   scope in the second, or the code exchange returns no ID token and the
   capture is skipped. The code yields a refresh token only at first consent
   unless the app asks to force one (see
   [Offline access](#redirect-flow-capture)).
3. It sends both to the product's native complete route. The product passes
   them to `OidcLoginBridge.CompleteNativeAsync` in `OidcNativeTokenExchange`
   with the new `AuthorizationCode` member.
4. Tasselli validates the ID token, consumes the challenge and runs the
   completion exactly as today. Then, when the native client has a
   redemption client id, Tasselli redeems the code at the provider with that
   client id, validates the returned ID token, checks that it names the same
   person, and calls the sinks.

A missing code, a failed redemption or a failing sink never fails the login.
The person sees no difference; the product sees no tokens for that login and
a counter that says why.

### What the person sees

Nothing new at sign-in. When they delete their account or unlink a provider,
the provider's own security page stops listing the application, for the
providers that support revocation.

## Reference-level explanation

Not implemented: everything below is new unless a path is cited as
existing. Line references are to the 0.35.0 release. Out of scope: refreshing
provider tokens, calling provider APIs, exposing tokens to clients, token
exchange (RFC 8693) and the Kit (see
[Future possibilities](#future-possibilities)).

### Current source boundaries

- Fixed providers: `OidcProvider(Id, Profile, ClientId, PublicOrigin, ...)`
  with an authority fixed per profile
  (`src/Tasselli.Authentication.OpenIdConnect/OidcProvider.cs:6-12`,
  `:60-68`) and opt-in native clients (`:43-44`). Each provider is an ASP.NET
  OIDC scheme (`OidcRegistration.cs:46-57`) configured with PKCE except for
  Apple (`:116`), `SaveTokens = false` (`:119`), a refusal of any front
  channel ID or access token (`:163-173`), the client secret set at code
  exchange from `IOidcClientSecretSource.GetAsync(provider.Id, ...)`
  (`:198-223`), identity read at `OnTokenValidated` (`:224-235`) and the
  completion at `OnTicketReceived`, inside a catch that turns any error into
  a rejected login (`:236-254`). The token call goes through
  `OidcBackchannel`, a plain client with no origin pinning (`:270-288`).
- Contracts: `OidcExternalIdentity` carries validated claims, "never
  provider tokens" (`src/Tasselli.Application/Security/OpenIdConnect/OidcLoginContracts.cs:47-86`);
  `ValidatedOidcLogin(Intent, Identity)` (`:122-128`); the completion is told
  never to return provider credentials (`:152-164`).
  `IOidcClientSecretSource.GetAsync(providerId, ct)` has no client id
  (`:171-177`), and `ConfigurationOidcClientSecretSource` is keyed by
  provider id only (`ConfigurationClientSecrets.cs:46-65`).
  `AppleClientSecret.Create` takes any client id (`AppleClientSecret.cs:14-54`).
- Native flow: `OidcNativeTokenExchange(ChallengeId, Nonce, IdToken)`
  (`OidcNativeContracts.cs:17-24`). `CompleteNativeAsync` validates the
  token, consumes the challenge once, runs the completion and turns every
  non-cancellation error into a rejected login
  (`OidcNativeBridge.cs:64-154`, consume at `:109-115`, catch at `:149-153`).
  A native client lists up to 32 valid audiences (`OidcNativeClient.cs:12-20`)
  and the validator accepts any of them, with `azp` rules for more than one
  (`OidcNativeTokenValidator.cs:37-38`, `:82-104`).
- Runtime providers: a trusted `ExternalProviderDriver` pins token,
  metadata, key and user info origins and endpoints and the token client
  authentication (`ExternalProviderDriver.cs:6-37`); a versioned
  `ExternalProviderDefinition` from the product
  (`ExternalProviderDefinition.cs:7-28`) and a secret per exact binding and
  revision (`:39-46`). The code exchange resolves the binding again and
  refuses a changed one (`ExternalLoginHandlers.cs:32-54`). OIDC and OAuth 2
  handlers both set `SaveTokens = false` (`:72`, `:209`); the OAuth 2 handler
  passes the access token to the identity reader only
  (`:226-250`, `ExternalOAuthIdentityReader.cs:17-55`). Transport roles are
  Metadata, Keys, Token and UserInfo (`ExternalProviderTransport.cs:12-18`),
  each an `ExternalHttpClientFactory` client with pinned origins
  (`:112-131`); the factory refuses redirects, private addresses unless
  allowed, and bodies over 1 MiB, with a 15 second timeout
  (`ExternalHttpClientPolicy.cs:31-45`, `:94-98`, `:162-216`). The account
  namespace hashes into `LinkProviderId` (`ExternalLoginContracts.cs:33-93`).
- Tasselli identity: `TasselliOidcLoginCompletion` resolves the identity
  through `ILoginProviderLinks` and starts a deferred continuation, finished
  by a later request (`src/Tasselli.Authentication.AspNetCore/TasselliOidcLogin.cs:64-158`,
  `:162-240`, `:472-487`); an unlinked identity gets a registration handle
  and the product continues it with `ContinueLoginAsync` (`:392-440`). The
  links port lists, finds and removes links by provider id, issuer and
  subject (`ReauthenticationProviderContracts.cs:30-84`). The unlink route
  calls `UnlinkAsync` and emits `LoginProviderUnlinked`
  (`LoginEndpoints.cs:131-216`), a `SecurityEvent` that carries no provider
  id (`LoginEventContracts.cs:115-129`); observers run after commit and their
  failures are swallowed (`SecurityEventEmitter.cs:18-37`).
- Erasure: `ISubjectEraser` runs participants by stage
  (`src/Tasselli.Application/Security/Erasure/SubjectErasureContracts.cs:37-44`,
  `:82-101`); a participant reports declared stores, is idempotent per
  `ErasureId` and throws on failure, which leaves the run Incomplete for a
  retry (`:118-143`). Participants of one stage run in registration order
  (`src/Tasselli.Authentication/SubjectErasureRegistration.cs:45-53`).
- Secrets and detection: `ISecretProtector` protects text under a
  `SecretProtectionScope` (`src/Tasselli.Application/Security/Secrets/ISecretProtector.cs:6-21`);
  `ISecuritySignalWriter.TryWrite` queues a signal
  (`Detection/SignalContracts.cs:62-66`); rules under `tasselli.` are
  reserved (`SecurityRules.cs:6`).
- The native reauthentication route reads its own body type and builds the
  exchange from three members (`IdentityEndpoints.cs:476-514`).

### Decisions

1. Retention is per provider: `OidcProvider.TokenRetention` for fixed
   providers and `ExternalProviderDriver.TokenRetention` for runtime ones,
   never on the product-supplied definition. Default `None`.
2. Tokens reach the host only through `IProviderTokenSink`, after the
   completion returned, for Login and Link purposes. Reauthentication never
   calls the sinks.
3. Tokens stay in the request: a private `HttpContext.Items` entry in the
   redirect flow, a local in the native flow. Never `AuthenticationProperties`,
   the ticket, a cookie, a DTO, an audit row or a log.
4. The native code is redeemed only after the challenge was consumed and the
   completion returned, with a redemption client id configured at startup
   that the validated token's audience must contain; the returned ID token is
   fully validated and must name the same issuer and subject.
5. Capture never fails a login. Every failure after the completion is
   counted and logged by code, and the sinks are skipped.
6. Secrets per OAuth client id through a new `IOidcClientSecretSource`
   member whose default throws, so no source silently returns the web secret
   for another client.
7. One revocation service. Built-in RFC 7009 for providers with a pinned or
   discovered and pinned endpoint; Apple and Google as fixed profiles of it;
   a keyed `IProviderTokenRevocationAdapter` for anything else;
   `Unsupported` for providers that cannot revoke by design. Outcomes are
   values; nothing claims success that did not happen.
8. Every new outbound call uses `ExternalHttpClientFactory` with endpoints
   pinned at startup.
9. The grant store is a second opt-in and a later delivery phase. It keeps
   revocation material only, one row per account and OAuth client, binds it
   to the local subject, and revokes on erasure (leaving the run Incomplete
   until the provider answers, by default) and on unlink (queued, with
   retries).
10. No new production dependency.

### Retention and the token sink

```csharp
namespace Tasselli.Application.Security.OpenIdConnect;

public enum ProviderTokenRetention
{
    None = 0,        // default: tokens are discarded, as in 0.35.0
    Revocation = 1,  // refresh token, or the access token when there is none
    ApiAccess = 2,   // both tokens, access token expiry, granted scopes
}

/// <summary>The external account the tokens belong to; the key of ILoginProviderLinks.</summary>
public sealed record ProviderAccountKey(
    string ProviderId,   // OidcProvider.Id, or LinkProviderId for a runtime provider
    string Issuer,       // as validated, Google canonical
    string Subject)      // the provider's stable sub or API id
{
    public ExternalAccountNamespace? ExternalAccount { get; init; } // runtime providers only
    public static ProviderAccountKey Of(OidcExternalIdentity identity);
    public static ProviderAccountKey Of(
        ExternalLoginIdentity identity, ExternalLoginProtocol protocol,
        ExternalProviderBinding provider);  // runtime: LinkProviderId and the namespace
    public override string ToString() => "[provider account key]";
}

public enum ProviderTokenType { RefreshToken = 1, AccessToken = 2 }

public enum ProviderTokenOrigin { Redirect = 1, NativeCode = 2 }

/// <summary>Provider tokens of one completed login or link. ToString is redacted; the tokens are methods.</summary>
public sealed class ProviderTokens
{
    internal ProviderTokens(...);
    public ProviderAccountKey Account { get; }
    public string OAuthClientId { get; }
    public OidcLoginPurpose Purpose { get; }          // Login or Link
    public string ContextId { get; }                  // OidcLoginContext.ContextId
    public ProviderTokenOrigin Origin { get; }
    public DateTimeOffset ReceivedAt { get; }
    public AuthenticationSubject? Subject { get; }    // when named through ProviderTokenSubject in this request
    public string? RevealRefreshToken();
    public string? RevealAccessToken();               // ApiAccess, or Revocation without a refresh token
    public DateTimeOffset? AccessTokenExpiresAt { get; } // ApiAccess only
    public ImmutableArray<string> Scopes { get; }     // ApiAccess only: granted, else requested
    public override string ToString() => "[provider tokens]";
}

/// <summary>
/// Scoped, one per request. The completion names the local subject the
/// login or link resolved to; the bridge reads it when it builds
/// ProviderTokens. Tasselli identity sets it on its linked path.
/// </summary>
public sealed class ProviderTokenSubject
{
    public void Set(AuthenticationSubject subject);  // once per request; a different second value throws and leaves no subject
}

/// <summary>
/// Called once per completed login or link of a provider with retention.
/// Runs in the request, after the completion returned; an exception is
/// counted and never fails the login. Store tokens encrypted; never log
/// them or return them to a client.
/// </summary>
public interface IProviderTokenSink
{
    Task AcceptAsync(ProviderTokens tokens, CancellationToken cancellationToken);
}
```

`ProviderTokens` is a class, not a record: no generated `PrintMembers`,
`Deconstruct`, `with` copy or value equality over secrets. Its constructor is
internal, so only Tasselli makes one. The tokens are methods, not
properties, as `MailAccessToken.Reveal()` is, so serializing the value or
destructuring it into a log by mistake writes no token, whatever the
serializer or logger.

A provider with `TokenRetention` other than `None` needs at least one
registered `IProviderTokenSink`; start fails otherwise. With `None`, nothing
below runs and no sink is resolved. Every registered sink is called in
registration order, each with its own exception handling, so a host sink and
the grant store compose. Values are bounded: tokens 1 to 16,384 characters
with no control characters, at most 64 scopes of the existing scope grammar
(`OidcProvider.cs:140-145`); a value outside the bounds drops that member and
counts `invalid`.

When retention is `Revocation`, the sink receives the refresh token, or,
when the provider issued none, the access token only if the response had no
`expires_in` (a GitHub OAuth app token that does not expire). A short-lived
access token is no revocation material: once it expires the provider
answers the revocation as an invalid token, so it is dropped and counted
`no-token`. With `ApiAccess` the sink receives what the token endpoint
returned. A response with nothing to deliver calls no sink, so a returning
Google user, whose code exchange carries no refresh token, never reaches a
`Revocation` sink and cannot overwrite the stored one. An `ApiAccess` sink
can receive tokens without a refresh token for the same reason and must keep
the refresh token it already holds; the guide says so.

#### When the sinks run

| Flow | Purpose | Sinks run |
| --- | --- | --- |
| Redirect, fixed or runtime | Login, Link | After `IOidcLoginCompletion.CompleteAsync` or `IExternalLoginCompletion.CompleteAsync` returned, before the redirect |
| Native, fixed | Login, Link | After the completion returned and the code, if any, was redeemed |
| Any | Reauthenticate | Never |
| Any | Completion threw | Never; the tokens are dropped |

"Completed" means the product's completion accepted the identity, not that
a session exists: with Tasselli identity the session is issued by the finish
route, possibly after a second factor, and an unlinked identity first goes
through registration. The sink receives tokens for those cases too, keyed by
the provider account key, and `Subject` is set only when the completion
named one through `ProviderTokenSubject` in this request.

`ProviderTokenSubject` lives in `Tasselli.Application`, because the
AspNetCore and OpenIdConnect packages do not reference each other and both
need it; `AddTasselliOidc` and `AddTasselliExternalProviders` register it
scoped. `TasselliOidcLogin.ContinueAsync` (`TasselliOidcLogin.cs:162-240`)
gains a step that sets it to the resolved subject; nothing records a subject
in 0.35.0. Tasselli identity handles Login contexts only and refuses Link
(`TasselliOidcLogin.cs:91-95`, `:467-487`), and `OidcLoginContext` carries no
subject (`OidcLoginContracts.cs:24-33`), so a product completion that links
an account must call `ProviderTokenSubject.Set` itself; the guide says so
and the grant store depends on it (see [The grant store](#the-grant-store)).
A product that needs tokens only for accounts that finish signing in
correlates by `ContextId`, or uses the grant store.

Reauthentication is left out because it proves a recent login to an
existing link; a refresh token obtained there adds nothing the login did not
give, and the native reauthentication route keeps its body as it is.

### Redirect flow capture

Fixed providers: when `TokenRetention` is not `None`, the `OnTokenValidated`
handler (`OidcRegistration.cs:224-235`) also reads
`TokenValidatedContext.TokenEndpointResponse` (refresh token, access token,
`expires_in`, `scope`) into a private `CapturedTokens` object in
`HttpContext.Items`, under a key object like the identity key
(`OidcLoginBridge.cs:21`, `:121`). The client id is `provider.ClientId`, the
audience the code flow already requires (`OidcTokenRules.ValidateCodeFlow`).
`OidcLoginBridge.CompleteAsync` (`:128-209`) takes the entry after
`completion.CompleteAsync` returned, removes it from `Items`, and calls the
sinks in a guarded block of its own, so an error there does not reach the
catch at `OidcRegistration.cs:243-253`. A `finally` there removes the entry
on every path through `CompleteAsync`. `OnRemoteFailure`
(`OidcRegistration.cs:255-262`) does not pass through it, so that handler
removes the entry too; in any case the item dies with the request.

Runtime providers: the OIDC handler does the same at its `OnTokenValidated`
(`ExternalLoginHandlers.cs:146-169`); the OAuth 2 handler reads
`OAuthCreatingTicketContext.RefreshToken`, `AccessToken`, `ExpiresIn` and the
token response `scope` at `OnCreatingTicket` (`:226-250`). The client id is
`definition.ClientId`. `ExternalLoginBridge.CompleteAsync` calls the sinks
after `_completion.CompleteAsync` (`ExternalLoginBridge.cs:393-396`).

`SaveTokens` stays `false` everywhere, and the front channel refusal of
tokens (`OidcRegistration.cs:163-173`) stays: tokens come only from the back
channel token response, after the ID token in the same response validated.

Offline access. Apple returns a refresh token at every code exchange.
Microsoft returns one when `Scopes` include `offline_access`, which hosts can
already configure, but Microsoft has no revocation (see
[Revocation](#revocation)). Google returns one only with the authorization
parameter `access_type=offline`, which `OidcProvider` cannot send today. A
Google provider with any retention other than `None` adds
`access_type=offline` to the authorization request, except for a
reauthentication, which sends neither `access_type` nor `prompt=consent`
since it never captures tokens: Google's access token
expires within the hour, so only the refresh token can be revoked later
(Google documents that revoking an access token also revokes its refresh
token, but that needs a live access token).

Google issues a refresh token only when the user grants consent, not at
every code exchange: a returning user who consented before gets none. So
enabling retention on an existing Google provider captures nothing for
people who already signed in (see [Migration notes](#migration-notes)).
`OidcProvider.ForceRefreshToken` (default `false`, Google profile only) adds
`prompt=consent` to the redirect request, which shows Google's consent
screen at every login: a visible cost, so it stays opt-in. For native apps
the equivalent is the app's own request to force a refresh-token code in
Google's authorization SDK; Tasselli cannot set it from the server.

PKCE stays as it is: on for Google and Microsoft, off for Apple, per
definition for runtime providers.

### Native code redemption

```csharp
public sealed record OidcNativeTokenExchange(
    string ChallengeId, string Nonce, string IdToken)
{
    /// <summary>Optional single-use authorization code from the platform SDK. Never logged.</summary>
    public string? AuthorizationCode { get; init; }  // new
    public override string ToString() => "[native OIDC token exchange]";
}

public sealed record OidcNativeClient(string Id, ImmutableArray<string> ValidAudiences)
{
    // existing members ...
    /// <summary>
    /// The OAuth client id that redeems AuthorizationCode: an Apple bundle id,
    /// or Google's web client id. Null (default): codes are not redeemed.
    /// Must be one of ValidAudiences. Apple and Google profiles only.
    /// </summary>
    public string? CodeRedemptionClientId { get; init; }  // new
}
```

`AuthorizationCode` is an init member, so the positional constructor and
existing callers are unchanged. It is bounded like the redirect code: 1 to
4,096 characters, no control characters, else the code is ignored and
counted `invalid` (the login goes on, since the code is auxiliary).

`CompleteNativeAsync` keeps its order and adds one step after it:

1. Validate the ID token, read the identity, consume the challenge, run the
   completion: unchanged (`OidcNativeBridge.cs:87-148`). Any error here is a
   rejected login, as today.
2. If the provider's retention is `None`, the client has no
   `CodeRedemptionClientId`, the purpose is Reauthenticate, or no code was
   sent: stop. If the validated token's audiences do not contain
   `CodeRedemptionClientId`: count `audience-missing` and stop. This is a
   configuration gap, not an attack, so it has its own outcome.
3. Redeem the code at the profile's pinned token endpoint, outside the
   existing catch:
   - `grant_type=authorization_code`, `code`, `client_id` =
     `CodeRedemptionClientId`, and `client_secret` from the secret source for
     that client id. No `redirect_uri`: Apple and Google both answer 200
     without one in the interop vectors (see
     [Unresolved questions](#unresolved-questions)). No `code_verifier`: the
     platform SDK holds none for a server.
   - Budget: 10 seconds, through a token source of its own, not linked to
     `RequestAborted`: the completion already returned, and a code the
     provider redeemed is a live grant, so a client that disconnects must
     not keep its tokens from the sinks. The step catches a cancellation
     caused by its budget, counts it `unavailable` and goes on.
4. Validate the returned ID token with the provider's validation parameters
   (signature from the cached discovery keys, issuer, lifetime, RS256, the
   payload rules of `OidcTokenRules.ValidatePayload`), with the valid
   audience set to that client id. Require its `iss` (Google canonical) and
   `sub` to equal the identity of step 1. For Apple the nonce is required
   and must equal the expected value of step 1: the interop vectors show
   that Apple repeats the nonce of the authorization request in the ID
   token of the code exchange. For Google it is not required, since the
   native vectors show none in the ID token of a native code; when present
   it must equal the expected value, and an `azp`, when present, must equal
   the web client id. A response without an ID token is refused and
   counted `no-id-token`: Google returns one only when the authorization
   requested `openid`, which the guide tells apps to do.
5. Call the sinks with `Origin = NativeCode`.

A failure in steps 3 to 5 is counted with its outcome, logged with a code
and the provider id only (a returned ID token that fails any check of step 4
other than the `iss` and `sub` comparison counts `invalid`), and ends the capture; the completion already
happened and stays. A mismatching `iss` or `sub` also writes the signal
`tasselli.provider-token.subject-mismatch`. The redemption uses the
provider's code once; a second redemption of the same code is refused by the
provider and counted `rejected`.

The client id is trusted configuration, never request data and never
picked from the token: `OidcNativeClient.Id` is a Tasselli-local name, a
client may list up to 32 audiences, and the validator requires `aud` and
checks every value (`OidcNativeTokenValidator.cs:93-104`), so "the token's
audience" is not one value. `CodeRedemptionClientId` names it once, start
checks it is in `ValidAudiences`, and the token must carry it. For Apple it
is the bundle id, which is why a secret per client id is needed. For Google
it is the web client id the app names as server client id, so it equals
`provider.ClientId` and the existing secret works, as the iOS and Android
vectors confirm.

Start fails when `CodeRedemptionClientId` is set on a Microsoft provider:
a public native client's code is bound to a PKCE verifier the app keeps, and
the server cannot redeem it. It also fails on a Google provider when it
differs from `provider.ClientId`: a wrong but existing client burns the
code. Runtime providers have no native flow.

### Client secrets per OAuth client id

```csharp
public interface IOidcClientSecretSource
{
    Task<string> GetAsync(string providerId, CancellationToken cancellationToken);

    /// <summary>
    /// Since 0.36.0: the secret of oauthClientId, an OAuth client of providerId
    /// other than OidcProvider.ClientId (an Apple bundle id). The default
    /// throws NotSupportedException.
    /// </summary>
    Task<string> GetAsync(
        string providerId,
        string oauthClientId,
        CancellationToken cancellationToken) =>
        throw new NotSupportedException(
            "This OIDC client secret source has no secret per client id.");
}
```

Tasselli calls the existing member when the OAuth client id equals
`provider.ClientId`, and the new member otherwise. The default throws instead
of forwarding to the existing member: for Apple, forwarding would sign a
client secret JWT for the services id and send it with the bundle id, which
the provider refuses, and for other providers it would send one client's
secret as another's. A throw is counted `secret-unavailable` and skips the
capture or answers `Unavailable` for a revocation. A revocation for a fixed
provider whose stored OAuth client id is neither `provider.ClientId` nor the
`CodeRedemptionClientId` of one of its native clients answers `Unsupported`
before any secret is asked for, when the revocation authenticates the client
(Apple, or a keyed adapter): the client was removed from configuration and
can never authenticate again, the same structural rule as a changed runtime
client id. Without it the row would answer `Unavailable` forever and keep
erasure Incomplete. Google takes the token alone, so its revocation is sent
whatever the stored client id. A fixed provider id that this host does not
configure answers `Unavailable`: another host, or a later configuration,
may still revoke it. Existing implementations compile and behave as
before.

`ConfigurationOidcClientSecretSource` gains a second map,
`OidcClientSecretOptions.ClientSecretsByClient`, a dictionary of provider id
to a dictionary of OAuth client id to secret, read by the new member under
the same validation (`ConfigurationClientSecrets.cs:173-176`). Apple
secrets are short-lived JWTs, so Apple hosts keep implementing the source
with `AppleClientSecret.Create`, now once per client id.

Runtime providers keep `IExternalProviderSecretSource` keyed by the exact
binding (`ExternalProviderDefinition.cs:39-46`); they have one client per
definition and no native flow.

### Revocation

```csharp
public sealed class ProviderTokenRevocationRequest
{
    public ProviderTokenRevocationRequest(
        ProviderAccountKey account,
        string oauthClientId,
        string token,
        ProviderTokenType type);
    public ProviderAccountKey Account { get; }
    public string OAuthClientId { get; }
    public ProviderTokenType Type { get; }
    public string RevealToken();
    public override string ToString() => "[provider token revocation request]";
}

public enum ProviderTokenRevocationOutcome
{
    Revoked = 1,         // the provider accepted the request
    AlreadyInvalid = 2,  // the provider answered invalid_token: expired, revoked or unknown
    Unsupported = 3,     // the provider cannot revoke by design, or the token's client can no longer authenticate
    Rejected = 4,        // the provider refused the request (client authentication, malformed request)
    Unavailable = 5,     // network failure, timeout, 5xx, 429, secret unavailable, provider not configured here, account key mismatch: retry later
}

public sealed record ProviderTokenRevocationResult(ProviderTokenRevocationOutcome Outcome)
{
    /// <summary>The OAuth error code from the response, [a-z0-9_.-], at most 64; never the description.</summary>
    public string? ProviderError { get; init; }
    /// <summary>From Retry-After on 429 and 503, at most one day.</summary>
    public TimeSpan? RetryAfter { get; init; }
}

/// <summary>Registered by AddTasselliOidc and AddTasselliExternalProviders. Never throws for a provider answer.</summary>
public interface IProviderTokenRevocation
{
    Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationRequest request,
        CancellationToken cancellationToken);
}
```

The request, result, outcome, `ProviderTokens`, the sink,
`IProviderTokenRevocation` and `IProviderGrantStore` live in
`Tasselli.Application.Security.OpenIdConnect`, so the identity routes in
`Tasselli.Authentication.AspNetCore` and the grant store in
`Tasselli.Authentication.EntityFrameworkCore`, which do not reference the
OpenIdConnect package, can call them. The OpenIdConnect package supplies
the one implementation of `IProviderTokenRevocation`, registered with
`TryAdd` by both `AddTasselliOidc` and `AddTasselliExternalProviders`; it
serves fixed and runtime providers alike when both are registered.

`IProviderTokenRevocation` is the one call a host makes. It resolves the
provider from the request's account key and picks a strategy:

| Provider | Strategy | Endpoint | Client authentication |
| --- | --- | --- | --- |
| Fixed, a keyed `IProviderTokenRevocationAdapter` registered for its id | Host adapter | Host's | Host's |
| Fixed, Apple | RFC 7009 | `https://appleid.apple.com/auth/revoke`, pinned | `client_secret_post`: `client_id` = the request's client id, `client_secret` from the secret source for it |
| Fixed, Google | RFC 7009 | `https://oauth2.googleapis.com/revoke`, pinned | None (Google's endpoint takes the token alone) |
| Fixed, Microsoft | None | | answers `Unsupported` |
| Runtime, a keyed `IProviderTokenRevocationAdapter` registered for its driver id | Host adapter | The driver's `RevocationOrigins`, and `RevocationEndpoints` when set | Host's, with the binding's secret |
| Runtime, driver with `RevocationEndpoints` | RFC 7009 | Discovery `revocation_endpoint` (OIDC) or `definition.RevocationEndpoint` (OAuth 2), which must equal a pinned entry | `driver.RevocationAuthentication` |
| Runtime, otherwise | None | | answers `Unsupported` |

The fixed endpoints are constants per profile, like the authority
(`OidcProvider.cs:60-68`). Apple's and Google's discovery documents list the
same values today; Tasselli does not read them for fixed profiles, so a
changed discovery document cannot redirect a token.

The RFC 7009 request is a form POST of `token` and `token_type_hint`
(`refresh_token` or `access_token`) plus the client authentication, through
an `ExternalHttpClientFactory` client pinned to the one endpoint. Google's
request carries `token` only: no hint and no client authentication. Any 2xx
is `Revoked` (RFC 7009 answers 200 for an invalid token too). A 400 with
`invalid_token` is `AlreadyInvalid`: Google answers an already revoked token
with 400 `invalid_token` ("Token is not revocable.") and an unknown token
with 400 `invalid_token`, as recorded in its interop vectors, and an expired
or already revoked token must end the work rather than block it. `invalid_grant` is `Rejected`, not
`AlreadyInvalid`: RFC 6749 section 5.2 also uses it for a grant issued to
another client, so treating it as "nothing left" could delete the material
of a live grant after a client id mix-up. A profile may map it otherwise
only when its interop vectors show the provider's answer for a revoked
token and for a wrong client. Any other 400 or 401 with an OAuth error,
`unsupported_token_type` included, is `Rejected` with that error code, and
any other 4xx, such as 403 or 404, is `Rejected` with no code; 429,
503 and any other 5xx, a timeout or a network error are `Unavailable`; a
redirect is refused by the factory and is `Unavailable`. The response body
is read only for the `error` member, at most 1 MiB, and is never logged.

Apple, as recorded in the interop vectors (2026-12-17, Apple production):
`/auth/revoke` answers 200 with an empty body for an unknown token, for an
already revoked token, and for a live token sent with a wrong client id that
exists in the same developer team; in the last case the token stays live. A
live token sent with a client id that does not exist answers 400
`invalid_client`, which is `Rejected`. So `AlreadyInvalid` never occurs for
Apple, and `Revoked` means that Apple accepted the request, not that a grant
ended. Revocation is only as correct as the client id it sends, which is why
`ProviderTokens.OAuthClientId` is always the exact issuing client, set by
Tasselli from configuration (`provider.ClientId` for the redirect flow, the
native client's `CodeRedemptionClientId` for a redeemed code) and never from
the request or the token. A host that stores tokens itself must store that
value unchanged. Revoking either the access token or the refresh token of a
grant ends both. Revocation ends the authorization of every client grouped
under the same primary App ID, in both directions: revoking the web
(services id) grant removed the app from the person's list of apps using
Sign in with Apple, and revoking one native (bundle id) refresh token ended
a second native grant and the web grant of the same person. Tasselli still
revokes each client's grant on its own: a second call costs one request and
Apple answers 200 for a token that is already revoked.

A native (bundle id) code exchanged with the services id answers 400
`invalid_grant` ("client_id mismatch") and does not spend the code; the
redeemed ID token of a native code carries the nonce the app sent, which is
the hashed value when the client's `NonceMode` is `Sha256Hex`, so the
redemption compares it in the client's nonce mode. A native code exchange
answers the same with `redirect_uri` empty or omitted; Tasselli omits it.

Google, as recorded in the interop vectors (2026-12-17, a Google Workspace
account, web client only): `/revoke` answers 200 with an empty JSON object
for a live refresh or access token, 400 `invalid_token` for an already
revoked or unknown token. Revoking either token ends the whole authorization
of that user for that client: the access token, the refresh token, and the
tokens of earlier code exchanges of the same user and client; the next
authorization shows the first consent screen again. An expired access token
was not tried.

Runtime providers resolve their current definition through
`IExternalProviderSource.GetAsync(new(namespace.TenantId,
namespace.ProviderId))`. A request whose account key `ProviderId` is not
the namespace's `LinkProviderId`, or whose `Issuer` is not the definition's
`Issuer`, answers `Unavailable` and sends nothing: no discovery, secret or
revocation request. Revocation proceeds only when that definition has the
namespace's driver id and client namespace, and, when the revocation
authenticates the client (a keyed adapter, or `RevocationAuthentication`
other than `None`), its `ClientId` equals the request's client id; then the
secret of the current binding and
revision is used, as the code exchange does (`ExternalLoginHandlers.cs:32-54`).
A rotated secret of the same client still revokes. A missing definition or
a missing driver answers `Unavailable`: it may be a configuration gap or a
source outage, and the material must survive until someone looks. A
definition whose `ClientId` changed answers `Unsupported` when the client
authenticates: the old client can never authenticate again, which makes it
structural for that token. A driver with `RevocationAuthentication = None`
sends the token alone, so a rotated client's token is still revoked. A
disabled definition still revokes, so disabling a provider does not stop
clean-up; a source that returns `null` for disabled providers therefore
gives `Unavailable` (see Unresolved questions). `Unsupported` is kept for
these structural cases only: Microsoft, a driver with no revocation, a
changed or removed client id that would have to authenticate.

The host adapter:

```csharp
namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>Keyed by fixed provider id or runtime driver id. Trusted startup code.</summary>
public interface IProviderTokenRevocationAdapter
{
    Task<ProviderTokenRevocationResult> RevokeAsync(
        ProviderTokenRevocationContext context,
        CancellationToken cancellationToken);
}

/// <summary>Server-only; never expose it to client JSON or logs.</summary>
public sealed class ProviderTokenRevocationContext
{
    public ProviderTokenRevocationRequest Request { get; }
    public ExternalProviderDefinition? Definition { get; }  // runtime providers
    public HttpClient Client { get; }                       // pinned to the driver's revocation origins, and endpoints when listed
    public Task<string> ClientSecretAsync(CancellationToken cancellationToken);
    public override string ToString() => "[provider token revocation context]";
}
```

It follows the identity reader pattern (`ExternalOAuthIdentityReader.cs:7-55`,
resolved keyed at `ExternalLoginHandlers.cs:233-236`). A GitHub driver, for
example, registers an adapter that sends `DELETE
https://api.github.com/applications/{client_id}/grant` with basic
authentication and `{"access_token": ...}`. GitHub documents 204 on success
and 422 for a validation failure; the adapter maps 204 to `Revoked` and 422
to `Rejected`. What GitHub answers for an already deleted grant is not
documented, so a sample that maps 404 to `AlreadyInvalid` must say it was
observed, not specified. The path holds the client id, so such a driver
lists `RevocationOrigins` and leaves `RevocationEndpoints` empty:
origin-only pinning is allowed when a keyed adapter is registered, and the
built-in RFC 7009 strategy always needs exact endpoints. Tasselli ships no
GitHub adapter; the runtime guide shows one. An exception from an adapter
is `Unavailable`.

`ExternalProviderDriver` gains:

```csharp
public enum ExternalClientAuthentication
{
    ClientSecretPost, ClientSecretBasic,
    None,  // new: revocation only
}

public ProviderTokenRetention TokenRetention { get; init; }                  // None
public ImmutableArray<Uri> RevocationEndpoints { get; init; } = [];          // exact
public ImmutableArray<Uri> RevocationOrigins { get; init; } = [];
public ExternalClientAuthentication RevocationAuthentication { get; init; }  // ClientSecretPost
public bool AllowUnrevocableRetention { get; init; }
```

The existing `ExternalClientAuthentication` enum
(`ExternalProviderDriver.cs:6-10`) gains `None` instead of a second enum
with the same two values. Driver validation keeps refusing `None` for
`ClientAuthentication`, the token endpoint's (`ExternalLoginRegistration.cs:54`
checks `Enum.IsDefined` today and gains that rule); only
`RevocationAuthentication` accepts it. The new lists follow the existing
driver list rules: at most 32 entries each, HTTPS origins with no path,
endpoints inside their origins (`ExternalLoginRegistration.cs:55-80`).

and `ExternalProviderDefinition` gains `Uri? RevocationEndpoint` for OAuth 2
definitions, validated against the driver as `TokenEndpoint` is. The
transport gains a `Revocation` destination
(`ExternalProviderTransport.cs:12-18`) built from those lists. Today
`ExternalConfigurationRetriever` checks the discovered authorization and
token endpoints against the driver's origins and throws on a mismatch, which
fails the login (`ExternalProviderTransport.cs:244-257`). The discovered
revocation endpoint, read from the typed
`OpenIdConnectConfiguration.RevocationEndpoint` member of IdentityModel, is
handled differently: it is not checked during login, and the revocation
strategy uses it only when it equals an entry of `RevocationEndpoints`; any
other value answers `Unavailable` and is counted, and the login path never
fails because of it. Start fails when a driver has retention but neither
`RevocationEndpoints` nor a keyed adapter, unless
`AllowUnrevocableRetention` is set, which logs a warning at start instead.
Fixed providers and drivers share the key space of
`IProviderTokenRevocationAdapter`, so start also fails when a fixed provider
id equals a driver id and either keeps tokens or a keyed adapter is
registered for that id: the adapter of one would receive the tokens and the
client secret of the other. The check is added only when an id is both.

### The grant store

This is a second layer with its own delivery phase (see
[Delivery plan](#delivery-plan)). Nothing in the sections above depends on
it.

```csharp
public static IServiceCollection AddTasselliProviderGrantStore(
    this IServiceCollection services,
    Action<ProviderGrantStoreOptions>? configure = null);

public sealed class ProviderGrantStoreOptions
{
    public TimeSpan UnboundLifetime { get; set; } = TimeSpan.FromHours(1);  // 5 minutes to 1 day
    public bool DeleteUnrevokedOnErasure { get; set; }                       // false
    public int MaximumUnlinkAttempts { get; set; } = 12;                     // 1 to 100
}

/// <summary>Registered by AddTasselliProviderGrantStore.</summary>
public interface IProviderGrantStore
{
    /// <summary>Bind every client row of the account to subject; for registrations finished outside Tasselli identity.</summary>
    Task BindAsync(ProviderAccountKey account, AuthenticationSubject subject, CancellationToken cancellationToken);

    /// <summary>Queue revocation of the subject's rows of providerId, or of every provider when null, and wake the pruner.</summary>
    Task QueueRevocationAsync(AuthenticationSubject subject, string? providerId, CancellationToken cancellationToken);

    /// <summary>For hosts that refresh tokens themselves: replace the stored material of one client.</summary>
    Task ReplaceAsync(ProviderAccountKey account, string oauthClientId, string token, ProviderTokenType type, CancellationToken cancellationToken);
}
```

The store lives in `Tasselli.Authentication.EntityFrameworkCore`, needs
`AddTasselliIdentity`, an `ISecretProtector` and `IProviderTokenRevocation`
(checked at start), and registers itself as an `IProviderTokenSink` and a
subject erasure participant. Its pruning work sits in
`Tasselli.Authentication` and runs from a hosted service in
`Tasselli.Authentication.AspNetCore`, the split the access work uses
(`AccessHostedService.cs:27-53`), started only when an
`IProviderGrantStore` is registered. The registration, binding and unlink
call sites resolve `IProviderGrantStore` with `GetService` and do nothing
when it is absent.

Rows. One row per authority, provider account key and OAuth client id. One
Apple account signed in on the web (services id) and in the app (bundle id)
has two grants at Apple, one per client, and both must be revoked; keying by
account alone would let the second login replace the first row and leave a
live grant behind. A row holds the refresh token, or the access token when
there was none, protected with `ISecretProtector` under the scope
`(authority, ["tasselli", "provider-grant", providerId])`; the token type;
the runtime namespace when there is one; the bound subject key, or none;
the purpose that created it; received and next-attempt instants; a state
(`Active`, `PendingRevocation`) and an attempt count. The store keeps no
access token for API use; hosts that need one use their own sink.

Replacement. A new login for the same account and client replaces that
row's material and never revokes the replaced token: Google revokes the
whole grant on any revocation, and Apple's revocation is understood to end
the user's authorization for the client (to be confirmed, see Unresolved
questions), so revoking the old token could end the new one. When the new
tokens carry no subject and the row is already bound, the binding is kept:
a later login through a product completion that does not name the subject
must not turn a bound row into one the pruner would revoke.

Binding. A row is bound at write time when `ProviderTokens.Subject` is set
(the linked Tasselli identity path, or a product completion that called
`ProviderTokenSubject.Set`), by `ContinueLoginAsync` after a registration
(`TasselliOidcLogin.cs:392-440`), and by `BindAsync`.

- Login tokens with no subject are kept unbound: the identity may still be
  registered. A Login row still unbound after `UnboundLifetime` is revoked
  and deleted by the pruner: the person never finished, and an unowned
  grant is what this feature exists to avoid.
- Link tokens with no subject are not stored, counted
  `tasselli.provider_grants.unbound_link`, and logged once per provider and
  hour. A link always happens for a known subject, and the product's
  completion knows it; storing the row unbound would leave a choice between
  revoking a grant the product just linked and keeping a grant nobody
  owns. Refusing makes the gap visible at the first link in testing, and
  the guide states that a product Link completion must call
  `ProviderTokenSubject.Set`.

Erasure. A participant named `tasselli.provider-grants`, store
`provider_grants`, at stage Product, revokes every row bound to the
subject, every client of every account. A row whose outcome is `Revoked` or
`AlreadyInvalid` is deleted. A row whose outcome is `Unsupported` is deleted
and `Authentication.ProviderGrantAbandoned` is written, since nothing was
revoked. `Rejected` and `Unavailable` keep the row. The participant does not
throw for them: it reports `SubjectErasureOutcome.Partial` with `Pending`
set to the rows kept and `RerunAfter` set to the longest provider
`RetryAfter`, at least 5 minutes (`SubjectErasureContracts.cs:159-172`,
`:225`, `:240`). The run is Incomplete and the product reruns it with the
same `ErasureId`. Throwing would report `Failed`, and with
`SubjectErasureOptions.StopProductsAfterFailure` on that would hold back
every later product participant (`SubjectErasureContracts.cs:255-262`,
`SubjectEraser.cs:756-767`) for a provider outage that concerns only this
store; `Partial` leaves the other participants running and still owes a
rerun. Registering as an `ISubjectErasureStore` was considered and rejected:
those stores run inside the identity stage, which should not wait on
outbound calls. A host that prefers a complete run over a provider outage
sets `DeleteUnrevokedOnErasure`; the rows are then deleted, the audit code
`Authentication.ProviderGrantAbandoned` is written and the report counts
them as deleted. Because rows are bound to the subject, the participant
does not depend on product link rows still existing.

Unreadable rows. A row whose `Unprotect` fails (a lost or revoked Data
Protection key) can never be revoked. Only erasure deletes it, because the
subject is going away anyway: it writes `Authentication.ProviderGrantAbandoned`
and the signal `tasselli.provider-token.abandoned`, and reports the row as
`Deleted` only (`Unreadable` in the erasure contract means rows that were
left, and forces Incomplete). The pruner never deletes an unreadable row: it
logs it and raises the signal, so a node with a misconfigured or unshared
key ring cannot destroy revocation material that other nodes can still
read.

Unlink. After `UnlinkAsync` returned true and the event was emitted
(`LoginEndpoints.cs:180-209`), the route calls `QueueRevocationAsync(subject,
providerId)`, which marks the subject's rows of that provider
`PendingRevocation` and wakes the pruner. The route makes no outbound call
and its answer does not change; the unlink already committed. The pruner
revokes with backoff (1 minute doubling to 6 hours) up to
`MaximumUnlinkAttempts`, then writes `Authentication.ProviderGrantAbandoned`
and deletes the row. `SecurityEvent` gains an init member `ProviderId`, set
on `LoginProviderUnlinked`, so a product that keeps its own tokens can
revoke from an observer.

Pruner. One hosted loop per node, every 5 minutes or when woken, taking at
most 100 rows per pass. Each pass creates a DI scope, so a scoped
`IOidcClientSecretSource`, `IExternalProviderSource` or adapter resolves as
in a request. A node claims a row by a conditional update of its
next-attempt instant before calling the provider, so two nodes do not
revoke the same row in one pass; a double revocation would be harmless
anyway, since RFC 7009 answers 200 for an already revoked token. Every row
deleted without `Revoked` or `AlreadyInvalid` writes
`Authentication.ProviderGrantAbandoned`.

### Options and registration

| Where | Member | Default | Bounds |
| --- | --- | --- | --- |
| `OidcProvider` | `TokenRetention` | `None` | enum |
| `OidcProvider` | `AllowUnrevocableRetention` | `false` | |
| `OidcProvider` | `ForceRefreshToken` | `false` | Google profile only |
| `OidcNativeClient` | `CodeRedemptionClientId` | `null` | one of `ValidAudiences`; Apple and Google profiles, Google only with `provider.ClientId`; provider retention not `None` |
| `ExternalProviderDriver` | `TokenRetention` | `None` | enum |
| `ExternalProviderDriver` | `RevocationEndpoints`, `RevocationOrigins` | empty | at most 32 each, the existing driver list rules |
| `ExternalProviderDriver` | `RevocationAuthentication` | `ClientSecretPost` | enum, `None` allowed |
| `ExternalProviderDriver` | `AllowUnrevocableRetention` | `false` | |
| `ExternalProviderDefinition` | `RevocationEndpoint` | `null` | must equal a driver entry |
| `OidcClientSecretOptions` | `ClientSecretsByClient` | empty | the secret rules of `ClientSecretRegistration.Valid` |
| `ProviderGrantStoreOptions` | see above | | |

Start fails when:

- a provider or driver has retention and no `IProviderTokenSink` is
  registered;
- `CodeRedemptionClientId` is set on a client whose provider has retention
  `None` or a Microsoft profile, differs from `ClientId` on a Google
  provider, or is not one of its `ValidAudiences`;
- `ForceRefreshToken` is set on a provider that is not Google, or whose
  retention is `None`;
- a fixed Microsoft provider has retention `Revocation` (nothing it keeps
  could be revoked) unless `AllowUnrevocableRetention` is set on it;
- a revocation list or endpoint is invalid, or `RevocationEndpoints` is
  empty while no keyed adapter is registered for a driver that lists only
  origins;
- `AddTasselliProviderGrantStore` is called without its dependencies, or,
  when Tasselli identity signs in with an external provider, with an
  `UnboundLifetime` less than five minutes longer than
  `TasselliIdentityOptions.OidcRegistrationLifetime`: an unbound Login grant
  must outlive the registration handle that can still bind it.

### Wire changes

None on Tasselli routes. The native login routes belong to the product; a
product that wants native capture adds an `authorizationCode` member to its
own body and passes it in `OidcNativeTokenExchange.AuthorizationCode`. The
native reauthentication route (`IdentityEndpoints.cs:476-514`) keeps its
body, since reauthentication never captures. The unlink route answers as
before. `/state` does not change. No provider token is ever written to a
response.

Outbound, new: the native code redemption to Apple's and Google's token
endpoints, and revocation requests to the endpoints listed above.

### Errors

No new HTTP error code: capture never fails a login, and revocation results
are values. New failures are configuration errors at start
(`InvalidOperationException` or `ArgumentException`, as the existing
provider validation throws). `IProviderTokenRevocation.RevokeAsync` throws
only for a null or out-of-bounds request (`ArgumentException`) and for
cancellation; every provider, network and secret failure is an outcome.

### Audit, detection and metrics

The OpenIdConnect package has no audit store, so capture and revocation
through `IProviderTokenRevocation` write no audit row; a host sink that
stores tokens audits in its own store. The grant store writes
`authentication_audit` codes, code-only and chained like the others, with
the subject when bound: `Authentication.ProviderGrantStored`,
`Authentication.ProviderGrantRevoked`,
`Authentication.ProviderGrantRevocationFailed` (each failed attempt of an
erasure or unlink revocation) and `Authentication.ProviderGrantAbandoned`.
A binding that passes a row to a subject writes
`Authentication.ProviderGrantStored` keyed to the new subject.

Signals, under the reserved prefix, written through `ISecuritySignalWriter`
when one is registered:

| Rule | Severity | When |
| --- | --- | --- |
| `tasselli.provider-token.subject-mismatch` | High | A native code redeemed to an ID token whose issuer or subject differs from the validated one: a code injected from another account |
| `tasselli.provider-token.revocation-rejected` | Medium | A provider rejected a revocation's client authentication (`invalid_client`); once per provider and hour |
| `tasselli.provider-token.abandoned` | Medium | The grant store deleted a grant it did not revoke (`Unsupported`, unreadable in erasure, unlink attempts exhausted, or `DeleteUnrevokedOnErasure`), or the pruner found a row it cannot read |

Counters on the `Tasselli.Authentication` meter:

- `tasselli.provider_tokens.captures{origin,outcome}`, origin `redirect` or
  `native-code`, outcome `delivered`, `no-token`, `no-id-token`, `invalid`,
  `rejected`, `mismatch`, `audience-missing`, `secret-unavailable`,
  `unavailable` or
  `sink-failed`;
- `tasselli.provider_tokens.revocations{strategy,outcome}`, strategy
  `rfc7009`, `adapter` or `none`, outcome the five result values;
- `tasselli.provider_grants.pending`, an up-down counter of rows in
  `PendingRevocation`;
- `tasselli.provider_grants.unbound_link`, Link tokens the grant store
  refused for want of a subject.

Tags never carry a provider id, client id, subject, token or error
description. Logs name the provider id and an outcome code, through
`LoggerMessage` like `OidcRegistration.cs:355-363`; no exception text from
IdentityModel or `HttpClient` is logged, since it can quote a response
body.

### Limits

- Native redemption: one per consumed challenge, 10 seconds; the challenge
  is single use and expires in 5 minutes (`OidcLoginBridge.cs:22`).
- Revocation: the factory's 15 second timeout and 1 MiB bound per request;
  no retry inside `RevokeAsync`. Retries are the caller's, or the pruner's
  with its backoff.
- Sinks: each called with a 10 second budget of its own, not
  `RequestAborted`, so a client that disconnects after the completion does
  not lose a grant the provider already issued; a slow sink delays the
  redirect or the native answer, so the guide tells hosts to write and
  return.
- Grant store: one row per account key and OAuth client; 100 rows per
  pruner pass per node.

### Persistence and erasure

Layer one stores nothing. The grant store adds one table, `provider_grants`,
with an `IEntityTypeConfiguration` in the identity mapping, an optional
schema, snake_case names and UTC ticks, and a unique index on authority,
the account key hash (HMAC-SHA256 of the provider id, issuer and subject
under a random key of the authority, so the index holds no provider subject
in clear and a reader of the database cannot recompute it from a public
provider id, such as a GitHub numeric id) and the OAuth client id, plus an
index on the bound subject key. The host generates its migration,
as for every Tasselli table (`docs/engineering/persistence-rules.md`), and
the store gets a row in that file's table with the providers it is tested
on. Subject erasure is covered by the participant above; the erasure guide
lists the store. Rows hold no email or name.

### Kit

Not affected. Tokens never leave the server, no route or `/state` member
changes, and the Kit BFF does not run the native flow.

### Migration notes

Tasselli is 0.x; these change source or behavior and are listed in the
changelog:

- `IOidcClientSecretSource` gains a member with a default body; existing
  implementations compile. A class that implemented a method with the same
  signature as a regular method now implements the interface member.
- `OidcNativeTokenExchange`, `OidcNativeClient`, `OidcProvider`,
  `ExternalProviderDriver`, `ExternalProviderDefinition` and `SecurityEvent`
  gain init members; positional constructors do not change.
- Code that switches over `ExternalDestination` is internal and not
  affected.
- `ExternalClientAuthentication` gains `None`; code that switches over it
  gets a new value, and a driver that sets it for `ClientAuthentication` is
  refused at start.
- Enabling retention on an existing Google provider captures nothing for
  people who consented before: Google issues a refresh token at consent
  only. Their tokens arrive after they grant consent again, for example
  after `ForceRefreshToken`, after they remove the application at Google,
  or never. Hosts that need revocation for every Google user plan for that
  gap; for Apple, which returns a refresh token at every code exchange, the
  next login of each person captures one.
- Nothing changes for a host that leaves `TokenRetention` at `None`.

### Test plan

- Unit: retention defaults; option validation for every start failure;
  `ProviderTokens`, request and context `ToString`, and JSON serialization
  without token members; the RFC 7009 response mapping (200, 400
  `invalid_token` as `AlreadyInvalid`, 400 `invalid_grant`,
  `unsupported_token_type` and `invalid_client` as `Rejected` with no
  retry, 401, 429 with and without `Retry-After`, 503, 500, redirect,
  timeout, a 1 MiB body, a body that is not JSON); bounds on tokens and
  scopes; `ProviderAccountKey.Of` for fixed and runtime identities.
- Redirect, fixed and runtime, with a fake provider: tokens captured with
  each retention; `Revocation` drops an expiring access token with no
  refresh token and keeps a non-expiring one; no sink call for
  Reauthenticate, for a completion that throws, for a response with no
  token; a throwing sink leaves the login successful and the redirect
  intact; the `Items` entry removed on success, on failure and in
  `OnRemoteFailure`; `SaveTokens` false and no token in the correlation
  cookie, the state, `AuthenticationProperties` or the ticket (inspected);
  Google `access_type=offline` with any retention and none without, and
  neither it nor `prompt=consent` for a reauthentication;
  `prompt=consent` only with `ForceRefreshToken`; a Google returning user
  whose code exchange carries no refresh token counts `no-token`.
- `ProviderTokenSubject`: set by the Tasselli identity linked path; set by a
  product Login and a product Link completion; a second different value
  throws and leaves the request with no subject, and the Tasselli identity
  path logs it and completes the login; absent when nothing sets it.
- Native: no code; an invalid code; a code with retention `None`; no
  `CodeRedemptionClientId`; a token whose audiences lack it; a client with
  several audiences; a redemption that succeeds; the provider refusing the
  code; a second use; the 10 second budget expiring (counted `unavailable`,
  login succeeds) and `RequestAborted` firing (the redemption and the sinks
  go on and deliver); a returned ID token with another `sub`, another `iss`, a wrong
  audience, a wrong nonce, no nonce, a bad signature, an expired one, none
  at all; no `redirect_uri` sent to Apple or Google; a Google returning
  user without a refresh token (`no-token`); the secret source default
  throwing for a bundle id; each case keeps the login result of 0.35.0 and
  counts the right outcome; the mismatch signal.
- Secrets: the existing member used for `provider.ClientId`, the new one
  otherwise; the configuration source's second map.
- Revocation: each row of the strategy table, with keyed adapters for a
  fixed and a runtime provider and a runtime adapter pinned by origin only;
  a runtime definition with a rotated secret (`Revoked`), a changed client
  id (`Unsupported`, but revoked with `RevocationAuthentication = None`), a
  disabled definition (revokes), a source returning `null` for it, a
  missing driver, an account key whose provider id or issuer does not match
  (`Unavailable`, no request); a fixed provider id the host does not
  configure (`Unavailable`); Google with a removed client id (revokes);
  a fixed provider id equal to a driver id with retention or an adapter
  (start fails); a discovered endpoint
  outside the pinned list (`Unavailable`, login unaffected); a scoped
  secret source resolved from the pruner's scope.
- Grant store on SQLite, PostgreSQL 16 and SQL Server 2022:
  - one Apple account with a web and a native login gives two rows; erasure
    and unlink revoke both;
  - replace of the same client without revoking; replace by an unbound
    login keeps the binding;
  - bind at write, at registration continue and through `BindAsync`;
    unbound Login pruning revokes; unbound Link tokens refused and counted;
  - erasure with each outcome: `Partial` with `Pending` and `RerunAfter`
    for `Rejected` and `Unavailable`, with `StopProductsAfterFailure` on and
    a later product participant still running; `Unsupported` deleted with
    the abandoned audit; with and without `DeleteUnrevokedOnErasure`; rerun
    with the same `ErasureId`;
  - a row whose `Unprotect` fails: erasure deletes it and reports it as
    `Deleted` only; the pruner keeps it, counts it and raises the signal;
  - a revocation for an Apple or adapter provider whose stored client id is
    no longer configured answers `Unsupported` without asking for a secret;
  - `ForceRefreshToken` with retention `None`, and a native client whose
    audiences lack `CodeRedemptionClientId` (counted `audience-missing`);
  - unlink queues without an outbound call, the pruner revokes, the retry
    schedule runs to abandonment;
  - two nodes pruning the same rows; the audit codes.
- Logs, metrics and signals: no token, code, client id, subject or provider
  error description anywhere (test sink).
- Interop, recorded against the real providers once and kept as vectors:
  - Apple, recorded on 2026-12-17 and summarized under Revocation: code
    exchange (200 with refresh token and ID token, nonce repeated, the same
    `sub` as the native sign-in; a reused or unknown code answers 400
    `invalid_grant`), revocation (200 for unknown, revoked and wrong-client
    tokens, 400 `invalid_client` for an unknown client id; revoking the
    access token ends the refresh token; revoking the services id grant
    removed the app from the person's Sign in with Apple list); native, on
    a real iPhone: bundle id code exchange (200, `aud` = bundle id, the same
    `sub` as the web, the nonce the app sent, hashed in `Sha256Hex` mode),
    the same code with the services id (400 `invalid_grant`, code not
    spent), revoking one native refresh token ended the other native grant
    and the web grant; `redirect_uri` empty or omitted both answer 200;
  - Google, web part recorded on 2026-12-17 and summarized under
    Revocation: code exchange (first consent with `access_type=offline`
    returns a refresh token; a returning user without `prompt=consent`
    gets none; `prompt=consent` returns one again; `iss` with scheme,
    `aud` = `azp` = web client id, nonce repeated, the same `sub` every
    time; a reused or unknown code answers 400 `invalid_grant`; an unknown
    client id 401 `invalid_client`; a wrong but existing client 401
    `unauthorized_client`, and that failed attempt burns the code, so the
    redeeming client id must be right on the first try), revocation (above).
    iOS, recorded on 2026-12-17 with GoogleSignIn and `serverClientID` =
    web client id: the server auth code exchanges with the web client id
    and secret with `redirect_uri` empty or omitted (200 both); the SDK ID
    token has `aud` = web client id, `azp` = iOS client id, the same `sub`
    and the nonce sent; the redeemed ID token has `aud` = `azp` = web
    client id, the same `sub` and NO nonce; a refresh token comes on every
    SDK sign-in, returning users included; revoking one iOS refresh token
    ended the other iOS grant. Android, recorded the same day: the code
    comes from `AuthorizationClient` (`requestOfflineAccess` with the web
    client id) and carries no ID token, while the sign-in ID token comes
    from Credential Manager (`aud` = web client id, `azp` = the Android
    client id, the nonce set by the app); the code exchanges with the web
    client id and secret with `redirect_uri` empty, omitted or the web
    callback (200 all three); the redeemed ID token has `aud` = `azp` = web
    client id, the same `sub` and NO nonce; a returning user's silent code
    gives no refresh token unless `forceCodeForRefreshToken` is set, which
    shows a consent screen; revoking one Android refresh token ended the
    other Android grants. Native codes of every platform are redeemed with
    the web client, so web, iOS and Android are one authorization of the
    user for that client. Still to record: an expired access token;
  - nonce in a redeemed ID token: repeated by Apple (native and web) and by
    Google web, absent in a Google iOS or Android code exchange, so Google
    native redemption cannot require it.

### Delivery plan

Phase one is the minimum and ships in 0.36.0, one commit per slice:

1. Contracts: retention, account key, `ProviderTokens`,
   `ProviderTokenSubject`, sink, revocation types, the secret source member
   and the configuration map, with unit tests.
2. Redirect capture for fixed and runtime providers, with the sink calls and
   their isolation.
3. Revocation service: RFC 7009 client, fixed profiles, runtime drivers with
   the new transport destination and discovery check, keyed adapters.
4. Native code redemption and its validation, for Apple and Google. The
   Apple vectors and the Google web, iOS and Android vectors are recorded;
   start refuses a Google `CodeRedemptionClientId` other than the
   provider's `ClientId`.
5. Signals and counters; guides: token retention and revocation in
   `oidc-login.md` and `mobile-authentication.md` with an Apple account
   deletion walkthrough built on a host sink and a GitHub adapter sample,
   their Italian copies, and the changelog entry naming this RFC.

Phase two is the grant store: table, sink, binding, erasure participant,
unlink queue, the `SecurityEvent.ProviderId` member, pruner, audit codes,
with the provider tests, the persistence rules row and its guide section.
It belongs to this RFC and ships in 0.36.0 only if it is ready with the
rest; otherwise it moves to a later release, and phase one does not change.

Implementation notes for phase two, where the code reads this document one way:

- `AddTasselliProviderGrantStore` is generic, `AddTasselliProviderGrantStore<TContext>`,
  like the other Entity Framework registrations: the store needs the context of the
  identity tables.
- The row authority, the protection scope and the audit authority come from
  `StrongAuthenticationOptions.Authority`, since an unbound row has no subject.
- The pruner is hosted by `AddTasselliIdentity` and does nothing until the store is
  registered. "Needs `AddTasselliIdentity`" is checked as an `IStrongAuthenticationAuthority`,
  an `IAuthenticationStateProtector` and an internal marker that `AddTasselliIdentity`
  registers with the pruner's hosted service, so a host that registers the authority on its
  own still fails at start rather than run without a pruner.
- `provider_grants` has a `Version` column, a concurrency token bumped by every write of the
  material, the binding or the queue state (a login, a replacement, a binding, an unlink, an
  unbound row that expired); the pruner's lease is not. Deletes, retries and saves apply
  only to the version that was read, so a refreshed token is never deleted as if it had been
  revoked and two writers never overwrite each other.
- A row that cannot be read is never deleted by the pruner. An unbound one is not reached
  by an erasure either, so it is kept and signalled again every six hours.
- Expired unbound Login rows follow the unlink schedule and `MaximumUnlinkAttempts`.
- `BindAsync` binds every active row of the account, also one bound to another subject: the
  registration made the provider account the new subject's, and links are keyed by the same
  account, so a binding left by an erasure that could not revoke, or by a link removed outside
  the unlink route, is stale and would let a rerun of the old erasure revoke the new owner's
  grant. A queued row stays queued. A login that names no subject still keeps the binding of
  an active row. An access token never replaces a stored refresh token, but its login takes a
  queued row back to active, as a replacement does. A login with no subject that revives a row
  queued by an unlink clears the old subject: the row is then an unbound Active row, so its
  revocation waits `UnboundLifetime` unless a registration binds it first.
- An erasure whose delete finds a newer version of the row (a replacement since the read)
  keeps it, reports it pending and asks for a rerun. A provider or host `RetryAfter` is capped
  at one day, as the built-in revocation service caps it.
- A null `AccessTokenExpiresAt` under `ApiAccess` is treated as a token that does not
  expire; the worst case is a dead token that later revokes as `AlreadyInvalid`.
- Logs use direct `ILogger` calls, as the sibling Entity Framework stores do. The lines
  for a row that cannot be read are written once per provider and hour; the line for an
  account hash key that cannot be read, and the warning of a sink call that cannot store
  for that reason, once an hour. A lost key ring does not repeat them on every pass.
- The account hash key is 32 random bytes made by the first node that writes, wrapped with
  `ISecretProtector` under `(authority, ["tasselli", "provider-grant-key"])` and kept in a key
  row of `provider_grants` itself (state 2, no subject, never due), so it needs no new host
  registration, no new table and no new option, and every node reads the same key. No
  existing Tasselli primitive gives a deterministic keyed hash from the secret protector,
  whose output is randomized. Two nodes creating it at once meet on the unique index and read
  the winner's. A payload is protected again at each login, but the key row only when a
  process first reads it: each process wraps it again with the protector's current key,
  conditional on the value it read, so a retired Data Protection key or certificate does not
  strand the key row while the payloads stay readable. A node that cannot read the key row
  writes nothing (the sink, `BindAsync` and `ReplaceAsync` throw, and the capture counts the
  sink's failure) and never makes a new key, which would orphan the existing rows. It also
  revokes and deletes nothing: its pruner pass touches no row, and an erasure keeps every row
  of the subject and reports `Partial` with a rerun after six hours, since the payloads may
  still be revocable; `DeleteUnrevokedOnErasure`, which answers a provider outage, does not
  change that. Only a payload that can never be read on its own is deleted as abandoned by
  an erasure; one that a failing key store or a key ring without keys hides is kept, with
  `Partial` and a rerun. A missing key row while grant rows are left is treated as one that cannot be
  read: no node makes a new key. Deleting the key row by hand leaves the existing rows
  unfindable by a login and kept by every erasure: restore it from a backup.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Token leak through state | Tokens end up in the auth cookie, ticket, correlation state or a redirect | `SaveTokens` stays false; tokens are kept only in a request item removed in `finally`; tests inspect every cookie and the ticket. |
| Token leak through logs and errors | An exception or log line quotes a token or a provider response | Capture and revocation catch every exception and log a code; no exception text is logged; types redact `ToString` and expose tokens only through methods, never properties, so no serializer or log destructuring reads them; tags hold no identifiers. |
| Token leak to clients | A product returns `ProviderTokens` in a DTO | No Tasselli route returns tokens; `ProviderTokens` exposes them only through methods; the guide says so. Products own their sinks. |
| Code injection (native) | An attacker sends a victim's or their own authorization code with a valid ID token of another account, to bind foreign tokens | The redeemed ID token must validate and name the same issuer and subject as the validated one; a mismatch drops the tokens and raises a High signal. |
| Code replay (native) | A captured request body is sent again | The challenge is consumed before redemption; a replay fails at consumption as today. The provider also refuses a second use of the code. |
| No PKCE on native codes | The server cannot bind the code to a verifier | The code comes in the same request as an ID token whose nonce matched a server challenge bound to the client binding; the subject check binds the tokens to that identity. Apple redirect logins have no PKCE today; that is unchanged. |
| Wrong client secret | A secret of one client sent for another | The secret source's new member throws by default; Tasselli picks the member by client id; the redemption client id is startup configuration that the validated token must carry. |
| SSRF or token exfiltration through endpoints | A runtime definition or discovery document points revocation or token calls elsewhere | Fixed endpoints are constants; runtime endpoints must equal entries pinned in the trusted driver; the factory refuses redirects, private addresses and other origins. |
| False assurance of revocation | A product reports "your Apple access was removed" when nothing happened | Outcomes are explicit; `Unsupported` for Microsoft and for drivers without revocation; the grant store keeps rows until a terminal outcome and audits abandonment. |
| Revoking a newer grant | Replacing a token revokes the old one and with it the new grant | The store never revokes a replaced token of the same client, and keeps one row per client, so a native login does not displace the web grant. |
| Deleting a live grant's material | A client id mix-up makes a provider answer `invalid_grant` and the material is dropped | Only `invalid_token` counts as already invalid; `invalid_grant` is `Rejected` and keeps the row. |
| Erasure stalls on a provider outage | A long outage keeps an erasure Incomplete | Default keeps the rows and reports `Partial` with `RerunAfter`, so no live grant is orphaned and other participants still run; `DeleteUnrevokedOnErasure` is the documented opt-out, audited and signalled. |
| Stored tokens at rest | A database dump exposes refresh tokens | The grant store encrypts with `ISecretProtector` under a provider scope and keeps the account key as a keyed hash; host sinks are told to encrypt. |
| Unbound grants | A person starts a login and never finishes registration | Unbound Login rows are revoked and deleted after `UnboundLifetime`; Link tokens without a subject are never stored, so a link is never revoked for want of a binding. |
| Denial of service through sinks | A slow sink or provider delays logins | Native redemption has a 10 second budget; revocation is off the login and unlink paths; sinks are the host's code, called once per login. |

An unauthenticated caller can reach only the existing callback and native
complete routes, which accept nothing new except the optional code in the
product's native body, read only after the challenge was consumed. No
response, status or timing of a login depends on capture, apart from the
added redemption time for a native client that sends a code.

Memory lifetime: tokens are managed strings; .NET offers no reliable way to
wipe them. Tasselli drops its references at the end of the request and never
caches them. This RFC claims no more than that.

## Drawbacks

- Tasselli takes part in holding long-lived provider credentials, which it
  avoided on purpose until now. The opt-in and the redaction rules limit
  that, and the alternative is products doing it outside Tasselli.
- A second code exchange on native logins adds a round trip to the provider
  on the login request.
- Provider behavior differs and changes: Google's refresh tokens at first
  consent only, Apple's revocation semantics, Microsoft's lack of
  revocation. The RFC encodes today's behavior in profiles that will need
  updates.
- The grant store adds a table, a hosted loop and a failure mode for
  erasure (Incomplete until the provider answers).
- Hosts that refresh tokens themselves must keep the grant store current
  with `ReplaceAsync`, or the store may revoke a token the provider already
  rotated away.

## Rationale and alternatives

- **Apple-only revocation helper.** Smallest change, but every other
  provider would need its own later, with a different result shape. The
  port costs little more and covers Google, runtime OIDC drivers and
  adapters such as GitHub.
- **Store tokens in the session or auth ticket.** Rejected: tokens would
  travel in cookies or in session rows read on every request.
- **Expose tokens through `ValidatedOidcLogin`.** Puts tokens in a type that
  products already log and pass around, and runs before the completion
  decides. A separate sink after completion keeps the existing contract.
- **Fail the login when capture fails.** A provider hiccup on a second
  exchange would lock people out of an account they just authenticated to.
  Rejected; the counter and logs make gaps visible.
- **Trust discovery for fixed profiles.** One more remote input for a
  token-bearing request with no gain; constants match today's documents.
- **Default the new secret member to the old one.** Simpler for hosts, but
  sends the wrong client's secret. Rejected.
- **Only the sink, no grant store.** Leaves every product to build the same
  table, binding, erasure participant and retry loop. Kept as the base
  layer; the store is an optional second layer.
- **Only the grant store.** Does not serve products that need access tokens
  for API calls, or that already have a credential vault.
- **Revoke on any `LoginProviderUnlinked` observer.** Observers get no
  provider id today and their failures are swallowed; the route hook that
  queues the rows is more reliable, and the new event member serves
  products that keep their own tokens.
- **Revoke inline in the unlink route.** Puts an outbound call and its
  timeout on a user request whose outcome cannot change; queueing gives the
  same result with retries.
- **Erasure participant that throws on a provider failure.** Simpler, but
  under `StopProductsAfterFailure` it holds back unrelated product
  participants; `Partial` with `RerunAfter` owes the same rerun without
  that.
- **Key grants by account only.** Loses the second client's grant when one
  person uses the web and the app. Rejected.
- **Pick the native redemption client from the token.** The validator
  accepts several audiences, so the choice would be implicit; a trusted
  `CodeRedemptionClientId` makes it explicit.
- **Doing nothing.** Apps that offer Sign in with Apple and account deletion
  run a second OAuth integration next to Tasselli to meet the review
  guideline.

## Prior art

- [RFC 7009, OAuth 2.0 Token Revocation](https://datatracker.ietf.org/doc/html/rfc7009)
  and [RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414) for
  `revocation_endpoint` in metadata.
- [Apple: revoke tokens](https://developer.apple.com/documentation/sign_in_with_apple/revoke_tokens)
  and [App Store Review Guidelines 5.1.1](https://developer.apple.com/app-store/review/guidelines/#data-collection-and-storage).
- [Google: revoking a token](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke)
  and the legacy, deprecated [server auth code guide](https://developer.android.com/identity/legacy/gsi/offline-access),
  whose backend sample sends the web redirect URI, or an empty string when
  the app has no web version.
- [Microsoft Graph: revokeSignInSessions](https://learn.microsoft.com/graph/api/user-revokesigninsessions),
  which is per user and all applications, the reason Tasselli reports
  `Unsupported`.
- [GitHub: delete an app authorization](https://docs.github.com/rest/apps/oauth-applications#delete-an-app-authorization).
- ASP.NET Core `SaveTokens` stores tokens in the authentication properties;
  this design keeps them out of the ticket on purpose. Duende BFF and
  similar libraries keep tokens server-side per session for API calls; this
  design keys them by external account instead, because revocation outlives
  sessions.

## Unresolved questions

- **Google redirect URI for server auth codes.** Google's legacy backend
  sample sends the web redirect URI, or an empty string when there is no web
  version. Resolved by the vectors: iOS and Android codes answer 200 with
  an empty, omitted or web callback `redirect_uri`; omit it, as for Apple.
- **Apple revocation scope.** Mostly resolved by the interop vectors:
  revoking either token of a grant ends that grant, Apple answers 200 for an
  already revoked token, and revoking the services id grant removed the app
  from the person's Sign in with Apple list, which points to the whole
  primary App ID group losing its authorization. The grant store keeps
  never revoking a replaced token, and erasure still revokes every client's
  grant. Confirmed with a native refresh token: revocation from either side
  ends every grouped client's grant. The guide tells hosts that unlinking
  Apple on one surface, or erasing the account, ends the app's Sign in with
  Apple consent on every grouped client.
- **Google native audience.** The design expects a Google server auth code
  flow to yield an ID token whose audience is the web client id.
  iOS confirms it (the redeemed token's `aud` and `azp` are the web client
  id, so `CodeRedemptionClientId` is `provider.ClientId`), and Android
  confirms it too. Google native redemption therefore validates the redeemed
  token against the web client id, does not require a nonce, and compares
  `sub` with the native sign-in (whose `azp` is the platform client id).
- **Nonce in a redeemed ID token.** Resolved: Apple repeats it, so it is
  required; Google leaves it out of a native code's ID token, so it is
  checked only when present.
- **Forcing a Google refresh token.** Resolved with the opt-in
  `ForceRefreshToken` (redirect) and the app's own force-code request
  (native); both show the consent screen again. Still open: whether the
  guide should recommend forcing it once per person, at the first login
  after retention is turned on, and how a host would know which people
  still lack a token. Recommendation: document the pattern, no built-in.
- **Disabled runtime definitions.** `IExternalProviderSource.GetAsync`
  documents enabled configuration only, so a source may return `null` for a
  disabled provider, which revocation reports as `Unavailable` and retries.
  Recommendation: document that a source should return disabled
  definitions with `Enabled = false`, and have revocation accept them.
- **Sink on Reauthenticate.** Recommendation: no, as above, until a product
  needs it.
- **A built-in Apple secret source.** An `AppleOidcClientSecretSource` over
  options (team id, key id, a protected key) with caching would remove the
  most common host code. Recommendation: a follow-up, not in this RFC.

## Future possibilities

- A refresh helper for `ApiAccess` hosts, with rotation written back to the
  host sink.
- Built-in adapters for common non-7009 providers, as separate packages.
- A per-provider "connected accounts" view in `/state` and the Kit security
  panel, showing which providers hold a grant and offering disconnect.
- Microsoft per-application consent removal, if Microsoft publishes an API
  for it.
