# RFC 0031: An own return address for each sign-in provider

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-25
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/60
- Tracking issue: [#65](https://github.com/fabricatorsltd/tasselli-dotnet/issues/65)
- Supersedes: None
- Superseded by: None

## Summary

A sign-in provider configured at run time can answer on a return address (redirect URI)
of its own, instead of the one that all of them share. An answer that arrives on another
address is refused before its code is used.

A definition turns it on with `UseOwnCallback`. It applies to the providers of
`AddTasselliExternalProviders`. A definition that does not use it keeps its address and
its fingerprint. The Kit needs a release of its own, and that one comes first.

## Motivation

Every run-time provider answers on `/auth/external/callback`, and the bridge finds the
provider in the protected state. Since 0.39.2 it also compares `iss`, the issuer that an
answer can name ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)). An answer without
`iss` still goes on, unless the discovery document of the provider promises one. For an
OAuth definition Tasselli reads no such document.

This matters when an application lets its customers add providers. The host then cannot
answer for every provider, nor choose only those that send `iss`.

[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700#section-2.1) requires a client with
more than one provider to tell their answers apart. It asks for `iss` first and, where
that is missing, allows a distinct return address for each provider. Tasselli has the
first. This RFC adds the second and keeps the first.

## Guide-level explanation

### Turn it on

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
`IExternalProviderSource`, and does not offer it as a choice.

The administrator registers this address with the provider. It depends only on the ids of
the tenant and the provider, so the page can show it before there is a client id:

```text
https://app.example.test/api/auth/external/return/2535f027bd2100c17b063c72c27286a547fcec3c81488d14f5a7358f53d0a31a
```

The settings page shows it, next to the button of the
[connection test](0024-provider-connection-test.md):

```csharp
string path = definition.UseOwnCallback
    ? ExternalLoginBridge.CallbackPathFor(definition.Key)
    : "/auth/external/callback";
string address = new Uri(publicOrigin, publicPathBase + path).AbsoluteUri;
```

The page has to show the address in use, so it follows the option; during a move it shows
both. An application with several public origins shows and registers one address for each.

### Move a provider in use

1. Update the Kit and mount its new route. Then update every .NET node.
2. At the provider, register the own address **next to** the shared one, and switch off a
   wildcard if there is one.
3. Store the secret under a new `Revision`. Then save the definition with that revision
   and `UseOwnCallback = true`.
4. When every node reads the new definition, run the connection test on it. If it fails,
   turn the option off: the shared address still works. A test that crosses two nodes
   with different copies ends with `Configuration`, and one on old copies alone tries the
   shared address: run it again later.
5. **Remove the shared address** from the registration at the provider.

**Without step 5 the protection is not there:** the provider would still answer on the
shared address, which stays open for the definitions that use it. Tasselli cannot see
what is registered, so no test finds a forgotten address.

**Register exact addresses, and switch off an existing wildcard**, also for a definition
that stays on the shared address. GitHub, for example, [keeps wildcard matching on for
older apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps#redirect-urls)
until somebody turns it off. A wildcard on a higher path or on the whole site includes
every address of the application, the own ones too.

With the own address registered correctly, people can sign in during the whole move. Two
kinds of sign-in are refused once and have to begin again: those under way at step 3, for
at most five minutes, and those that cross two nodes while only one has read the change.
A mistake in step 2 stops the sign-ins of this provider from step 3 until step 4 finds it,
so choose a quiet moment.

## Reference-level explanation

### Public surface

In `Tasselli.Authentication.OpenIdConnect`. No new package, table, column or
registration.

```csharp
public sealed record ExternalProviderDefinition(/* as today */)
{
    /// <summary>
    /// The provider answers on its own address, ExternalLoginBridge.CallbackPathFor(Key).
    /// Register that one with the provider and remove the shared one.
    /// </summary>
    public bool UseOwnCallback { get; init; }
}

public sealed partial class ExternalLoginBridge
{
    /// <summary>
    /// The own path of a provider, without PublicPathBase. Its definition uses it when
    /// UseOwnCallback is true.
    /// </summary>
    public static string CallbackPathFor(ExternalProviderKey key);
}
```

### The address

`/auth/external/return/` and 64 lowercase hexadecimal characters: the SHA-256 of
`TenantId`, one zero byte and `ProviderId`, in UTF-8. The example above is `acme` and
`entra`.

`CallbackPathFor` throws the `InvalidOperationException` with
`Authentication.ExternalRejected` that `BeginAsync` throws for an invalid key. It does so
for a key that breaks today's rules, which exclude a zero byte, and for an id that is not
valid Unicode. So two keys never give the same input. The rules for a definition without
the option do not change.

- **It is not below the shared address.** A registration that accepts every path below the
  shared address does not include the own ones.
- **It depends on the key only.** A new secret, revision or client keeps it. The form can
  never change after its first release, because it is registered with third parties.
- **Another issuer needs another key.** The address stays the same when a definition gets
  another issuer or driver under its old key, and the old provider may still have it
  registered. Use a new key, or first remove the address at the old provider. The guide
  says so where it explains how to edit a definition.
- **Another tenant or provider id is another address.** It has to be registered before
  the new key is used. The account links change too, because they already contain both
  ids.
- **It is not a secret.** Who knows both ids can compute it, and it gives no access.

### Begin

The own path replaces the fixed one wherever the bridge uses it: the `redirect_uri` of
the authorization request, the one of the token request, and the callback path of the
OIDC and OAuth handlers. Sign-in, account linking, reauthentication and the connection
test share this code, so all four send the same address.

### Callback

`UseTasselliExternalLoginCallbacks` handles the shared path as today, without regard to
case, and also every path of the form above, which has to match character by character. It
passes everything else on, so a route of the host such as `/auth/external/{provider}/begin`
never meets it. It does not ask whether an address exists.

The bridge reads the state, resolves the definition and compares its fingerprint, as
today. The next check is new: it compares the path of the request with the one this
definition uses, own or shared. It comes before the checks of the method and of `iss`, and
before a handler exists; for a connection test, right after the step is set to `Other`.
The rule holds for every definition, with or without the option:

| Arrives on | Provider in the state | Result |
| --- | --- | --- |
| Its own address | uses its own | Goes on |
| The shared address | uses the shared one | Goes on, as today |
| The shared address | uses its own | Refused |
| Any own address | uses the shared one | Refused |
| The address of another provider | uses its own | Refused |

A refusal answers like every other one today. In each case the discovery document is not
read, the secret is not asked for, no token endpoint is called and the intent is not
consumed:

| Purpose | Answer |
| --- | --- |
| Sign-in, link | 401 `Authentication.ExternalRejected` |
| Reauthentication | 403 `Authentication.ReauthenticationRejected` |
| Connection test | The result page, with the reason `Other` |

The checks of `iss`, of the browser cookie and of the state stay as they are. **Between two
definitions that both use the shared address nothing changes:** their answers arrive on
the same path, and `iss` is compared when it is there, as today.

### Fingerprint and changes during a sign-in

`UseOwnCallback` joins the members that enter the fingerprint only when they are set.
Definitions that do not use it keep the fingerprint they have.

| Case | Result |
| --- | --- |
| The option is turned on or off during a sign-in | The fingerprint differs: refused, the person begins again |
| The provider has already come back, and a second factor or a registration is open | Goes on: that part does not compare the fingerprint |
| Two nodes hold different copies of the definition | A sign-in that begins on one and returns to the other is refused before the code is used, and a connection test ends with `Configuration`. It ends when both have the same copy |
| A node runs a release without this RFC | It does not know the address and passes the request on, normally to a 404. Update every node first |

Tokens kept from earlier sign-ins can still be revoked: they are found by the account,
which does not contain the option.

### The connection test

The test uses the address of the definition it tests, also while that is disabled. A
wrong registration therefore shows on the page of the provider, as RFC 0024 describes.

A draft under a key of its own, such as `entra-draft`, has another address. Register that
one for the test and remove it afterwards. The draft proves the client and the secret,
not the registration of the address in use. For that, test the definition in use once
more after the change.

### The Kit

Today an `oidcBegin` entry names a callback path, which is fixed or has the Kit's own
provider id as a segment. A table has at most one fixed path, and `oidcCallback()`
forwards to it.

Neither form fits. The ids of the Kit have at most 32 characters, and one of them can
stand for the providers of many tenants. The host also has to learn where the answer
really arrived. So the entries keep `callbackPath: '/auth/external/callback'`, and the Kit
gains one handler with a path of its own, mounted under the same public path base:

```ts
// src/routes/auth/external/return/[address]/+server.ts
export const GET = bff.oidcOwnCallback();
export const POST = bff.oidcOwnCallback();
```

- It takes the last segment from the address that the browser asked for, never from the
  flow in progress, and forwards to `/auth/external/return/` and that segment. This path
  is a constant of the Kit, and the transport allows exactly this form.
- A segment that is not 64 lowercase hexadecimal characters opens no context and makes no
  call. The browser goes to `oidc.returnPath`, the page for a callback without a flow. No
  outcome or error is recorded, and a flow in progress stays as it is.
- It serves the providers whose entries name the fixed callback, and throws `TypeError` for
  a table without one. All else is as in `oidcCallback()`: one flow for each browser, query
  and `form_post`, outcomes, return pages, cookies and limits.
- The Kit does not compute or compare addresses. The host decides, so a definition can
  change without a new release of the site.
- `ceremonyTable` refuses an own address as `callbackPath`, because the path would then
  come from the table.

**An older Kit** has no `oidcOwnCallback`: a site that mounts it fails its type check,
and without one the route fails when it loads. If the option is turned on without the
route, the person comes back from the provider to a 404 of the site, and nothing reaches
the host.

**Other proxies.** A BFF without the Kit follows the same rule: forward the path on which
the answer arrived. Rules written for `/auth/external/callback`, such as a route of a
reverse proxy or a request limit, do not cover `/auth/external/return/`: add it.

### What is not affected

- **Fixed providers** (`OidcProvider`) already have a path each,
  `/auth/oidc/callback/{id}`.
- **Native sign-in** hands over a token of the provider's SDK. It exists only for the
  fixed providers and uses none of these addresses.
- **Mailboxes connected by consent**
  ([RFC 0022](0022-mailboxes-connected-by-consent.md), Proposed) have a scheme and a path
  for each provider.

### Compatibility

Additions only. No wire member, error code, stored format or interface of a host changes.
One thing is visible to everybody: a request to `/auth/external/return/` and 64 such
characters gets the refusal of the callback, where today the host answers it, normally
with 404.

Before going back to an older .NET release or Kit, register the shared address again and
turn the option off. An older .NET release ignores it and sends the shared address.

### Test plan

.NET, against the loopback provider of the existing tests, for OIDC by query and by
`form_post` and for OAuth:

- Sign-in, link, reauthentication and test succeed on the own address. Both requests to
  the provider carry it, with a `PublicPathBase` and with a second public origin.
- Each refused row of the callback table, for each purpose: the answer above, no call to
  the token endpoint and an intent that is not consumed. This proves the result, not the
  new check: an ASP.NET Core handler also declines a path other than its own.
- The new check itself: every row of the table directly on the comparison, and a connection
  test that arrives on a wrong address with a wrong `iss`. It has to end with `Other`;
  without the comparison it ends with `Issuer`.
- Uppercase characters, 63 or 65 of them, a further segment, a final slash and the same 64
  characters below `/auth/external/callback/` are not taken by the middleware.
- The fingerprints recorded for 0.35.0 stay equal, and the option changes them.
- The option turned on and turned off between begin and callback, and two hosts with
  different copies of a definition.
- Fixed values for the address, one with an empty tenant and one outside ASCII. Two keys
  whose joined ids are the same text give different addresses.
- `CallbackPathFor` equals the path in the authorization request. It throws for an
  invalid key and for an id that is not valid Unicode, and a definition without the
  option accepts the keys it accepts today.

Kit, against a synthetic host: the path that is forwarded is the one of the request; a
segment of another form makes no call, records nothing and keeps the flow; `form_post`
without the context cookie; every purpose; the refusal of an own address in the table.
The contract test with a real host follows the .NET release.

By hand, and **not yet tried**: a move with both addresses registered, at a real Microsoft
Entra directory, Google and GitHub.

### Delivery plan

1. **Kit**: the handler, the transport route, tests and guides. Without a definition that
   uses the option nothing calls the new route.
2. **.NET**: the option, the check, `CallbackPathFor`, tests and guides. Its changelog
   names the lowest Kit version.
3. **Kit contract test** against that release.
4. **Each host** turns the option on, one provider at a time.

### Documentation

| Where | What changes |
| --- | --- |
| `runtime-external-login.md`, English and Italian | A section with the address, the page, the move, the removal of the shared address, wildcards, and a change of issuer. The texts on the fixed callback, `iss`, the connection test and its drafts |
| `bff-authentication.md` (English only) | The table for forwarding the callback: both routes, and the path on which the answer arrived. Proxy rules and limits for the new path |
| `CHANGELOG.md`, English and Italian | The option, the lowest Kit version, and that nothing changes without it |
| `api-text.json` and its source | The Italian texts of the two new summaries and of `UseTasselliExternalLoginCallbacks`, which says today that only the fixed callback is handled |
| Kit: `ceremonies.md`, `session.md`, `runtimes.md`, `testing.md` | The handler and its route, the request limit on it, the .NET release it needs, the contract test |
| Kit: `docs/spec-deltas.md` | The row of the OIDC callback: the second handler and why it reads the path of the request |
| Kit: `CHANGELOG.md` | The handler, and that it has to be mounted before a host turns the option on |

## Security considerations

| Threat | Control |
| --- | --- |
| The answer of one provider is taken for that of another | The address on which it arrived must be the one of the provider in the state. `iss` is still compared when present |
| The shared address stays registered | Tasselli cannot see it. The guide, the summary of the option and the settings page ask for its removal |
| A provider accepts more addresses than the registered one | The own addresses are not below the shared one. The guide asks for exact addresses and for switching off a wildcard |
| A definition gets another issuer under its old key | The guide asks for a new key, or for the removal of the address at the old provider first |
| A BFF forwards an answer to an address it did not arrive on | The Kit takes the address from the request. The BFF guide states the rule |
| Somebody tries many addresses to find a provider | Every path of the form gets the same refusal, whether a provider has it or not. The request limits have to cover the new path |

- **Fails closed.** A missing definition, an old copy or a wrong path ends in the refusal.
  There is no way back to the shared address.
- **What it does not cover.** [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2.2)
  names a limit of distinct addresses and prefers `iss` where a provider sends it. That is
  why the check of `iss` stays. The definition itself still has to be right: before saving
  one that somebody else supplies, check that its `Issuer` belongs to that provider.
- **What the address tells.** It appears in the browser, at the provider and in logs. Who
  can guess the ids of a tenant and a provider can confirm the guess. Hosts with ids that
  must stay private should use random ones.
- **Audit.** Nothing new. The host already records who changes a definition.

## Drawbacks

- The administrator registers a long address and has to remember to remove the old one.
- One registration used for many tenants needs one address for each of them, and
  providers have limits: for Microsoft Entra
  [256, or 100 when personal accounts are
  included](https://learn.microsoft.com/entra/identity-platform/reply-url), and [10 for a
  GitHub OAuth app](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app).
  A provider for the whole host, with an empty tenant id, needs only one.
- A draft needs a registration of its own for its test.
- The Kit and .NET have to be updated in order.

## Rationale and alternatives

- **Require `iss` in every answer.** It needs no registration and no Kit release, but it
  excludes every customer whose provider does not send it, and OAuth has no signed
  document that proves the value. It can be added later beside this.
- **An address that the host chooses.** Two definitions could get the same one by mistake,
  and that is the case to exclude.
- **The two ids in clear, or only the provider id.** Ids may contain characters that a path
  cannot carry, and two tenants may use the same provider id.
- **An address below the shared one**, `/auth/external/callback/` and the hash. Existing
  proxy rules might cover it, but a registration that accepts the paths below the shared
  address would include it too.
- **The issuer in the hash.** Another issuer would get another address by itself. But the
  administrator often registers the address before the issuer is known, and each
  correction of a mistyped issuer would need a new registration. A new key does the same
  when it is needed, and starts new account links too.
- **Keep the address in the state and leave the option out of the fingerprint.** Sign-ins
  under way would survive the change. Then the state would decide what the definition
  should, for a gain of five minutes at one change.
- **`oidcCallback()` for both routes of the Kit.** An older Kit would accept the new route
  and forward to the shared address, and every sign-in there would be refused. A new name
  fails before anybody signs in.

If nothing changes, applications that let customers add providers depend on `iss`, or on
the care with which each definition was checked.

## Prior art

- [RFC 9700, section 4.4.2.2](https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2.2)
  describes distinct addresses and the comparison at the callback.
- The ASP.NET Core handlers have one callback path for each scheme, as the fixed providers
  of Tasselli do.

## Unresolved questions

Accepted on 2026-12-25 with the recommendation below.

1. **Should `UseOwnCallback` ever be true by default?** Recommended: no, also after 1.0.
   Tasselli cannot tell a new definition from an old one that never had the value. Every
   provider in use would send an address that nobody registered, and its sign-ins would
   stop. Instead, the examples of the guide set it for every new definition.

## Future possibilities

- An option that also refuses every answer without `iss`.
- A start option that refuses definitions without an own address, for hosts that have moved
  all of them.

## Implementation notes

Where the code goes beyond the text above:

- **`crossOriginWrites`** of `createHandle` ([RFC 0029](0029-small-kit-additions.md)) took
  exact paths only. One origin serves many tenants, each with an address of its own, so a
  site could not list them and would refuse their `form_post`. The option now also takes an
  entry that ends with `/auth/external/return/[address]`, with the base path in front. It
  lets through that prefix with 64 lowercase hexadecimal characters, and nothing else.
- **The Kit checks the whole path**, not only its last segment. A route mounted elsewhere
  forwards nothing.
- **A new origin still needs a release of the site** when its provider answers by
  `form_post`: SvelteKit's `csrf.trustedOrigins` has to name it.
- **The path base of an OAuth 2 address.** Behind `UseTasselliOidcBff` with a
  `PublicPathBase`, a host that does not call `UseAuthentication` sent a `redirect_uri`
  without the path base, on the shared address too. It is corrected together with this RFC.
