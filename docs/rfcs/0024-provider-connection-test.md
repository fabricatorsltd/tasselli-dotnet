# RFC 0024: Test the connection of a sign-in provider

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-24
- Discussion: None yet
- Tracking issue: [#55](https://github.com/fabricatorsltd/tasselli-dotnet/issues/55)
- Supersedes: None
- Superseded by: None

## Summary

An administrator who configures a sign-in provider at run time can test it before
anyone uses it. The test is a real sign-in at the provider that ends on a result page:
the name, the email and the sign-in methods the provider sent, or the reason it failed.
It opens no session, links no account and keeps no token. It also works while the
provider is still disabled.

It applies to the providers of `AddTasselliExternalProviders`. A host that does not map
the two new calls sees no change.

## Motivation

An application lets each customer connect its own Microsoft Entra directory, or another
OIDC provider. The administrator of the customer copies an issuer, a client id and a
client secret into a form. Any of them can be wrong, and today nobody finds out until a
person tries to sign in:

- **No safe moment to try.** `ExternalLoginRules.Validate` refuses a disabled
  definition, so the provider has to be enabled for everyone before the first attempt.
- **No reason.** Every failed sign-in callback of `ExternalLoginBridge` answers
  `Authentication.ExternalRejected`, and its handlers log nothing. That is right for an
  anonymous visitor. An administrator cannot tell a wrong secret from a wrong issuer.
- **No view of what arrived.** Whether the provider sends an email or a name depends on
  its own settings. The host sees them only after a sign-in that worked, and never sees
  the sign-in methods.

A host can write part of this in its own `IExternalLoginCompletion`. It then has to
tell a test from a sign-in in the code that opens sessions, and it still cannot test a
disabled provider or learn why one failed.

Connected mailboxes already have such a check, `IMailConnectionVerifier`. Sign-in has
none.

## Guide-level explanation

### Map the two routes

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

The page posts JSON with `fetch`, then opens `authorizationUrl`. The provider sends the
browser back, and the result page reads the second route.

`Owner` is any stable value for the person and their session. Only the same owner, in
the same browser, can read the result. The host turns the result into its own response
type, here `TestView`, with its own texts. It compares `Revision` with the current one,
so that a good result does not show after the definition was edited.

The source of the definitions has to return disabled ones too. The summary of
`IExternalProviderSource.GetAsync` speaks only of enabled ones today and changes with
this RFC. Sign-in keeps refusing a disabled definition.

### What the administrator sees

The administrator saves the provider as disabled and presses "Test". The browser goes
to the provider and comes back to the result page:

| Result | What the page can say |
| --- | --- |
| Success | "Your connection works", then name, email, whether the email is verified, and the methods `pwd`, `fido`, `mfa` |
| `Discovery` | "We cannot read the settings of the provider. Check the address." |
| `Issuer` | "The provider names another issuer than the one you entered." |
| `Credentials` | "The provider does not accept the client id or the secret. The secret may be wrong or expired." |
| `Refused`, `access_denied` | "The sign-in was cancelled, or the directory does not allow this application." |

The name is empty when the definition does not ask for it: the default scopes are
`openid email`. Then the administrator enables the provider.

**Some mistakes never come back.** When the client id or the callback address is wrong,
a provider [must not send the browser
back](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1) and shows its own error.
Next to the button, the page should show the callback address to register and say that
an error on the provider's page usually means one of these two values.

### Test a change to a provider in use

A definition is found by its `ExternalProviderKey`. To try a new secret or another
client while people sign in with the old one, the host returns the draft under a key of
its own, for example `entra-draft`, with `Enabled = false`. After a good test it copies
the values into the definition in use, with a new `Revision`. The test creates no
account link, so nothing is tied to the key of the draft.

## Reference-level explanation

### Public surface

All of it is in `Tasselli.Authentication.OpenIdConnect`. No new package, table, option
or registration.

```csharp
public sealed partial class ExternalLoginBridge
{
    /// <summary>
    /// Starts a test sign-in. Sets cookies and writes no response body; the caller admits the
    /// administrator first and sends the browser to AuthorizationUrl.
    /// </summary>
    public Task<ExternalLoginTestStart> BeginTestAsync(HttpContext http, ExternalLoginTestRequest request);

    /// <summary>
    /// The last test in this browser, when this owner made it for this provider at most five
    /// minutes ago; null otherwise.
    /// </summary>
    public ExternalLoginTest? ReadTest(HttpContext http, ExternalProviderKey key, string owner);
}

public sealed record ExternalLoginTestRequest(ExternalProviderKey Key, string Owner, string ReturnPath);

/// <summary>Exactly one of the two is set.</summary>
public sealed record ExternalLoginTestStart(Uri? AuthorizationUrl, ExternalLoginTest? Failed);

public sealed record ExternalLoginTest(
    ExternalProviderKey Key, string Revision, DateTimeOffset FinishedAt, ExternalLoginTestFailure? Failure)
{
    /// <summary>The error code of the provider, such as invalid_client; null when it sent none.</summary>
    public string? ProviderError { get; init; }

    public string? Email { get; init; }

    /// <summary>False also when the provider does not say.</summary>
    public bool EmailVerified { get; init; }
    public string? DisplayName { get; init; }

    /// <summary>The signed amr claim, for display only: never a proof of a second factor here.</summary>
    public ImmutableArray<string> Methods { get; init; } = [];
}
```

`Owner` has 1 to 128 characters without control characters. `ReturnPath` follows the
path rules of a sign-in, so it has no query. `ToString()` of the three records prints no
value. `Revision` is empty when no definition was found.

`BeginTestAsync` throws for a request that breaks the rules of a sign-in begin: another
origin, a body that is not JSON, a wrong path. Everything about the provider is a failed
test.

### Reasons

```csharp
public enum ExternalLoginTestFailure
{
    Configuration, Discovery, Issuer, Refused, Credentials, Exchange, IdToken, Profile, Other,
}
```

| Reason | Meaning | Found at |
| --- | --- | --- |
| `Configuration` | No definition, one that the policy of its driver refuses, or a definition that changed during the test | Begin, callback |
| `Discovery` | The discovery document or the signing keys cannot be read, or name an endpoint outside the policy | Begin, callback |
| `Issuer` | The discovery document names another issuer than the definition, or the answer at the callback does ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)): another `iss`, or none although the document promises one | Begin, callback |
| `Refused` | The provider sent the browser back with an error | Callback |
| `Credentials` | The secret source has no secret for this revision, or the token endpoint answered `invalid_client` | Callback |
| `Exchange` | The token endpoint gave another error or no usable answer | Callback |
| `IdToken` | The ID token is missing or fails validation: signature, algorithm, issuer, audience, lifetime or nonce | Callback |
| `Profile` | The signed claims, or the profile of an OAuth provider, do not form a valid identity | Callback |
| `Other` | Anything else | Both |

The bridge records the step it has reached, and the step decides the reason. Three cases
need more:

- The test reads the discovery document with a reader of its own, which reports a wrong
  issuer apart from a refused endpoint. Today both end in the same exception.
- The nonce is checked after the claims were read, so the step then goes back to
  `IdToken`. A success is written only when the handler has finished.
- `invalid_client` turns `Exchange` into `Credentials`. A provider with a code of its own
  stays in `Exchange`, and the page can show the code.

Exception messages are not parsed and never shown. `ProviderError` is the `error` value
of the provider, which the ASP.NET Core handlers keep in the data of their exception. It
is dropped unless it has 1 to 64 characters among letters, digits, `_`, `-` and `.`.

### The flow

1. **Begin.** The request rules of `BeginAsync` apply: a `POST` with JSON from the
   public origin and a local return path. An earlier result in this browser is deleted.
2. **Definition.** A disabled one is accepted: the test works on a copy with
   `Enabled = true`, as `ProviderTokenRevocation` already does. All other rules of the
   driver apply. The secret source is asked for the same revision as after enabling.
3. **State.** The protected state carries the owner, the return path, the identity of the
   definition (ids, revision and a hash of its settings) and a mark that says "test". A
   random value stays in a cookie named `__Host-tasselli.external.` and an id, with
   `SameSite=None` like the one of a sign-in, and its hash goes in the state. Both last
   five minutes. No `ExternalLoginIntent` is created.
4. **Redirect.** The authorization request is the one of a sign-in: same client, scopes,
   callback address and parameters. A test with other parameters would prove something
   else.
5. **Callback.** The callback of a sign-in, with its checks. With the mark, the bridge
   first compares the cookie with the hash. Without a match it gives the generic refusal
   and writes no result. From here it keeps the test with the request, because an OAuth
   failure arrives at its last handler without the state.
6. **Exchange.** The code is redeemed with the secret of this revision, and the ID token
   or the profile is read, by the same code as a sign-in. A definition that changed since
   begin ends the test with `Configuration`.
7. **Result.** The bridge drops the tokens, deletes the cookie of the flow, seals the
   result into another cookie and redirects to the return path, after a failure too. A
   callback that is loaded again finds no cookie and changes nothing.

**What a test never calls:** `IExternalLoginIntentStore`, `IExternalLoginCompletion`,
`ILoginProviderLinks` and `IProviderTokenSink`. A completion that handles "link,
otherwise sign in" would open a session for a test.

**No stored row.** An intent makes a sign-in happen once. A test has no effect that could
happen twice, so the state and the cookie are enough, and stores written by hosts need no
change.

**Test and sign-in cannot finish as each other.** The state of a sign-in has no mark, and
the state of a test has no intent. Only the mark lets a disabled definition through.

**Discovery without the cache.** A sign-in keeps the discovery document for up to 15
minutes. A test reads it again at begin and at the callback, and does not touch the
shared copy, so a correction at the provider shows at once.

### The result cookie

`__Host-tasselli.external.test`, `Secure`, `HttpOnly`, `SameSite=Lax`, sealed with Data
Protection under a purpose of its own, for five minutes. It holds the result and one hash
of the owner and the provider key. `ReadTest` leaves it in place, so a reload shows the
same result. It answers null for another owner, another key, an expired or an altered
cookie. A browser has one result: a test of a second provider replaces the first.

It must fit in the 4 KB a browser accepts. The limits count UTF-8 bytes: 384 for the
revision, 320 for the email, 256 for the name, and 8 methods of 32. A longer name is cut,
a longer email or method is left out, and the picture is never kept. That is about 1.5 KB
before sealing.

### Sign-in methods

`Methods` is what the provider signed in `amr`. An empty list is a normal result:

| Provider | `amr` |
| --- | --- |
| Microsoft Entra | [Optional in v2.0 tokens](https://learn.microsoft.com/entra/identity-platform/optional-claims-reference): the administrator adds the claim to the app registration |
| Google | [Only when the request asks for it and a setting allows it](https://developers.google.com/identity/openid-connect/openid-connect). Tasselli does not ask |
| OAuth providers | None: there is no signed token |

`amr` arrives as a list, so it gets its own reader. The reader of the other claims
refuses a repeated one.

The values are for display. [The parties have to agree on what they
mean](https://www.rfc-editor.org/rfc/rfc8176), and Tasselli gives no local assurance for
them. That is why they are on the test and not on `ExternalLoginIdentity`.

### The Kit

The Kit needs its own change and release. `oidcBegin` accepts the purposes `login`,
`link` and `reauthenticate`; it gains `test`, with `access: 'session'`. For such a flow:

- a begin that fails has no `authorizationUrl`, so its answer goes to the page as it is;
- the callback leaves the session of the administrator as it is;
- the BFF keeps the result cookie after the flow ends, for the route that reads it.

### Compatibility

Additions only. No existing enum, stored format or interface of a host changes. Only the
summary of `IExternalProviderSource.GetAsync` does. A source that keeps hiding disabled
definitions still works for sign-in, and a test of one then ends with `Configuration`. The
answer of a failed sign-in stays the same.

### Test plan

Against the loopback provider of the existing tests:

- Success with OIDC, by query and by `form_post`, and with OAuth; with and without
  `amr`, email and name; `amr` as a list, as a single value and too long.
- Every reason once, at begin and at the callback where both apply; `Issuer` at the
  callback also for an answer with another `iss` and for one without the `iss` that the
  document promises.
- A disabled provider passes a test, and a sign-in to it is still refused at begin, at
  the callback and at the completion.
- No session, link, intent, token delivery or audit entry after a test, also with a
  completion that signs in for every purpose it does not know.
- A sign-in state with the mark added, a test state without it, a callback in another
  browser, a result read by another owner or for another key.
- The definition is changed or removed between begin and callback, which ends the test;
  enabling it does not.
- A callback loaded twice, after a success and after a failure, for OIDC and OAuth.
- A failure in the exchange and in the profile reader of OAuth, and a wrong nonce.
- A changed discovery document shows in the next test, while the cached one is still in
  use for sign-ins.
- The largest result fits in the cookie, also with values outside ASCII.
- The data of the handler exceptions still carries `error`, for OIDC and for OAuth, so an
  update of ASP.NET Core cannot remove it unnoticed.

By hand, and **not yet verified**:

| Question | Why it matters |
| --- | --- |
| A test against a real Microsoft Entra directory, with and without the optional claim | The main use; the `amr` values come only from the documentation |
| The codes Entra returns for an expired secret and for a wrong one | Both may be `invalid_client`, and the page has to cover both |
| What comes back when the directory requires the approval of an administrator | Decides the text for `Refused` |
| A test with Google | Confirms the empty list of methods |

### Delivery plan

1. The two calls, the reasons and the result, with their tests.
2. The guide: a section in `runtime-external-login.md`, with the page texts above.
3. The Kit, in its own repository.

The work starts after RFC 0017.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Test used to sign in | A visitor starts a test, or changes a state, to get a session | A test calls no completion and has no intent. The mark is in the protected state |
| Sign-in to a disabled provider | The enabled copy reaches a sign-in | Only the test makes the copy; begin, callback and `IExternalAccountAdmission` check a sign-in as today |
| Forged result | An attacker makes the administrator's browser finish the attacker's test, so that a wrong provider looks right | The cookie of the flow is compared before anything is written |
| Result read by someone else | Another person uses the same browser, or an administrator of two customers mixes them up | The sealed result carries a hash of the owner and the provider key, which is compared |
| Text chosen by the provider | An error or a name carries markup or a misleading message | The error is a short code in a closed alphabet. Name and email are plain text that the page must escape |
| Provider `amr` taken as a second factor | A host lets a person in because the list has `mfa` | It exists only on the test result |
| Network probe | A customer enters addresses to learn what answers | The origins of the driver, set by the host, and the address rules stay. The reason does not tell a refused connection from a timeout |

- **Fails closed.** An error in the middle of a test ends in a failed result or in the
  generic refusal, never in a session.
- **Who may test** is decided by the host, as for a sign-in begin. An open route would
  let a visitor learn whether a provider is configured and which step fails, and see
  their own identity at the provider. It should have the limits of the other settings
  routes, because each test makes a few outgoing requests.
- **Audit.** Tasselli writes nothing, because no access changes. The host already records
  who changes and enables a provider.
- **Personal data.** Name and email of the tester are in a sealed cookie for five
  minutes. With the Kit that cookie stays in the record the BFF keeps for the browser.
  Tasselli stores nothing else.
- **At the provider** the test is a real sign-in. It appears in the logs there, and a
  consent given during the test remains. The tokens are dropped and not revoked, so
  they stay valid there until they expire.

## Drawbacks

- A second path through the callback of sign-in, which has to stay unable to open a
  session.
- A list of reasons to keep correct when ASP.NET Core changes its handlers.
- A good test covers the person who ran it. A rule at the provider can still refuse
  others.

## Rationale and alternatives

- **A new member of `OidcLoginPurpose`.** Every completion and every store written by a
  host would have to know it.
- **Leave it to the host's completion.** It cannot test a disabled provider or see why
  one failed.
- **Check only from the server.** Reading the discovery document finds a wrong issuer,
  but not a wrong secret, and shows no identity.
- **Give the reason for every failed sign-in.** It would tell any visitor how the
  provider is configured.
- **The result in the address of the page.** Name and email would stay in the browser
  history and in logs.

If nothing changes, each customer enables a provider without knowing whether it works, and
the first person who signs in finds the mistake.

## Prior art

- Cloudflare Access has a [Test button next to each identity
  provider](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/)
  that shows whether the connection works or why it failed. This design follows it.
- Auth0 has a [Try button for enterprise
  connections](https://auth0.com/docs/authenticate/identity-providers/enterprise-identity-providers/test-enterprise-connections).

## Unresolved questions

1. **Show the description the provider sends with an error?** It may say more than the
   code, for example that a secret has expired, but it can contain any text.
   Recommended: only the code now, and look again after the test with a real directory.
2. **Require a good test before a provider can be enabled?** Recommended: leave it to the
   host, which has `Revision` for it. An administrator without an account at the provider
   could otherwise never enable it.
3. **Cover the fixed providers of `OidcProvider` too?** Recommended: not now. The host
   configures those, and a failure is found by its developers.

## Future possibilities

- Ask Google for `amr`, or let a definition ask for optional claims.
- Say whether the tested identity already has an account, through `ILoginProviderLinks`.
- The same test for the fixed providers.
- A ready result card in the Kit.
