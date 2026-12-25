# RFC 0027: Look at a registration before the sign-up

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-25
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/58
- Tracking issue: [#62](https://github.com/fabricatorsltd/tasselli-dotnet/issues/62)
- Supersedes: None
- Superseded by: None

## Summary

A person who signs in with an external provider and has no account gets a registration
handle, which the application redeems once to create the account. This RFC adds a look:
`TasselliOidcRegistration.PeekAsync` returns what the provider said about the person and
leaves the handle as it is. An application can then refuse a sign-up before the person
confirms it.

It is one method and one type. There is no new option, error code, store member or
column, and a host that does not call the method sees no change.

## Motivation

An application wants to check the identity before it shows the page that confirms the
sign-up: the address already has an account, or nobody invited this person. The identity
is behind the handle, and the only way to read it is `RedeemAsync`, which spends the
handle.

So the application redeems at the check and has to keep the result until the confirm.
`RedeemedOidcRegistration` cannot be stored, because only Tasselli can create one. It
stays in the memory of one process: a restart loses it, and with two instances the
confirm can reach the one that does not have it. The application also has to check the
expiry, the client and the single use itself before it creates the account.

The other choice is to check only at the confirm. The person then reads the terms, fills
in the form, and learns at the end that the sign-up was never possible. The handle is
spent too, so another try starts again at the provider.

## Guide-level explanation

The page has the handle from `Authentication.AccountNotLinked`. It posts it to a check,
and later to the confirm:

```csharp
app.MapPost("/account/register-external/check", async (
    HttpContext http, RegisterExternalInput input, SignUpRules rules, CancellationToken ct) =>
{
    OidcRegistrationPreview seen =
        await TasselliOidcRegistration.PeekAsync(http, input.Handle, ct);
    string? refusal = await rules.RefuseAsync(Applicant.Of(seen), ct);
    return Results.Ok(new { refusal }); // the decision, not the identity
}).RequireRateLimiting("sign-up");

app.MapPost("/account/register-external", async (
    HttpContext http, RegisterExternalInput input, SignUpRules rules,
    AccountService accounts, CancellationToken ct) =>
{
    RedeemedOidcRegistration registration =
        await TasselliOidcRegistration.RedeemAsync(http, input.Handle, ct);
    // The same rules again: the answer of the check may be out of date.
    if (await rules.RefuseAsync(Applicant.Of(registration.Identity), ct) is { } refusal)
    {
        return Results.Conflict(new { refusal });
    }
    await accounts.CreateAndLinkAsync(registration.Identity, input, ct);
    await TasselliOidcRegistration.ContinueLoginAsync(http, registration, ct);
    return Results.NoContent();
});
```

`Applicant` is a small type of the application with the values its rules need.

Three things to know:

- **A look is advice, and the confirm decides.** Run every rule again after the redeem,
  and keep a unique key on the link (provider, issuer and subject) and on the address.
- **Do not search for an unverified address.** At some providers a person can enter any
  address. If the check says "this address has an account" for one that is not verified,
  it tells strangers who your users are. A verified address is worth as much as its
  provider: for one that a customer of yours configures, do not reveal accounts outside
  that customer.
- **The time does not stop.** A look does not extend the handle. The page already has
  `registrationExpiresAt` and can say when the person has to sign in again.

## Reference-level explanation

### Public surface

In `Tasselli.Authentication.AspNetCore`:

```csharp
public static class TasselliOidcRegistration
{
    /// <summary>
    /// Reads a registration and leaves its handle usable. It refuses what RedeemAsync
    /// refuses, with the same codes. The answer can be out of date at the confirm.
    /// </summary>
    public static Task<OidcRegistrationPreview> PeekAsync(
        HttpContext http, string handle, CancellationToken ct = default);
}

/// <summary>
/// What the provider asserted, for a check before the sign-up. It proves nothing at the confirm.
/// </summary>
public sealed class OidcRegistrationPreview
{
    public string ProviderId { get; }
    public string Issuer { get; }
    public string Subject { get; }
    public ExternalAccountNamespace? ExternalAccount { get; }
    public string? Email { get; }
    /// <summary>False also when the provider does not say.</summary>
    public bool EmailVerified { get; }
    public bool? EmailDomainOwnerVerified { get; }
    public bool? IsPrivateEmail { get; }
    public string? DisplayName { get; }
    public Uri? PictureUrl { get; }
    public DateTimeOffset ExpiresAt { get; }
}
```

The values and their names are those of `OidcExternalIdentity`, without its two times.
`ExpiresAt` is the end of the handle. The constructor is internal, and `ToString()`
prints no value.

### Why a look cannot replace the redeem

- **No session.** `ContinueLoginAsync` accepts only a `RedeemedOidcRegistration`, and only
  the redeem creates one.
- **No link by mistake.** The preview is not an `OidcExternalIdentity` and does not
  contain one. Code that creates or links an account with the identity, and
  `ILoginProviderLinks.ResolveAsync`, do not accept it.

The second point stops a mistake, not an intention. The account and link tables belong to
the application, and it can copy the values by hand. It would then lose the single use,
and the look would still open no session.

### The rules of a look

The look and the redeem share the code of their checks, in this order, so they cannot
drift apart:

1. The request is a write of a browser client with its CSRF header, as for the redeem. The
   route should be a `POST` with the handle in the body, which keeps it out of addresses.
2. Sign-in with external providers is enabled.
3. The handle exists, its secret matches, and it belongs to this client and application.
4. It is not spent and not expired.
5. The runtime provider is still active, through `IExternalAccountAdmission`.

The redeem spends the handle between 4 and 5, and the look does not. So a look at a
disabled provider is refused and leaves the handle, which works again if the provider is
enabled in time.

"Not spent" also means that no attempt is reserved. A redeem reserves the only attempt and
then marks the row as consumed, in two statements. If the process stops between them, the
handle can never be redeemed, and a look must refuse it too.

**It writes nothing.** The redeem is conditional on the version of the row. A look that
changed the row, for example to count itself, could make a confirm at the same moment
fail.

**It does not ask whether the identity is linked now.** Only
`ILoginProviderLinks.ResolveAsync` could tell, and it may create an account at a first
login. The redeem does not ask either. The application looks in its own link table, and
this is why the preview has the subject.

### What can change between look and confirm

The identity cannot: both calls read the same stored value. The rest can:

| Change | What the confirm does |
| --- | --- |
| The address was taken, or the invitation was withdrawn | The rules of the application refuse it. The handle is spent, as today |
| The runtime provider was disabled | `Authentication.MethodUnavailable`. The handle is spent, as today |
| External sign-in was switched off | `Authentication.MethodUnavailable`. The handle is kept, as today |
| The handle expired | `Authentication.InvalidProof` |
| Two confirms with one handle | One redeems it. The other gets `Authentication.InvalidProof` |
| Two confirms with two handles of one identity, from two tabs | Both can redeem. Only the unique key on the link prevents two accounts, as today |

### Error codes

No new one. In a route of the application these are exceptions, as for the redeem:

| Code | When |
| --- | --- |
| `Authentication.InvalidProof` | Unknown, malformed, spent or expired handle, or one of another client or application |
| `Authentication.MethodUnavailable` | External sign-in is off, or the runtime provider is no longer active |
| `Authentication.ClientRejected`, `Authentication.CsrfRejected` | The request is not a valid write of a browser client |

`UseTasselliExceptionHandler` answers 400 for the first row. It has no status for the
others, so the route has to catch them, with 403 recommended.

### Which sign-ins it covers

- **Fixed OIDC providers and runtime providers**, OIDC and OAuth, in the same way: both
  store the same registration. Only a runtime provider has rule 5.
- **Native clients: no.** They get no registration handle today, because the flow that
  creates one starts in a browser session client. A native completion belongs to the
  application, which has the identity there. If native clients get handles one day, the
  look should come with them.

### Stores written by a host

`ILoginContinuationStore` gets no new member. The look calls only `FindAsync`, as the
redeem already does first. Its summary will say what the look relies on: the read has no
side effect, and it returns the current `Attempts` and `ConsumedAt` and the full
`ExternalAccount`. A store that returns old values can only make a look wrong. The redeem
still decides with its conditional write.

### Compatibility

Additions only, with no change in schema, configuration or wire. The Kit needs no change
as far as its documentation tells: the check is a route of the application, like the
confirm. This is untried.

### Test plan

- A look, a second look and then a redeem return the same values, for a fixed and for a
  runtime provider, and the expiry stays the same.
- Many looks in parallel with one redeem never make the redeem fail.
- Refused: a handle of another client, of another application, spent, expired, malformed,
  and one that is reserved but not consumed. A refused look spends nothing.
- A look at a disabled provider is refused, and the handle works after the provider is
  enabled again. The same with external sign-in switched off. An admission that throws
  leaves the handle too.
- `ResolveAsync` is never called, and the look writes no row and no audit entry.
- A request without the CSRF header, and one of a native client.
- A new property of `OidcExternalIdentity` that the preview does not have fails a test.
- The conditions of the store on SQLite, PostgreSQL and SQL Server.

### Delivery plan

One change: the method, the type, the tests, and the section in `oidc-login.md` with the
sample above. The redeem moves to the shared checks and keeps its behaviour.

## Security considerations

| Threat | Control |
| --- | --- |
| Somebody has a handle of another client | They get `Authentication.InvalidProof`, the same as for a handle that does not exist, whether it is live, spent or expired. The provider is checked only after the client matched. The owner can still use the handle |
| Somebody guesses handles | The secret has 256 random bits, and only its hash is stored |
| A script in the page, or somebody with the cookies, the CSRF token and the handle | They can look as the person can, and the person does not notice, because the handle is not spent. They could already redeem it. The check should answer with the decision only |
| The check tells who has an account | The address is fixed in the handle, so each new address needs a new sign-in at the provider, as today. The application must not search for an unverified one, and must limit the answer for a provider that a customer configures |
| A look used to create an account | See [above](#why-a-look-cannot-replace-the-redeem) |

- **Limits.** Tasselli adds none. More looks at one handle return the same values. Each
  one costs a read by primary key and a decryption, and for a runtime provider a read of
  its definition. The route should have the rate limit of the other sign-up routes. A
  counter in the row would break the rule that a look writes nothing.
- **Fails closed.** When the store or the source of the providers fails, the look fails
  and the handle stays.
- **Audit.** Nothing is written, because nothing changes. The redeem writes nothing
  either. The callback has already recorded a rejected sign-in.
- **Personal data.** Nothing new is stored, and the row lives as long as before.

## Drawbacks

- A second call that reads the identity, and an application may forget to check again at
  the confirm. The guide shows both routes for this reason.
- The rules of the application need a small type of their own, because the look and the
  redeem return different ones.

## Rationale and alternatives

- **Return the `OidcExternalIdentity`.** Simpler, and one function could check both. But
  the look would then fit wherever an account is created or linked.
- **Leave out the subject.** A look could then never make a link. But the application
  could not refuse an identity that it blocks or that was linked in another tab.
- **Exchange the handle for a new one at the check.** Every check writes, and when the
  answer is lost on the way, the person has neither handle.
- **Let the application store a redeemed registration.** It needs a format that can be
  stored and read back, and every application would have to rebuild the binding, the
  expiry and the single use.
- **A new member on the store.** Every store written by a host would have to add it, or a
  default would have to stand in. `FindAsync` already reads all that is needed.
- **Check at the callback.** `ResolveAsync` sees the identity there, but it runs for every
  sign-in, has no answer for "refuse this sign-up", and comes before anything the person
  types, such as an invitation code.

If nothing changes, an application that checks early keeps the registration in memory and
works with one instance only.

## Prior art

- ASP.NET Core Identity keeps the external login in a cookie. Its page reads it with
  [`GetExternalLoginInfoAsync`](https://learn.microsoft.com/dotnet/api/microsoft.aspnetcore.identity.signinmanager-1.getexternallogininfoasync)
  when it shows the form and [again at the
  confirm](https://learn.microsoft.com/aspnet/core/security/authentication/social/additional-claims).
  Here the second read is a redeem, so that one sign-in at the provider creates at most
  one registration.
- Keycloak checks for an existing account in its [first login
  flow](https://www.keycloak.org/docs/latest/server_admin/), before it creates the user.
  The rules run inside Keycloak. Here they stay in the application.

## Unresolved questions

Accepted on 2026-12-25 with the recommendation below.

1. **Should the preview have the subject?** Recommended: yes. Without it a look could
   never make a link, but the check would miss two refusals that the confirm then gives:
   an identity that the application blocks, and one linked meanwhile.

## Future possibilities

- Registration handles for native clients, with the same look.
