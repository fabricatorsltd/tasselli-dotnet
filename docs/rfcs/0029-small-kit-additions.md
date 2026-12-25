# RFC 0029: Seven small Kit additions

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-25
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/59
- Tracking issue: [#64](https://github.com/fabricatorsltd/tasselli-dotnet/issues/64)
- Supersedes: None
- Superseded by: None

## Summary

Seven optional additions to the
[SvelteKit Kit](https://github.com/fabricatorsltd/tasselli-sveltekit), the first with a half
in .NET. They do not depend on each other, and each can ship alone. An application that
changes no code sees no change in behaviour or in what goes over the wire.

| # | What is added | Who needs it |
| --- | --- | --- |
| 1 | The fields of a validation error, in the BFF and in the browser | Forms whose backend checks the input |
| 2 | Two operations for sign-in with a provider's native SDK | An app shell that shows the web application and holds its cookies |
| 3 | A context store that opens its binding late, and one for `vite dev` | Applications on Workers |
| 4 | The public scheme and host, sent to a backend on a private binding | A Worker that reaches its backend over plain HTTP |
| 5 | A stricter origin check, only where SvelteKit leaves a gap | An application with a provider that answers by form post, such as Apple |
| 6 | `AuthFlow` tells the page that it is busy, and with what | A page with its own controls around the sign-in |
| 7 | `SecurityPanel` can leave out "Remove" for a method | An application whose own list has a method that must stay |

## Motivation

1. **Validation errors.** The browser learns `Validation.General` and nothing else, so a
   form cannot mark the field that is wrong.
2. **Native SDK.** On a phone the provider's own sheet gives the app an ID token without a
   redirect. Tasselli can check it (`OidcLoginBridge.BeginNativeAsync` and
   `CompleteNativeAsync`), but the Kit has a helper for the redirect only.
3. **Store.** `durableObjectContextStore` checks its binding when it is created, which is
   when the module is imported. A build has no binding, so it fails there.
4. **Private hop.** Tasselli refuses a session request that is not HTTPS, and builds
   provider addresses from the host it sees. Behind a binding that speaks HTTP it sees
   neither the scheme nor the host of the public address.
5. **Origin.** The origins that SvelteKit is told to trust for one callback may post to
   every form of the application. The guide asks each form action to check for itself.
6. **Busy.** `AuthFlow` gives `busy` only to its `header` and `footer` snippets. The page
   around it does not know that a sign-in is running, or which one.
7. **Remove.** The panel offers "Remove" on every row, also for a method that the backend
   would never let go, for example during a mandatory setup.

## Guide-level explanation

```ts
{ method: 'POST', path: /^\/customers$/, errorFields: true },         // 1, a route
oidcNative({ provider: 'acme', path: '/auth/oidc/acme/native' })      // 2, entries of the table
const store = dev                                                     // 3
  ? developmentContextStore()
  : durableObjectContextStore(() => env.CONTEXT_STORE);
APP_FORWARD_PUBLIC_ORIGIN=true                                        // 4, configuration
createHandle({ config, routes, crossOriginWrites: ['/auth/oidc/apple/callback'] }); // 5
```

```svelte
<AuthFlow onBusyChange={(activity) => (busyWith = activity)} />              <!-- 6 -->
<SecurityPanel canRemoveFactor={(factor) => factor.method !== 'password'} /> <!-- 7 -->
```

```csharp
services.AddTasselliValidation(options => options.NameFields = true, assembly); // 1
```

## Reference-level explanation

### 1. The fields of a validation error

**What .NET writes today.** The answer names the field only when the code builds a
`FieldValidationError`:

| Source | In the answer | Field |
| --- | --- | --- |
| A handler that returns a `FieldValidationError` | `error.field` and `error.max` | Yes |
| The same inside a `ValidationError` | `error.errors[]`, each with `field` and `max` | Yes |
| A validator run by `AddTasselliValidation` | `error.errors[]`, each with `code` and `description` | **No**: `RequestValidation` drops the property name |

So both sides need a change, and each is useful without the other.

**.NET.** An overload `AddTasselliValidation(Action<RequestValidationOptions>, params
Assembly[])`. With `NameFields = true` each failure with a property name becomes a
`FieldValidationError`. The name is the property path in camel case, segment by segment:
`Lines[0].PostalCode` is `lines[0].postalCode`. A rule about the whole request has no name
and stays as it is. The default is `false`, because the member is new on the wire.

**Kit.** `errorFields: true` on a route or a ceremony entry, like `errorUserId`. Both shapes
of the table are read, and the error then carries this on `AppError`, in the JSON of
`errorResponse` and on `AppRequestError`:

```ts
fields?: readonly { field: string; code: string; max?: number }[]
```

- **Limits:** the first 20 entries. A field has up to 100 characters: names of letters,
  digits and `_`, joined by dots, with indexes. A code has up to 64 characters among
  letters, digits, `.` and `_`: the default codes of a validator have no dot, such as
  `NotEmptyValidator`. An entry that does not fit is left out, as is a `Bff.` code.
- **No message text.** `description` never reaches the browser. A validator can put the
  rejected value in it, in the language of the backend. The page has its own text for each
  code.
- **An entry with a uniform `refusal`** cannot set the flag, or it would tell its reasons
  apart.

### 2. Sign-in with a provider's native SDK

```ts
export function oidcNative(options: {
  provider: string;
  /** The backend route; `/begin` and `/complete` are added. */
  path: string;
  /** More members of the begin's answer for the page, such as a client id. */
  answer?: readonly string[];
  /** More fields of the completion, such as a single-use code. */
  fields?: Readonly<Record<string, FieldRule>>;
}): Readonly<Record<string, CeremonyEntry>>;
```

It returns the operations `/oidc/<provider>/native/begin` and `/complete`. A table can
express both today with a `start` and a `write`; the helper gives the right limits and the
single use, which are easy to miss.

**Who it is for.** An app shell: a native app that shows the web application in a web view.
The web view holds the cookie of the BFF, and the session at the end is the same browser
session as after a redirect. A native client with tokens of its own does not use the BFF
([native app guide](../content/native-app.md)).

**Why the reauthentication differs.** The Kit guide says that
`/reauthentication/external/<id>/native/complete` is not a BFF operation. That stays true:
Tasselli maps that route itself and serves it to native sessions only. For a sign-in
Tasselli maps no native route. The host maps two over the bridge, and can bind them to a
browser client as it does for the redirect:

```csharp
OidcLoginContext context = TasselliOidcLogin.CreateContext(http, "/");
OidcNativeChallenge challenge = await bridge.BeginNativeAsync(
    http, acme, clientId: "ios", context, clientBinding: context.ContextId);
return Results.Ok(new { challengeId = challenge.Id, challenge.Nonce, challenge.ExpiresAt });
```

The completion makes the same context and calls `CompleteNativeAsync`.

**The flow.**

1. **Begin.** The BFF keeps the challenge id in the sealed context. The page gets
   `{ nonce, expiresAt }` and the members named in `answer`.
2. **SDK.** The page asks the shell for the sheet of the provider, with that nonce, and
   gets an ID token.
3. **Complete.** The page sends `{ nonce, idToken }`. The BFF drops the challenge, then
   sends both with its id. The ID token has up to 16,384 characters, as in .NET.
4. **Finish.** The host has recorded the login in the continuation cookie, as a callback
   does. The page calls `/login/oidc/complete`, which signs in or asks for the second
   factor.

**What binds it.** The challenge id never reaches the page, so only this browser's context
can complete it. The host also stores a hash of the nonce, the native client and
`clientBinding`, and that value comes from the browser's client cookie, which the BFF holds.
A sign-in or a new binding in between makes the backend refuse.

**What a replay gets.**

| Replay | Answer |
| --- | --- |
| The same request id, after a success | The first answer, from the receipt |
| The same request id, after a refusal | 409 `Bff.ChallengeExpired`: the challenge is spent, begin again |
| The same request id, after a lost answer | 409 `Bff.OutcomeUnknown` |
| A new request id | 409 `Bff.ChallengeExpired`, nothing sent |
| The same token straight to the backend | `Authentication.ExternalRejected`: the challenge is spent |

A browser holds one challenge at a time. A passkey begun after the native sign-in replaces
it, also one that `passkeyAutofill` starts, so an app shell should leave that option off.

### 3. The context store on Workers

An application on Node has `fileContextStore`, which is marked for one process and refused
when the configuration says `shared`. On Workers there is `durableObjectContextStore`.

**The binding, late.** `durableObjectContextStore` also takes a function that returns the
namespace. The function is called at each use, never at creation. A missing binding then
answers 503 `Bff.ContextUnavailable` with a line in the log, like any failure of the store.
A value that has `idFromName` is a namespace, also if it can be called.

**For `vite dev`.** `developmentContextStore()`, from `/context/development`, keeps the
records in memory. They survive the reload of a module and not a restart. It is for a
development server that runs in the Workers runtime, without files and without the second
Worker that hosts the objects. On Node the file store works in `vite dev`.

Two barriers keep it out of production. Each one is enough:

1. **It is not in the build.** The subpath has the export condition `development`, which
   Vite sets for its development server. Under every other condition the module holds only
   a function that throws. A production build that calls it stops when the module loads,
   before it serves anybody.
2. **It works only on the local machine.** The store carries a mark, and the context layer
   refuses it with 503 `Bff.InvalidConfiguration` unless the configured public origin is
   `localhost`, a name under it, or a loopback address. This also covers a build made with
   the development condition, and a development server opened to the network. On a local
   origin the store is accepted with `contextStore: 'shared'` too, so the configuration of
   a Workers application stays as it is. `namespacedStore` has to carry the mark over.

The second barrier has a price: a phone on the local network cannot use this store.

### 4. The public address on a private hop

A setting, `forwardPublicOrigin` (`APP_FORWARD_PUBLIC_ORIGIN=true`). The Kit then sends
`X-Forwarded-Proto: https` and `X-Forwarded-Host` with the host of the configured public
origin.

- **From the configuration only.** Nothing of the request is read. `extraHeaders` cannot
  set either name, as today. With the setting on, both names belong to the Kit, so a
  session strategy cannot set them either.
- **On every request the Kit builds for the backend:** the transport, the realtime relay,
  the notification and presence streams and the unsubscribe forwarder. Each builds its own
  headers, so an option of the transport alone would miss three of them.
- **Only with `BACKEND_BINDING`.** Without a binding the backend has an HTTPS address of its
  own. The configuration refuses the setting there.

**What the backend must do.** ASP.NET Core believes these headers only from an address it
was told to trust:

```csharp
app.UseForwardedHeaders(ClientIpExtensions.CreateForwardedHeadersOptions(options =>
{
    options.KnownProxies.Clear();     // both lists start with loopback
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Add(IPAddress.Parse("10.0.0.5")); // where the tunnel connects from
    options.AllowedHosts.Add("app.example");
}));
```

- It comes first in the pipeline, before anything reads the scheme or the host.
- `CreateForwardedHeadersOptions` leaves out `X-Forwarded-For`: the client address keeps
  coming with the BFF secret. `ASPNETCORE_FORWARDEDHEADERS_ENABLED` stays off, because it
  trusts every sender.
- **The BFF secret does not protect these two headers**, since they are read before it.
  Whoever can connect from the trusted address can claim HTTPS, so that address must belong
  to the tunnel alone and the port must be closed to everyone else.

If the backend does not trust the hop, it sees HTTP and Tasselli refuses the session. The
mistake shows at once and opens nothing. The hop itself stays readable on the private
network, with the BFF secret and the session cookies on it. HTTPS there is still better.

### 5. The origin of a write

SvelteKit 3.2 already refuses most of these writes:

| Write from another origin | Today |
| --- | --- |
| A form post, plain text, or no content type; POST, PUT, PATCH and DELETE | Refused by SvelteKit, also without an `Origin` |
| JSON or another type | The browser asks first with a preflight, which fails unless the application answers it |
| A remote function | Refused by SvelteKit, whatever `trustedOrigins` says |
| An operation of the Kit | Refused by the Kit: exact origin and token |
| **A form post from an origin in `trustedOrigins`** | **Accepted on every route of the application** |
| Anything, in `vite dev` | Not checked by SvelteKit |

`csrf.checkOrigin` no longer exists in SvelteKit 3; only `trustedOrigins` does. So one gap
is left: Apple's origin has to be trusted for one callback and is then trusted everywhere.
The context cookie is `SameSite=Lax` and does not come with such a post, unless the
application chose `none`. The rest depends on the application's own cookies and forms.

That does not justify a handle of its own, which would also have to be mounted in the right
order. It becomes an option of `createHandle`:

```ts
/** Paths that take a write from another origin. When set, every other path refuses one. */
crossOriginWrites?: readonly string[];
```

- A method other than GET, HEAD and OPTIONS with an `Origin` that is not the public origin,
  `null` included, answers 403 `Bff.CsrfRejected` unless its exact path is listed.
- A request without an `Origin` passes. Browsers send it on every write, so this is another
  server, such as a webhook sender. SvelteKit still refuses it for the form types.
- The application's own calls with `event.fetch` pass.
- It can only refuse more: `trustedOrigins` still has to name the provider.

### 6. AuthFlow says that it is busy

```ts
onBusyChange?: (activity: AuthFlowActivity | undefined) => void;
type AuthFlowActivity =
  | 'password' | 'passkey' | 'totp' | 'recovery'
  | 'email-link' | 'password-reset' | 'provider' | 'cancel';
```

The page cannot make the flow busy, so this is a callback, like `onSignedIn`, and not a
bindable prop, like `mode`. The value says what is running, so a page can speak of the
fingerprint for a passkey and not for a password; `undefined` means idle.

- It is called on each change, not at mount, and with `undefined` when the component goes
  away while busy. `onSignedIn` comes before the final `undefined`.
- While the browser leaves for a provider the value stays `provider`, as the controls stay
  locked. If the page comes back from the browser's cache, it becomes `undefined`.
- A passkey offered in the autofill is not busy until the person picks one. The wait for an
  approval in the app is not busy either: the person can still choose another method.

### 7. SecurityPanel without "Remove" on a row

```ts
/** Offer "Remove" for this method. It hides the button only: the backend decides. */
canRemoveFactor?: (factor: SecurityFactor) => boolean; // default: every method
```

It is a function and not a switch such as `removePassword`, because Tasselli's own list and
its removal route know passkeys, the authenticator app and device keys only: a row for a
password exists where an application serves its own list, with names the Kit does not know.

The row, its details and "Rename" stay. The panel shows no reason; a page can give one with
`factorRow`. An application that wants the rule enforced puts it in its backend.

### Compatibility

Additions only, on both sides. Every new member of a type that an application may build
itself is optional. If [RFC 0018](0018-framework-free-kit-core.md) is accepted, items 1 to 4
belong in its core.

### Test plan

- **Fields:** both shapes, each limit, no text of the backend in any answer; both sides
  unchanged without the option.
- **Native:** each row of the replay table, another browser, a binding that changed.
- **Store:** a binding that appears after the creation; a production build that calls the
  development store, also inside `namespacedStore`; a public origin that is not local.
- **Private hop:** the two headers on each kind of request, also when the browser sends its
  own; a strategy that sets one; a host with and without the trusted address.
- **Origin:** each row of the table, against a built application.
- **Screens:** each activity and its order with `onSignedIn`, unmount while busy, the return
  from the browser's cache; a row without "Remove", also while its dialog is open.

**Not yet verified:**

| Question | Why it matters |
| --- | --- |
| Does the `development` condition reach the Kit in `vite dev`, on Node and in the Workers plugin? | If not, the store refuses to start and needs another first barrier |
| Does the native recipe work against a running host, with `ContextId` as the binding? | It was read in the source and not run |

### Delivery plan

Items 6 and 7 first, then 3 and 4 with a page in the guide, then 1, 2 and 5. The .NET half
of item 1 goes in a minor release of Tasselli, before or after the Kit.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| Backend text in the browser | A validation message repeats what a person typed | Only the field, the code and a number |
| A stolen ID token | It is sent from another browser | The nonce and the challenge belong to one context and one client binding, once |
| Sessions in memory in production | The development store is deployed | The two barriers of item 3 |
| A false scheme or host | A client sends `X-Forwarded-*` to the BFF | Never read; the values come from the configuration |
| A hidden button taken for a rule | A person calls the removal without the panel | The backend decides; the guide says so |

A visitor without a session learns nothing new, and Tasselli writes no new audit entry.

## Drawbacks

- Seven unrelated items in one text are harder to review than one.
- Each option is one more thing to document and to keep.

## Rationale and alternatives

- **Always send the fields.** Applications whose backend already names them would see a new
  member without asking for it.
- **Run the Durable Object locally** in place of a development store. Closest to production
  and still possible, but it needs a second Worker beside each development server.
- **Set the forwarded headers in the application's own send port.** Possible today for the
  calls that go through it. Each application then writes headers that decide about HTTPS.
- **Only document item 5.** This is what the guide does today, for every form action.

## Prior art

- [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) shows an error with a list of fields.
  Its example carries the text; this list has only codes.
- `trustedOrigins` of [SvelteKit](https://svelte.dev/docs/kit/configuration) counts for the
  whole application. Item 5 narrows it to paths.

## Unresolved questions

Accepted on 2026-12-25 with the recommendation of each question below.

1. **Keep item 5, or only document it?** Recommended: keep the small option. It closes the
   gap for all forms at once, and costs a few lines.
2. **Turn `NameFields` on for everybody later?** Recommended: decide after a release with
   the option, in a minor release with a note.

## Future possibilities

- Linking a provider to an account through its native SDK, for a signed-in person.
- `onBusyChange` on the other components, if a page needs it.

## Implementation notes

Where the code differs from the text above:

- **Native sign-in.** The begin answers once: a repeat of the same request id is 409
  `Bff.OneTimeResponseAlreadyDelivered`, so no receipt keeps the nonce. After a native
  completion the state has no `oidc` outcome. `CompleteNativeAsync` throws when it refuses,
  so the host's route has to catch it and answer 4xx; the guide shows it.
- **`crossOriginWrites`** takes one entry that is not an exact path: the route of the own
  return addresses, see
  [RFC 0031](0031-own-provider-callback.md#implementation-notes).
- **Validation fields.** The limit of 20 counts the entries that fit; one that names no
  field takes no place. Two operations of the table on one backend route must agree on
  `errorFields`, or the table throws.
