# RFC 0018: A framework-free core for the Kit

- Status: Accepted
- Target version: Not scheduled
- Created: 2026-12-22
- Discussion: https://github.com/fabricatorsltd/tasselli-dotnet/discussions/49
- Tracking issue: None
- Supersedes: None
- Superseded by: None

## Summary

This RFC splits the [Kit](https://github.com/fabricatorsltd/tasselli-sveltekit)
in two layers: new packages with no framework in them, and the SvelteKit
packages, which become a thin layer on top. The core also gets a handler for
standard `Request` and `Response` objects, so an application that is only static
files can run the BFF next to them. Products on SvelteKit keep their imports and
their behavior. Kits for other frameworks, such as Angular, Vue and React, build
on the core and have RFCs of their own. Nothing changes in the .NET packages.

## Motivation

Tasselli's .NET packages work with any front end, but the Kit works only with
SvelteKit. A team on another framework has to write again the parts that are
easy to get wrong: the sealed context, CSRF, session refresh across tabs,
step-up, retries that do not repeat a write, and held action confirmations.

A second Kit written as a copy would be worse. Each change of the wire contract
would be made, tested and secured once per framework.

The current code is closer to a shared core than its name says. In
`main` of the Kit at `a9fc2f9`:

| Package | Bound to Svelte or SvelteKit |
| --- | --- |
| `sveltekit-bff` (about 13,600 lines) | One file imports SvelteKit code (`input.ts`). The others import its types, nearly always `RequestEvent` |
| `sveltekit-presentation` | One type in one file (`locale.ts`) |
| `sveltekit-seo` | `error()` in `head.ts`, and the `Seo` component |
| `sveltekit-ui` | The components; of the TypeScript files, `context.ts`, `confirm.ts`, `props.ts` and `workflow-form.ts` |
| `sveltekit-tools` | The Svelte parser in `text.ts` |

A prototype compiled a copy of `sveltekit-bff` against a request type written by
hand, with no SvelteKit in it. Only `hooks.ts` and `testing.ts` failed, on
members that belong to SvelteKit. `input.ts` compiled against placeholders for
the three functions it imports. The real `RequestEvent` is assignable to the
hand-written type without a cast. The prototype checked types and ran nothing.

## Guide-level explanation

### A product on SvelteKit

Nothing to do. `@tasselli/sveltekit-bff/session` and every other subpath keep
their names, exports and types. The packages bring the core as a dependency.

### A static application

An application built to static files, for example with Angular or Vue, has no
server of its own. The core supplies one for the BFF routes:

```ts
import { createBff } from '@tasselli/bff';
import { bffRoutes, createWebHandler } from '@tasselli/bff/web';

const bff = createBff({ config, store, providers: [google()], oidc: { returnPath: '/login/oidc' } });

export const handle = createWebHandler({
  config,
  apiBase: '/api',
  routes: [
    ...bffRoutes(bff, { callbacks: { google: '/auth/oidc/callback/google' } }),
    { method: 'GET', path: '/api/orders/{id}', handler: readOrder },
  ],
  clientAddress: (request, platform: HostPlatform) => platform.remoteAddress,
});
```

`handle(request, platform)` answers a `Response`. Under `apiBase` it always does,
with a JSON 404 for an unknown path. Elsewhere it answers `undefined` when no
route matches, so the host serves its files for the rest. A refusal, a locale
redirect or a honeypot answer can come first. It runs on Node, on
Cloudflare Workers and in any server that speaks `Request` and `Response`. The
browser reaches files and BFF on one origin.

In the browser the application uses the same client as SvelteKit does:

```ts
import { createClient } from '@tasselli/presentation/client';

const client = createClient();
const state = await client.state();
```

### A kit for another framework

It supplies four things: an adapter from its request to the core's, the place
where hooks run, its own components, and a small binding from the core's stores
to its reactive values. The core supplies the rest.

## Reference-level explanation

### Packages

| New package | From | Content |
| --- | --- | --- |
| `@tasselli/bff` | `sveltekit-bff` | Everything but the SvelteKit handles, `/input`, the SvelteKit part of `/testing` and the wrapper around adapter-node; plus `/web` and the Node-only `/node` |
| `@tasselli/presentation` | `sveltekit-presentation` | All of it |
| `@tasselli/seo` | `sveltekit-seo` | All but the component |
| `@tasselli/ui-core` | `sveltekit-ui` | Ceremony, step-up, passkeys, notifications, webhooks, preferences, shortcuts, focus, toasts, links, messages, theme |

- Subpaths keep their names: `@tasselli/sveltekit-bff/session` offers what
  `@tasselli/bff/session` does, with its types bound to SvelteKit (see
  Callbacks). Moving code to the core is then a mechanical change, and so is
  reading the documentation of either.
- `@tasselli/bff/node` holds `nodeHubConnector`, which the notification and
  presence streams need on Node, and the forwarder for one-click unsubscribe.
  Both live in the adapter-node wrapper today. It keeps exporting the connector
  and keeps its `unsubscribe` option. `/node` also has a small listener that
  turns requests of Node's HTTP server into `Request` and `Response`.
- None of the new packages has a framework as a dependency, a peer or a type.
  A check like `check-runtime-imports.mjs` fails the build when one appears in
  the source, the output or a declaration file.
- `sveltekit-tools` stays as it is. Its catalog and SEO checks can move later.
- All packages share one version, as today, and depend on each other with an
  exact version.
- The `fabricators.tasselli` ranges and `fabricators.runtime` markings move with
  the code they describe. The SvelteKit packages repeat them, because hosts read
  them there.

### The request

```ts
// @tasselli/bff
export interface BffEvent {
  readonly request: Request;
  readonly url: URL;
  readonly params: Readonly<Partial<Record<string, string>>>;
  readonly route: { readonly id: string | null };
  readonly cookies: BffCookies;                    // get, getAll, set, delete, serialize
  readonly locals: object;
  readonly platform?: unknown;
  readonly isSubRequest: boolean;
  getClientAddress(): string;
  setHeaders(headers: Readonly<Record<string, string>>): void;
}

export type BffHandler<E extends BffEvent = BffEvent> = (event: E) => Response | Promise<Response>;
```

These are the members the BFF uses today. `RequestEvent` has all of them, so
SvelteKit needs no conversion. An adapter for something else must keep four
rules, and a shared test suite checks them:

- One `cookies` object for the whole HTTP request, also when the event is
  copied. The code keys its state per request by that object, and a second one
  would create a second browser id and CSRF token.
- `cookies.get` sees what `set` and `delete` did earlier in the same request.
- The members survive `{ ...event }`: own properties, not a class's prototype.
- The cookie methods work when called through an object derived from `cookies`,
  as the realtime gate does. A class with `#private` fields would throw there.

The same `Request` object is passed on too, unless the code replaces it itself.

**Callbacks.** A product's callback, such as `onUnauthorized`, takes the event
too. If the core typed it as `BffEvent`, a callback written for `RequestEvent`
would no longer compile. The option and result types therefore take the event as
a last type parameter with `BffEvent` as its default. A plain re-export would
give products that default, and `event.platform?.env` would stop compiling. So
the SvelteKit package exports its own alias or typed wrapper, bound to
`RequestEvent`, for every type and function that mentions the event: factories,
options, results, `Session`, `SessionStrategy`, `ContextLayer`, `Transport`,
`Send`, `BffConfig` and the configuration helpers. Only exports without an event
are re-exported as they are. The handlers accept only the bound event, so a
callback never receives less than it asks for. `BffConfig` and the `bindings`
callback of `bffConfigFromBindings` are the exception: they get only `platform`,
as today, typed from the bound event. The Node wrapper and the unsubscribe Worker
have nothing else to give them.

**Errors.** Core code throws `AppError` or returns a `Response`. It never calls
the `error()` or `redirect()` of a framework. `head.ts` throws a
`PageNotFoundError` with the message it has today, which the SvelteKit package
turns into `error(404)` and the web handler into a 404.

### Hooks

`createHandle` mixes rules with the SvelteKit way to run them. The rules move to
the core as three steps that share one explicit state:

1. `openRequest(event)`: trace, configuration, host check, route policy and
   locale redirect. It returns a finished answer or the state.
2. `resolvePresentation(state, locale)`: runs after the host's locale
   middleware, because that middleware supplies the locale. It can also end the
   request, with a finished 500.
3. `finishResponse(state, response)`: security headers, cache rules, `Vary`,
   robots and language headers.

The state carries the route policy, the presentation in force, including one
adopted from the account while the route ran, and whether the answer depends on
the visitor. The last one covers a locale middleware that answers by itself:
that answer is `no-store` and varies on `Cookie` and `Accept-Language`, as
today. Refusals and redirects keep their own policies. A locale middleware that
fails before the route gets a finished 500; after it, the error is thrown again.

On a public route the state also supplies the request the locale middleware gets,
without `Cookie` and `Accept-Language`, and the markup of the page sees nothing
of the visitor. Otherwise one person's language could end up in a page that a
shared cache stores. That request takes over the body, so it is made only when
there is a locale middleware.

Cookies and the headers given to `setHeaders` are on the response before
`finishResponse` runs, because a cookie forces `no-store`. SvelteKit does this
already; the web handler does the same.

`createHandle` in the SvelteKit package runs the steps around `resolve` and keeps
the page placeholders. The web handler runs them around its route. The honeypot
and the realtime gate are split in the same way. In the web handler the honeypot
runs after `openRequest` and before the route list, so its decoy paths need no
route. It answers before the presentation is known, so its answer is `no-store`
and varies on `Cookie` and `Accept-Language`.

### The web handler

SvelteKit and its adapters do some work before the Kit runs. The core cannot
assume it, so `createWebHandler` does it, with these rules:

| Concern | Rule |
| --- | --- |
| Host | The `Host` header, or the URL with `hostCheck: 'url'`, must match `publicOrigin`; else 421, as today |
| Cross-site form posts | A `POST`, `PUT`, `PATCH` or `DELETE` with a form content type (`application/x-www-form-urlencoded`, `multipart/form-data`, `text/plain`), or with none, needs an `Origin` equal to `publicOrigin`; else 403. A provider callback accepts the origins of the providers it serves |
| Routes | A list of method and path pattern, matched on the path of the parsed URL, where `.`, `..` and backslashes are already resolved. A path with an encoded slash or backslash, or an empty segment, matches nothing. An unknown method on a known path answers 405 |
| Parameters | Decoded once; a bad escape matches nothing |
| Body | At most 512 KiB unless a route sets another limit, counted while it is read; else 413. The smaller limits inside the BFF stay |
| Client address | `clientAddress` is required. The handler never reads `X-Forwarded-For` by itself |
| Cookies | `Secure`, `HttpOnly`, `SameSite=Lax` and an explicit path unless the caller says otherwise. Each `Set-Cookie` is its own header |
| `HEAD` | Runs the `GET` route, which still sees the method `HEAD`, then cancels and drops the body |
| Unexpected error | An `AppError` keeps its status and code. Anything else is a 500 with a code and the trace id; the message only goes to the log |
| Disconnects | The host passes a `Request` whose `signal` aborts when the client leaves, and the handler keeps it when it wraps the body. It ends streams, and reaches a backend call only on routes with `abortWithRequest`, as today: a closed tab must not cut a write or a session refresh |

- `bffRoutes(bff, options)` lists the routes of the ceremonies the BFF enabled,
  with state, cancel, navigation and the provider callbacks. Notifications,
  presence, search and webhooks have one such function each.
- The first version has no WebSocket relay. A realtime hub on Node still needs
  the wrapper around adapter-node, and Workers need the current relay. Streams
  that are plain responses, such as the notification stream, work; on Node they
  need `nodeHubConnector`.
- One-click unsubscribe is a post from a mail provider with no `Origin` of the
  application. `unsubscribeRoute()` serves it on Node with the existing
  forwarder and is the only route that skips the origin check. It reads no
  cookie and forwards only what the forwarder allows today. The forwarder answers
  everything under its prefix with its uniform answers, in place of the 405 and
  413 of the table, and the path stays out of the logs because it holds a token.
  Workers keep the separate Worker.
- The handler serves no files. Every server and CDN already does, and a file
  server would be new attack surface.

### Browser code

`@tasselli/ui-core` holds logic and messages, not components. The notification
feed and the toaster already offer `subscribe`, and new state in the core does
the same, so a framework binds it in a few lines: a signal in Angular, a ref in
Vue, `useSyncExternalStore` in React.

- `context.ts` is split: the types and `kitErrorMessage` move, `setContext` and
  `getContext` stay with Svelte.
- `confirm.ts` is split: its helpers move, the types that mention a `Snippet`
  stay. The state of a held confirmation is inside `ConfirmDialog.svelte` today.
  It is extracted into the core, or each kit would write that flow again.
- `theme.css` and the class names it uses become part of the contract, so that
  the components of two kits look the same.
- Focus rules, keyboard behavior and announcements of each component are written
  down in the core's documentation. A new kit implements them and runs the same
  accessibility checks.

### Values that must not change

Renaming packages must not rename data. These stay as they are, and a test holds
each one: the labels that derive keys (`tasselli-sveltekit csrf v1` and the two
like it in `crypto.ts`), cookie names, the format of the sealed context, the
version of the realtime sink, the header names between browser and BFF, the keys
in browser storage, the keys given to `Symbol.for`, the names of stored records
and their lock files, and the names of Web Locks. A
deploy of the new version keeps every session, and a rollback does too.

### One copy of the core

The BFF keeps private state in `WeakMap`s and tests errors with `instanceof`.
Two copies of `@tasselli/bff` in one application break both. Exact versions
prevent this in normal use, but detection is only partial today:
`createNotifications` and its siblings throw at construction, while a session on
a layer from another copy runs without its lock per browser, and an `AppError`
from another copy is not recognized. The core therefore marks its layers and
sessions with a `Symbol.for` key whose value identifies the copy. A function that
receives an object with the mark of a different copy throws at construction. An
object without a mark, or a product's wrapper around one of this copy, behaves as
today. `AppError` and `BffConfigurationError` get marks too, and the core tests
those in place of `instanceof`. Two copies in one process stay legal: the Node
wrapper is loaded outside the SvelteKit bundle today.

### Test plan

- The existing tests move with their code and pass unchanged, on Node and in
  workerd.
- The two SvelteKit fixtures and the contract test run with no change in their
  source. This is the proof that products need none.
- A type fixture uses the documented callbacks with `RequestEvent` and
  `event.platform?.env`, with and without explicit type arguments.
- An export check compares each SvelteKit subpath, names and types, with the
  last release.
- A new fixture: plain HTML and the client, served by the web handler on Node
  and on Workers, the latter bundled by wrangler.
- The adapter test suite runs against the web handler and SvelteKit.
- The contract test runs a second time through the web handler, against the same
  .NET host: login, second factor, refresh in two tabs, step-up, an action
  confirmation, a retried write and logout.
- Every row of the web handler table, with a hostile request for each.
- A context sealed by the last release opens in the new one, and the reverse.

### Delivery plan

1. `BffEvent` and the type parameter inside the existing packages.
2. The split of the hooks, `head.ts`, `context.ts` and `confirm.ts`, still
   inside the existing packages.
3. The new packages and the re-exports.
4. The web handler and its fixture.
5. Documentation: the core's guides, and what a kit for a framework supplies.

Parts 1 and 2 can ship alone in any Kit release, and the public names stay bound
to `RequestEvent` from part 1. Part 3 comes in one release.
Each step leaves the full verification of the Kit green.

The repository stays `tasselli-sveltekit` for now. Its name is part of the npm
trusted publishing setup of every package, so a rename is planned work and only
pays off with a second framework.

## Security considerations

| Threat | Scenario | Control |
| --- | --- | --- |
| A check SvelteKit made is lost | A static application uses the web handler, and a form on another site posts to it | The handler has its own check of the origin, besides the CSRF token of the BFF |
| Forged client address | A client sends `X-Forwarded-For` to escape limits or network zones | `clientAddress` is required and comes from the host; no header is trusted by default |
| Path confusion | An encoded slash reaches a route or an upstream path it should not | Matching uses the parsed path, and an encoded slash matches nothing; the transport keeps its list of upstream routes |
| Large or slow bodies | A client sends an endless body | The byte limit while reading. Time limits belong to the server in front |
| Secrets in browser code | A framework bundles the server package for the browser | `@tasselli/ui-core` and `@tasselli/presentation` do not depend on `@tasselli/bff`, and a build check holds that. There is no `browser` export condition that throws: wrangler selects `browser` too and would break Workers. The secrets themselves come from the server's environment, which a browser bundle does not have |
| Weaker second implementation | A new kit writes its own session or CSRF code | The core owns both. A kit adapts the request and draws the screens |
| Lost sessions or keys | A renamed label makes every sealed context unreadable | The values listed above are held by tests |
| Supply chain | Four more packages to publish | The same trusted publishing, provenance and exact versions. The names are reserved in the `@tasselli` scope, which the organization owns |

- **Failure mode.** A missing `clientAddress`, configuration or store stops the
  construction or answers 503, as today. No check is skipped with a warning.
- **Unauthenticated callers** reach the same routes as with SvelteKit.
- **What it does not protect.** The headers of the static files, their content
  security policy included, are set by the server that serves them. The guide
  gives a starting policy.

## Drawbacks

- Nine packages instead of five, and a longer release.
- Types with one more parameter are harder to read in error messages.
- A static application gets a small server to run. It is the price of keeping
  session secrets out of the browser.
- The core becomes public API. Today a change in shared code can rename freely
  as long as the SvelteKit packages hide it.
- Work that adds nothing for products on SvelteKit.

## Rationale and alternatives

- **A copy per framework.** The fastest first version, and the most expensive
  one after that: every security fix is written and reviewed several times.
- **One package, `@tasselli/core`.** Fewer names to publish. It would put server
  and browser code in one package and give all of it one set of dependencies.
  Mirrored names also make the move mechanical.
- **The browser talks to ASP.NET Core directly.** Tasselli's session routes
  accept browser origins, so a login is possible today. But retries without a
  second write, step-up proofs and held confirmations live in the BFF, and the
  guides put a BFF in front of browsers. It would need a second client and its
  own security review. See Unresolved questions.
- **A BFF in .NET.** One runtime for a .NET team. It would write the whole BFF a
  second time, in another language.
- **Web components for the screens.** One set for every framework. Forms, focus
  across shadow roots and server rendering would be weaker than what the Svelte
  components offer today, and theming would change.
- **Wait for the second framework.** The split is then made in a hurry, with the
  needs of one framework. Parts 1 and 2 are small and useful alone.

If nothing changes, Tasselli stays a complete solution only for SvelteKit.

## Prior art

- Auth.js moved from one framework to a core on `Request` and `Response` with a
  package for each framework: <https://authjs.dev>.
- TanStack Query keeps a core without a framework and thin adapters:
  <https://tanstack.com/query>.
- Hono shows that one handler on web standards runs on Node, Workers and others:
  <https://hono.dev>.

## Unresolved questions

Accepted on 2027-01-02 with the recommendation of each question below. The code was already on
the main branch of the Kit by then. Where it differs from this text, `docs/spec-deltas.md` of
the Kit says how and why.

1. **Names.** `@tasselli/bff` and its three siblings are free on npm today.
   Recommended: use them.
2. **Order of the frameworks.** Recommended: decide after part 4, in the RFC of
   the first one. The static application of the test plan already shows what
   Angular and Vue would need.
3. **Direct connection to ASP.NET Core.** Recommended: not in this RFC. A small
   test can show which guarantees of the BFF it would lose, before anyone
   designs it.
4. **Support for the core alone.** Recommended: document it for authors of kits
   and for the web handler, and keep the rule that a minor release may break
   before 1.0.

## Future possibilities

- Kits for Angular, Vue with Nuxt, and React.
- A WebSocket relay for the web handler on Node.
- Catalog and SEO checks without Svelte.
- A command that creates a working application for a chosen framework.
