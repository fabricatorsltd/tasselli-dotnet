# Search and usage memory

Tasselli adds two opt-in features for business applications. **Search** fans
one query out in parallel to the providers that the modules of your product
register, asks only the providers the person may use in the current scope, and
merges the answers into one ranked list. **Usage memory** keeps one aggregate
row per person, scope and item used, with a score that decays over time, so
your product can show "frequently used" and "recent" after it has rechecked
every item. Your product writes the providers, the interpreters, the resolver
and the screens.

A host that registers neither sees no change: no table, no route, no service
and no hosted service.

This guide follows the order in which you build it, starting with
[how the parts fit together](/tasselli-dotnet/0.41.0/en/search#how-it-fits-together), then
[search](/tasselli-dotnet/0.41.0/en/search#register-search) and
[usage memory](/tasselli-dotnet/0.41.0/en/search#register-usage-memory). It ends with the
[security notes](/tasselli-dotnet/0.41.0/en/search#security-notes) and the
[reference](/tasselli-dotnet/0.41.0/en/search#reference).

## How it fits together

| Term | Meaning |
| --- | --- |
| Scope | The tenant, company and app the person is working in, from your `IWorkScopeSource`. It never comes from the request |
| Provider | A module's search over its own data, registered with a catalog id, the permissions it needs, the hit types it returns and a time limit. It filters rows itself and returns hits with a score from 0 to 1 |
| Availability | An optional callback that says, per request and scope, which registered providers take part. A provider that is off behaves as if it were not registered |
| Interpreter | Your code that recognizes a pattern in the query, such as a document number or an amount, and turns it into a typed filter |
| Result | One ranked item of the merged answer: type, id, title, optional subtitle, a relative link, the final score and a group |
| Incomplete | A provider the person may use that timed out, failed or was skipped. Its id is listed so the page can say that some results are missing |
| Usage entry | One row per person, scope, kind (`page`, `action` or `record`) and opaque item id, with a decayed score. It is not an event log |
| Resolver | Your callback that takes the stored ids, drops those the person may no longer see and returns the display data for the rest |

| Package | Holds |
| --- | --- |
| `Tasselli.Application` | The contracts, options, error codes and helpers in `Tasselli.Application.Search`, `Tasselli.Application.Usage` and `Tasselli.Application.Scoping`; no ASP.NET or EF dependency |
| `Tasselli.Infrastructure` | The search service, the usage service, the EF and memory usage stores, the sweep, the erasure store and the meters |
| `Tasselli.Search.AspNetCore` | `MapTasselliSearch` and `MapTasselliUsage`, and the caller helpers |
| `Tasselli.Kernel` | `SearchUnavailableError` and `UsageUnavailableError`, the 503 errors |

Search needs `AddTasselliAuthorization` and an `IPermissionRequestBinder`;
both features need an `IWorkScopeSource`.

## Register search

```csharp
builder.Services.AddTasselliAuthorization(Permissions.All); // existing
builder.Services.AddScoped<IPermissionRequestBinder, AppPermissionBinder>(); // existing
builder.Services.AddSingleton<IWorkScopeSource, CompanyScope>();

builder.Services.AddTasselliSearch(options =>
{
    options.Deadline = TimeSpan.FromSeconds(2);
    options.Weights["orders"] = 1.2;
});
builder.Services.AddTasselliSearchProvider<OrderSearch>(
    new("orders", ["orders.read"], ["order"]) { Timeout = TimeSpan.FromMilliseconds(800) });
builder.Services.AddTasselliSearchProvider<CustomerSearch>(
    new("customers", ["customers.read"], ["customer"]));
builder.Services.AddScoped<ISearchProviderScopeInitializer, TenantScopeInitializer>();
builder.Services.AddScoped<ISearchProviderAvailability, ConnectorAvailability>(); // optional
builder.Services.AddTasselliSearchInterpreter<InvoiceNumberInterpreter>();

app.UseRateLimiter(); // after UseRouting, or the policy does not apply
app.MapTasselliSearch("/search", "app-user", "search"); // a policy partitioned per session
```

The catalog is closed: every provider is registered at start. The start fails
when a provider or interpreter id is not 1 to 64 of `[a-z0-9.-]` starting with
a letter or appears twice, when there are more than 32 providers or 16
interpreters, when a descriptor declares no permission, more than 8, or one
that is not in the `PermissionCatalog` (a typo would otherwise hide a provider
from everybody without an error), when `AddTasselliAuthorization` is missing,
when a descriptor declares no type, more than 16 or an invalid one, when a
timeout is outside 100 ms to 15 s, when an option is out of range, or when a
key of `Weights` or `ProviderTimeouts` is not a provider id. Every provider
needs at least one permission. A module that everyone in the scope may search
declares a permission that your authorizer grants to everyone, so the choice
is explicit and the default stays closed.

`MapTasselliSearch` and `MapTasselliUsage` require both named policies, throw
`ArgumentException` for a blank name and `InvalidOperationException` for a
missing service.

### The scope source

```csharp
public interface IWorkScopeSource
{
    ValueTask<WorkScope?> ResolveAsync(ClaimsPrincipal user, CancellationToken ct);
}
```

Search and usage share one port: an item recorded under one scope must never
be read under another. Segments are 1 to 200 characters, not blank, without
control characters. A null scope answers `Search.Forbidden` or
`Usage.Forbidden` (403, never 404: the Kit reads 404 as "this host has no
search").

### Write a provider

A provider searches its own tables and filters rows to what the person may
see, in the database query itself, never after it:

```csharp
sealed class OrderSearch(AppDb db) : ISearchProvider
{
    public async Task<IReadOnlyList<SearchHit>> SearchAsync(
        SearchQuery query, CancellationToken ct)
    {
        if (query.Filters.OfType<SearchIdentifierFilter>()
                .FirstOrDefault(f => f.Kind == "order-number") is { } number)
        {
            return await Orders.Visible(db, query.Scope, query.Actor)
                .Where(o => o.Number == number.Value)
                .Select(o => new SearchHit("order", o.Id, o.Number, 1.0)
                    { Subtitle = o.CustomerName, Link = "/orders/" + o.Id, Group = "orders" })
                .ToListAsync(ct);
        }
        // CustomerNameFolded holds SearchText.Fold(CustomerName), kept on save.
        string pattern = SearchPatterns.Contains(SearchText.Fold(query.Residual));
        return await Orders.Visible(db, query.Scope, query.Actor)
            .Where(o => EF.Functions.Like(o.CustomerNameFolded, pattern, SearchPatterns.EscapeCharacter))
            .OrderBy(o => o.CustomerName)
            .Take(query.Limit) // MaximumResultsPerProvider + 1
            .Select(o => new SearchHit("order", o.Id, o.Number, 0.5)
                { Subtitle = o.CustomerName, Link = "/orders/" + o.Id, Group = "orders" })
            .ToListAsync(ct);
    }
}
```

Rules every provider follows:

- **Row filtering is the provider's job.** Tasselli checks the declared
  permissions, the scope and the shape of each hit; it cannot prove that a hit
  belongs to the scope or to the person. A provider that fetches hidden rows
  and drops them later also leaks through its own latency.
- **Surrogate ids only.** Hit ids and usage ids are row ids such as `142`,
  never a tax code, a document number or an email address: ids travel in
  links, reach the browser and, for usage, are stored per person. Natural keys
  may appear in titles, which are never stored.
- **Scores.** Providers own their scores, from 0 to 1: 1.0 for an exact
  identifier match, 0.8 to 0.9 for a prefix match on a key field, a trigram
  similarity or a fixed 0.3 to 0.6 for fuzzy text. Weights correct a provider
  that is systematically too high or too low. Tasselli never rescales scores
  per answer.
- **A database command timeout** no longer than the provider timeout, so the
  database ends the work that the token could not. Pool the `DbContext` of
  provider scopes.
- **Caches** a provider keeps are keyed by scope and actor.
- **Escape the text.** `SearchPatterns.Escape`, `Contains` and `StartsWith`
  escape `\`, `%`, `_` and `[`, so a person who types `%` does not match every
  row. Use them with `EF.Functions.Like(column, pattern,
  SearchPatterns.EscapeCharacter)`. `SearchText.Fold` removes accents and case
  for a folded copy of a column that your product keeps on save: SQLite
  ignores case for ASCII only, PostgreSQL is case-sensitive and SQL Server
  follows the collation, and matching a folded column against folded text
  answers the same on all three.

### Request state does not follow

Each provider runs in a DI scope of its own, because EF Core forbids concurrent
use of one `DbContext` and the request scope's context is shared. That scope
holds nothing that the request scope holds: not a tenant accessor that
middleware filled, not the current user, not a `DbContext` with a tenant filter
set. A provider must not reach into `HttpContext.RequestServices` either.
Register an `ISearchProviderScopeInitializer`: it runs in each provider scope,
before the provider is resolved, with the trusted `WorkScope` and
`SearchCaller`, and sets that state. An initializer that throws makes that
provider incomplete. Make every accessor fail closed when it is empty (throw,
or match no rows), so a missing initializer never means "all tenants".

### Availability and live options

`ISearchProviderAvailability` is resolved once per search, only when at least
one provider is allowed, and receives the allowed ids in catalog order. It
returns the ids that take part; a provider it leaves out is dropped exactly as
a forbidden one is, and ids it was not asked for are ignored. A throw, a null
set or a timeout answers `Search.Unavailable` for the whole search. It turns a
connector on or off without a restart. A host that does not register it, and
never reloads its options, runs a fixed catalog.

`SearchOptions` follows a reload of the configuration. A snapshot keeps the
last valid value: an invalid reload is logged once, counted in
`tasselli.search.options.rejected` and ignored, and a key of `Weights` or
`ProviderTimeouts` that names no provider is dropped with a warning. Each
request reads the published snapshot once. `MaximumConcurrentCalls`,
`MaximumAbandonedCalls` and `BreakDuration` size the bulkheads and breakers at
start and stay fixed; a reload that changes them is accepted for the other
members and logs a warning that says a restart is needed. Raising `Deadline`
live needs the BFF's `timeoutMs` raised too, or the browser sees a timeout
instead of `incomplete`; the same holds for the BFF's query length check when
`MaximumQueryLength` changes. Outside a request, create a DI scope per search,
because `ISearch` and the availability are scoped.

### Interpreters

Tasselli ships no interpreter: recognizing a document number, an amount or a
tax code depends on your formats and the person's locale. An interpreter is
pure, synchronous code with no I/O. Use `RegexOptions.NonBacktracking` or a
match timeout for every pattern, because Tasselli can log a slow interpreter
but cannot interrupt one.

```csharp
sealed class InvoiceNumberInterpreter : ISearchInterpreter
{
    static readonly Regex Number = new(@"\bINV-\d{4}-\d{6}\b",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking);

    public string Id => "invoice-number";
    public int Order => 0;

    public IEnumerable<SearchFilter> Interpret(string text, CultureInfo culture) =>
        Number.Matches(text).Select(m => new SearchIdentifierFilter(
            "invoice-number", m.Value.ToUpperInvariant())
            { Span = new(m.Index, m.Length) });
}
```

Interpreters run in ascending `Order`, ties by `Id`. Every interpreter sees
the same original text and the request culture, so the result of one never
depends on whether another is registered, and overlapping filters are all
kept: "142" may be a document number and an amount at once. Tasselli keeps at
most `MaximumFiltersPerInterpreter` filters of one interpreter and
`MaximumFilters` in total, drops a filter whose span falls outside the text,
sets `Interpreter` on every filter it keeps, skips an interpreter that throws
(counted under its id) and logs a warning with the id of one that exceeds
`InterpreterBudget`. `Residual` is the text with the union of the kept spans
removed. Filters are hints: a provider may ignore them, and Tasselli never
drops a hit because it does not match a filter. They exist for one request,
and are never echoed, logged or stored.

### One search, step by step

1. **Validate.** The query is trimmed and runs of whitespace collapse to one
   space; it must be within `MinimumQueryLength` and `MaximumQueryLength` and
   hold no control character; the limit is 1 to `MaximumResults`. Anything
   else answers `Search.InvalidInput`.
2. **Authorize.** Each distinct permission id of the catalog is checked once,
   sequentially, within `AuthorizationTimeout`, which also bounds the scope
   source, the binder and the availability call. A provider is allowed when
   every one of its ids is granted. A check that throws or times out answers
   `Search.Unavailable` and no provider runs, so "failed" and "forbidden" can
   never be told apart. With no allowed provider the answer is an empty 200.
3. **Interpret.**
4. **Fan out** to the allowed and enabled providers, started together, each
   with its own timeout: the first set of `ProviderTimeouts[id]`, the
   descriptor's `Timeout` and `ProviderTimeout`, cut to the time left before
   `Deadline`, which counts from the start of the request, so the scope
   source, the binder, the checks and the interpreters spend it too. With no
   time left every provider is listed in `incomplete` without a call. A provider
   that times out or throws is listed in `incomplete`; its exception is logged
   by type only. When the caller aborts, the search ends with
   `OperationCanceledException` and logs nothing.
5. **Merge and rank.**

A provider that ignores its token is abandoned. Its scope and token source are
disposed only when its task really ends, and its bulkhead slot is released
then too. A call counts as abandoned when the wait gives up because of a
timeout or the deadline, never because the caller cancelled. At most
`MaximumConcurrentCalls` calls of one provider run at once, abandoned ones
included; a full bulkhead skips the provider and lists it in `incomplete`.
When `MaximumAbandonedCalls` abandoned calls run, the breaker opens for
`BreakDuration`; at its end calls resume only if fewer are still running, or
the break is extended. Skipped providers are listed in `incomplete`, never
hidden. Bulkheads and breakers are per provider and per instance, shared by
every tenant: one session within its rate limit can open a provider's breaker
for everyone on that instance.

### Hits and ranking

A hit that breaks a rule is dropped and counted under its provider id; the
provider's other hits are kept.

| Member | Rule |
| --- | --- |
| `Type` | 1 to 64 of `[a-z0-9.-]`, starting with a letter or digit, and one of the provider's declared `Types` |
| `Id` | 1 to 128 of `[A-Za-z0-9._:-]` |
| `Title` | 1 to 200 characters, no control characters and no bidirectional format characters (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) |
| `Subtitle` | null, or 1 to 200 characters under the `Title` rule |
| `Link` | 1 to 2048 characters, a relative path: starts with `/`, not `//` or `/\`, no control characters |
| `Score` | finite, 0 to 1 inclusive; out of range is dropped, never clamped |
| `Group` | empty (becomes the provider id), or 1 to 64 of `[a-z0-9.-]` |

Ranking: the final score is `Score * Weights[provider]` (weight 1 by default).
Results are keyed by (`Type`, `Id`): the higher final score wins, an equal score
keeps the provider registered first, and its fields stay whole. The order is
total and deterministic: final score descending, then the higher weight, then
the provider registered first, then the provider's own order. The list is cut
to `limit`; `Truncated` is true when the cut dropped hits, or when a provider
returned more than `MaximumResultsPerProvider` before validation. Tasselli
takes at most `MaximumResultsPerProvider` hits from each provider and passes
`MaximumResultsPerProvider + 1` as `query.Limit`. The wire rounds scores to
four decimals, and carries no per-provider counts and no total.

### Routes and the rate limit

| Route | Body | Cap | Answer |
| --- | --- | --- | --- |
| `POST {prefix}` | `{ query, limit? }` | `6 * MaximumQueryLength + 256` bytes | 200 answer |

The search is a POST so that the query never appears in a URL, where access
logs, proxies and browser history would keep it. The body is read up to its cap
and no further; a larger body answers 400 `Search.InvalidInput`. The caller is
the Tasselli session (an API key principal and a restricted session answer
403, even under a group with `AllowRestrictedSession()`), the scope comes from
the scope source and `IPermissionRequestBinder.BindAsync(user, scope)` receives
the `WorkScope` as its resource object. Answers are the result envelope with
`Cache-Control: no-store`:

```json
{
  "results": [
    {
      "type": "invoice",
      "id": "142",
      "title": "INV-2026-000142",
      "subtitle": "Example Ltd, 1,234.56 EUR",
      "link": "/invoices/142",
      "score": 1,
      "group": "invoices"
    }
  ],
  "incomplete": ["products"],
  "truncated": false
}
```

The rate limit policy is required and must be partitioned per session or per
subject: one keystroke becomes one query to each of up to 32 providers, and a
partition by tenant or address would let one person's typing exhaust a
colleague's bucket, whose 429 would reveal the colleague's activity. Use a
token bucket of 3 to 5 searches per second per session with a burst of 10.
ASP.NET Core's `HttpLogging` with request bodies enabled would log the query:
exclude the search prefix.

### Search errors

| Code | Status | When |
| --- | --- | --- |
| `Search.InvalidInput` | 400 | Query blank, too short, too long or with control characters; limit out of range; malformed body |
| `Search.Forbidden` | 403 | No Tasselli session, a null scope or a null permission binding |
| `Search.Unavailable` | 503 | The scope source, the binder, a permission check or the availability threw or timed out. Provider failures never answer it: they make the answer incomplete |

Neither 503 carries `Retry-After`.

### PostgreSQL trigram search

Tasselli ships no provider-specific search package; this is code for your own
provider. In Npgsql's EF provider 10 the trigram translations and
`EF.Functions.Unaccent` are part of the main package.

```csharp
// Product model: the extension and a GIN trigram index, created by the
// product's own generated migration.
modelBuilder.HasPostgresExtension("pg_trgm");
modelBuilder.Entity<Customer>()
    .HasIndex(c => c.NameFolded)
    .HasMethod("gin")
    .HasOperators("gin_trgm_ops");

// Product provider: index-backed word similarity, the similarity as the score.
string folded = SearchText.Fold(query.Residual);
var rows = await db.Customers
    .Where(c => EF.Functions.TrigramsAreWordSimilar(folded, c.NameFolded)) // folded <% column
    .Select(c => new
    {
        c.Id,
        c.Name,
        Score = EF.Functions.TrigramsWordSimilarity(folded, c.NameFolded), // word_similarity
    })
    .OrderByDescending(r => r.Score)
    .Take(query.Limit)
    .ToListAsync(ct);
return rows
    .Select(r => new SearchHit("customer", r.Id, r.Name, r.Score) { Link = "/customers/" + r.Id })
    .ToList();
```

- **Accent folding goes in a column, not an index expression.** `unaccent()`
  is `STABLE`, so PostgreSQL refuses it in an index expression. Fill a folded
  column on save with `SearchText.Fold`, index it with `gin_trgm_ops` and query
  it with the folded text. `EF.Functions.Unaccent` works in a query without an
  index on small tables. `SearchText.Fold` and the `unaccent` dictionary differ
  on a few letters, such as the German sharp s and the `ae` ligature.
- **Index use and thresholds.** A `similarity(...) > x` filter cannot use the
  index, but `%` and `<%` can. `TrigramsAreWordSimilar` translates to `<%`; its
  cut-off is `pg_trgm.word_similarity_threshold` (0.6 by default), which you
  set for the database or role in your own migration.
- **Score.** `word_similarity` is 0 to 1 and is the hit score, with no
  rescaling.

The sample is your code and lives outside `src/`: Tasselli does not compile or
test it, and takes no dependency on Npgsql.

## Register usage memory

```csharp
builder.Services.AddTasselliUsage(options => options.HalfLife = TimeSpan.FromDays(14));
builder.Services.AddTasselliUsageStore<AppDbContext>(); // or AddTasselliUsageMemoryStore()
builder.Services.AddScoped<IUsageItemResolver, AppUsageResolver>();
// OnModelCreating:
//   modelBuilder.ApplyConfiguration(new UsageEntryConfiguration("app"));
//   modelBuilder.ApplyConfiguration(new UsageOptOutConfiguration("app"));

app.MapTasselliUsage("/usage", "app-user", "usage");
```

The start fails without an `IUsageStore` or an `IUsageItemResolver`, or with an
invalid option. `AddTasselliUsageMemoryStore` keeps the same contract in one
process: single instance only, lost on restart. It has no subject erasure
participant, and its rows stay until they expire or the process restarts, so
it is for development and tests, not for a deployment that must honour an
erasure. `AddTasselliUsageStore` uses
`IDbContextFactory<TContext>` and opens a context per operation, so it never
joins the caller's transaction. It also registers the subject erasure stage
(see [Subject erasure](/tasselli-dotnet/0.41.0/en/search#subject-erasure-tenant-removal-and-export)).

The resolver is called once per read step with every candidate id. It returns
only the items the person may see now, with their display data, and the ids it
knows are gone. The resolver is the only authorization on usage: any session can
record any well-formed id, including ids of records it never opened and may not
read, so a stored id is input from the caller. For each record, apply the same
access rules as the record's own read endpoint, not just "it exists in this
tenant"; otherwise frequent and recent become a way to list the titles and
links of records the person cannot open. The resolver gets the `UsageCaller`
and the `WorkScope`, not a `PermissionActor`, so work out the person's rights
from `caller.Subject`:

```csharp
sealed class AppUsageResolver(AppDb db) : IUsageItemResolver
{
    public async ValueTask<UsageResolution> ResolveAsync(
        UsageCaller caller, WorkScope scope, IReadOnlyList<UsageKey> keys, CancellationToken ct)
    {
        var items = await Pages.Resolve(keys, caller, ct)
            .Concat(await Records.ResolveVisible(db, scope, caller.Subject, keys, ct))
            .ToListAsync(ct);
        return new UsageResolution(items);
    }
}
```

A product can also record usage on the server, for example when a record opens
in a server-rendered page, through `IUsageMemory.RecordAsync`. Build the caller
with `UsageCallers.From(user)`: a caller built by hand would miss the
impersonation flag, and staff would write into the person's memory. A search
result is recorded as a `Record` with the id `{type}:{id}` (`UsageKeys.ForResult`).
A page or action id is a stable key such as `orders.list`, never a URL with
query values. Usage stores no free text: no title, no query and no URL.

### The score

Each counted use adds its kind weight, and the total halves every `HalfLife`
(14 days by default): `S(now) = sum of w * 2^(-(now - t_i) / h)`. The row stores
the score at its last counted use and `rank = log2(score) + t / h`, so ordering
by `rank` is ordering by the current score at any read time, with a plain
indexed column sort. A use counts only when it falls `CoalesceWindow` or more
after the last counted use; every use sets the last use. Opening a record five
times in a minute is one use, and a batch that is sent twice within the window
changes nothing. The score is capped at `MaximumScore`, and the update is
computed in .NET from the row just read. After a change of `HalfLife` the sweep
rebuilds the stale ranks, and until it finishes the old and new rows are
ordered slightly wrong among themselves.

### Writes and reads

`RecordAsync` validates every key, refuses a batch over `MaximumEventsPerBatch`
with `Usage.InvalidInput`, removes duplicates, writes nothing in an
impersonation session and nothing for a person who opted out, then updates each
row conditionally on the counted instant it read (a lost race loses at most
one count) or inserts it, and evicts the lowest-ranked rows beyond
`MaximumEntriesPerScope`. The instant is the server's clock, never the
browser's. Writes are not authorized: the id is stored and never shown, because
every read goes through the resolver.

`ReadFrequentAsync` orders by rank and `ReadRecentAsync` by last use. Each reads
candidates in steps of `2 * limit` and resolves each step; when the resolver
drops enough items that `limit` is not filled, the next step reads further
down, at most three steps sharing one `ResolverTimeout`. In an impersonation
session, or when the person opted out, the list is empty (with `OptedOut` set
in the second case) and the resolver is not called. **Fail closed:** when the
resolver throws, times out, or returns an item that was not asked for, the list
is empty with `Incomplete` set. The returned titles, subtitles and links follow
the hit rules. The keys in `Forget` that were requested are deleted; keys the
resolver silently left out are kept, because a right that is gone today may
return tomorrow, and those rows expire anyway.

### Forget, opt-out and expiry

- **Forget.** `ForgetAsync` deletes the caller's rows for the given keys in the
  current scope; `ForgetScopeAsync` deletes all of them there. Both answer the
  same whether rows existed or not.
- **Opt-out.** `SetEnabledAsync(false)` inserts the opt-out row and deletes
  every usage row of the person in every scope at once. Writes are ignored and
  reads are empty from then on. A write that read "not opted out" just before
  the flag can still commit after the delete: the sweep deletes every row of a
  subject with an opt-out row, and `SetEnabledAsync(true)` deletes the rows
  before it removes the flag, so memory starts empty. An impersonation session
  can neither read nor change the setting (409 `Impersonation.ActorRefused`,
  action `usage.settings`).
- **Expiry.** `UsageSweep` runs on every instance every `SweepInterval` with a
  random offset of up to a quarter interval. It deletes rows last used
  `Retention` ago (90 days), the rows of opted-out subjects, and rebuilds
  stale ranks, in batches of up to 500 subject keys and at most ten batches. A
  failure is logged and counted, and the sweep runs again at the next interval.

### Usage routes

| Route | Body | Cap | Answer |
| --- | --- | --- | --- |
| `POST {prefix}/events` | `{ events: [{ kind, id }] }` | 8 KiB | 204 |
| `GET {prefix}/frequent?kind=&limit=` | | | 200 list |
| `GET {prefix}/recent?kind=&limit=` | | | 200 list |
| `POST {prefix}/forget` | `{ items: [{ kind, id }] }` or `{ all: true }` | 8 KiB | 204 |
| `GET {prefix}/settings` | | | 200 `{ enabled }` |
| `POST {prefix}/settings` | `{ enabled }` | 256 B | 204 |

`kind` on the wire is `page`, `action` or `record`. The settings belong to the
person and need no scope. Failures are the result envelope with
`Usage.InvalidInput` (400), `Usage.Forbidden` (403), `Impersonation.ActorRefused`
(409) or `Usage.Unavailable` (503). A resolver failure never answers
`Usage.Unavailable`: it empties the list.

```json
{
  "items": [
    { "kind": "record", "id": "order:8812", "title": "Order 8812", "subtitle": null, "link": "/orders/8812" }
  ],
  "optedOut": false,
  "incomplete": false
}
```

Usage events reach the server in batches, and every write is "item used now".
A retry adds nothing when both attempts reach the store within one
`CoalesceWindow`: the BFF events route has a `timeoutMs` of 5 seconds, the Kit
retries a failed batch at most once after at most 10 seconds, and `WriteTimeout`
bounds one write, so the worst gap is under the smallest window of 30 seconds.
The start check fails when `WriteTimeout` plus 15 seconds is not below
`CoalesceWindow`. A `keepalive` send is never retried.

### Persistence

`UsageEntryConfiguration(schema)` maps `usage_entries`; `UsageOptOutConfiguration(schema)`
maps `usage_opt_outs`. You apply them in your context and generate your own
migration: Tasselli ships none.

| Column | Notes |
| --- | --- |
| `SubjectKey` | The account key of the person |
| `ScopeKey` | Hex SHA-256 of `usage`, tenant, company and app, each prefixed by its UTF-8 byte length |
| `TenantKey` | The same for `usage-tenant` and the tenant |
| `Kind`, `ItemId` | 0 Page, 1 Action, 2 Record; the opaque id |
| `ItemKey` | Hex SHA-256 of the id, so ids that differ only in case stay two items under any collation |
| `Score`, `Rank`, `RankHalfLifeSeconds` | The decayed score, its rank and the half-life the rank used |
| `CountedUtcTicks`, `LastUsedUtcTicks` | Last counted use and last use of any kind |

The primary key is (`SubjectKey`, `ScopeKey`, `Kind`, `ItemKey`). The indexes are
unfiltered: by rank and by last use per subject and scope, by last use for the
sweep, by tenant, by tenant, kind and item, and by half-life. Tenant, company
and app are pseudonymized with unkeyed hashes: they keep ids out of indexes and
logs but are not confidentiality. The table holds no title and no free text.

Usage lives in the database of the one registered context. A host with a
database per tenant registers its account-level context, so opt-out and
erasure, which are per person across every tenant, are one statement that
cannot miss a tenant. A host that registers a tenant database's context gets
them for that database only. `IUsageStore` is public so a host can supply
another shared store.

### Subject erasure, tenant removal and export

`AddTasselliUsageStore<TContext>` registers the erasure as well; calling
`AddTasselliUsageErasure<TContext>` too changes nothing.
`AddTasselliUsageErasure<TContext>` registers the `tasselli.usage` store at the
`Product` stage, with the stores `usage_entries` and `usage_opt_outs`. It
deletes the rows whose key equals the account key, throws
`InvalidOperationException` unless `AddTasselliUsageStore<TContext>` was
registered first over the same context, and under `Probe` runs the same
lookups, writes nothing and reports zeros. Because a tab can still flush a batch
until the `Erased` session end, which is published after the whole run, every
run reports `RerunAfter` of `ErasureRerunAfter` (2 minutes), counted from the
erasure event; a rerun with the same `ErasureId` after that delay deletes what
arrived in between and asks for nothing more. Count the delay from the report
you received, and keep `ErasureRerunAfter` well above `WriteTimeout`.

Tasselli has no tenant erasure: a host that deletes a tenant calls
`IUsageStore.RemoveTenantAsync(tenant)`. A product that erases a third party's
record, for example a customer who asked for erasure, calls
`IUsageStore.RemoveItemAsync(tenant, kind, id)`, so the id does not stay in the
memory of every colleague who opened it. It filters on the tenant, not the
scope, because one shared record sits under several company and app scopes, and
it never reaches another tenant, whose surrogate ids repeat. Tasselli exports
no personal data, and usage events are never audited, so nothing exports usage.

## Observability

The meter and activity source `Tasselli.Search` carry the spans
`tasselli.search` (tags `tasselli.search.providers`, `.filters`, `.result_count`
and `.incomplete`; `error.type` on failure) and `tasselli.search.provider` (tags
`tasselli.search.provider` and `tasselli.search.provider.outcome`), and the
instruments `tasselli.search.requests`, `.duration`, `.provider.calls`,
`.provider.duration`, `.provider.abandoned`, `.provider.skipped` (reason
`bulkhead`, `breaker` or `initializer`), `.invalid_hits`,
`.interpreter.failures`, `.interpreter.slow` and `.options.rejected`.
The meter `Tasselli.Usage` has `tasselli.usage.events`, `.reads`, `.evictions`,
`.expiries`, `.refusals` and `.sweep_failures`, and no spans.

The query text, the residual, an interpreter's output, result titles and ids,
usage item ids, subjects and scopes never reach a span name, tag, event, log
line or metric. Provider and interpreter ids come from the startup catalog, so
they form a closed set of at most 48 values, and only providers that are
allowed and enabled are ever named. Warnings name the part, the catalog id and
the exception type only. Search and usage write no audit rows.

## Security notes

- **Scope on the server.** The scope comes from `IWorkScopeSource`, never from
  the request, and every usage row carries its scope key: another scope's rows
  never match.
- **A provider you may not use does not exist.** It is not constructed, not
  called and not named anywhere: not in `incomplete`, an error, a header, a
  count or a metric. A failed permission check answers 503 for the whole
  search.
- **Row filtering is yours.** Tasselli validates the shape of a hit (grammar,
  declared types, relative link, score), not its ownership. Filter in the
  provider's query, and make tenant accessors fail closed.
- **The query stays out of logs.** It is in a POST body, never in a URL, and
  never in a span, tag, log or metric. Exclude the search prefix from body
  logging.
- **No caching across scopes.** Tasselli caches no answer; routes answer
  `no-store`. A cache in a provider is keyed by scope and actor.
- **Rate limits** partitioned per session, deadlines, per-provider timeouts,
  bulkheads and breakers bound the load of one keystroke.
- **Usage is self only.** There is no admin read, impersonation reads are empty
  and writes are dropped, and a settings read or change answers 409. Every read
  rechecks every item with your resolver and fails closed.
- **Erasure and tenant removal** reach the usage rows; see above.

## Reference

### Search options

| Member | Range | Default |
| --- | --- | --- |
| `MinimumQueryLength` | 1 to 10 | 2 |
| `MaximumQueryLength` | 16 to 500 | 200 |
| `Deadline` | 200 ms to 15 s | 2 s |
| `ProviderTimeout` | 100 ms to 15 s | 1 s |
| `AuthorizationTimeout` | 100 ms to 10 s | 2 s |
| `MaximumResultsPerProvider` | 1 to 100 | 20 |
| `MaximumResults` | 1 to 200 | 50 |
| `MaximumFilters` | 0 to 32 | 8 |
| `MaximumFiltersPerInterpreter` | 1 to `MaximumFilters` (at least 1) | 4 |
| `InterpreterBudget` | 1 ms to 500 ms | 20 ms |
| `MaximumConcurrentCalls` | 1 to 256, fixed after start | 16 |
| `MaximumAbandonedCalls` | 1 to `MaximumConcurrentCalls`, fixed after start | 4 |
| `BreakDuration` | 5 s to 5 min, fixed after start | 30 s |
| `Weights` | each above 0 and at most 10 | 1 |
| `ProviderTimeouts` | each 100 ms to 15 s | none |

### Usage options

| Member | Range | Default |
| --- | --- | --- |
| `HalfLife` | 1 hour to 365 days | 14 days |
| `CoalesceWindow` | 30 s to 1 hour | 60 s |
| `Retention` | 1 to 730 days | 90 days |
| `MaximumEntriesPerScope` | 50 to 5000 | 500 |
| `MaximumEventsPerBatch` | 1 to 32 | 32 |
| `MaximumReadLimit` | 1 to 50 | 20 |
| `MaximumScore` | 10 to 1,000,000 | 10,000 |
| `KindWeights` | each 0.1 to 10 | 1 |
| `ResolverTimeout` | 100 ms to 10 s | 2 s |
| `WriteTimeout` | 1 s to 10 s | 5 s |
| `ErasureRerunAfter` | 30 s to 30 min | 2 min |
| `SweepInterval` | 1 min to 24 h | 1 h |

### Error codes

| Code | Status |
| --- | --- |
| `Search.InvalidInput` | 400 |
| `Search.Forbidden` | 403 |
| `Search.Unavailable` | 503 |
| `Usage.InvalidInput` | 400 |
| `Usage.Forbidden` | 403 |
| `Impersonation.ActorRefused` | 409, a settings read or change in an impersonation session |
| `Usage.Unavailable` | 503 |
