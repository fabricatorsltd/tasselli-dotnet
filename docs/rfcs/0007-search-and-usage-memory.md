# RFC 0007: Search and usage memory

- Status: Implemented
- Target version: 0.37.0
- Created: 2026-12-14
- Discussion: [#12](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/12)
- Tracking issue: [#24](https://github.com/fabricatorsltd/tasselli-dotnet/issues/24)
- Supersedes: None
- Superseded by: None

## Summary

Tasselli adds three opt-in features for business applications.
**Search** fans one query out in parallel to the search providers that the
modules of a product register. Only the providers the person may use in the
current scope are called, each with its own timeout. The answers are merged
into one ranked list of results (type, id, title, subtitle, link, score,
group). Before the fan-out, interpreters that the product registers turn
patterns such as document numbers, amounts, tax codes and dates into typed
filters. **Usage memory** keeps one aggregate row per person, scope and item
used, with a frecency score: frequency with exponential time decay. It answers
"frequently used" and "recent" after the product rechecks every item. Rows
expire after 90 days without use. The person can delete them or opt out, and
the subject erasure removes them. The guide shows trigram search on
PostgreSQL as product code. The Kit side is an accessible command palette, a
BFF module and a browser client that batches usage writes. Delivery comes in
three phases: the search core, usage memory and the Kit. Nothing changes for
a host that registers none of them.

## Motivation

Every business application ends up with a search box that finds
records of several kinds: customers, orders, invoices, products and the
application's own pages and actions. Most products also keep a "recently
opened" list. Each product builds the same parts, and the same parts go wrong:

- **Search across modules is sequential or all-or-nothing.** One slow module
  holds up the whole answer, and one failing module fails it.
- **Authorization is an afterthought.** A module the person may not use is
  queried anyway and filtered afterwards. Its name, its result count or its
  latency still reaches the browser.
- **Ranking does not compare across modules.** Each module scores on its own
  scale, so the merged list is ordered by whichever module answers highest.
- **Typed queries go to waste.** A person who types an invoice number, an
  amount or a tax code gets fuzzy text matches instead of the one exact
  record.
- **The query ends up in logs.** It travels in a URL, an access log, a trace
  tag or an exception message. A tax code is personal data.
- **Usage lists are event logs.** An append-only table of "person opened
  record" rows grows without bound and is an activity timeline nobody
  intended to keep. It often holds record titles, which outlive the person's
  right to see them.
- **Privacy duties are left out.** There is no expiry, no way to delete or
  opt out, and the subject erasure does not reach the table.

Tasselli has the pieces around these features: permission definitions and
checks (`src/Tasselli.Kernel/Security/Authorization/`), the result envelope
and error statuses (`src/Tasselli.Kernel.AspNetCore/ErrorHttpStatus.cs`),
the subject erasure (`src/Tasselli.Application/Security/Erasure/`), the
observability allowlist and, with RFC 0003, a tested pattern for a scoped,
authorized, multi-instance feature with a sweep. It has no search
orchestration and no usage memory.

## Guide-level explanation

### Terms

- **Scope:** the tenant, company and app the person is working in, from the
  host's `IWorkScopeSource`. It never comes from the request.
- **Provider:** a module's search over its own data, registered with a
  catalog id, the permissions it needs and a time limit. It receives the
  query, the filters and the scope. It filters rows itself and returns hits
  with a score from 0 to 1.
- **Availability:** an optional host callback that says, per request and
  scope, which registered providers take part. It turns a connector on or
  off without a restart. A provider that is off behaves as if it were not
  registered.
- **Interpreter:** product code that recognizes a pattern in the query text
  and turns it into a typed filter, such as an amount or a date range.
  Providers may use a filter or ignore it.
- **Result:** one ranked item of the merged answer: type, id, title, optional
  subtitle, a relative link, the final score and a group key.
- **Incomplete:** a provider the person may use that timed out or failed. Its
  catalog id is listed so the page can say "some results are missing".
- **Usage entry:** one row per person, scope, kind (`page`, `action` or
  `record`) and opaque item id, with a decayed score and the instant of last
  use. It is not an event log.
- **Frecency:** the usage score. Each counted use adds its kind weight, and
  the total halves every half-life (14 days by default).
- **Resolver:** the product callback that takes the stored ids, drops those
  the person may no longer see and returns the display data (title, link)
  for the rest.

### Register search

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
builder.Services.AddTasselliSearchProvider<InvoiceSearch>(
    new("invoices", ["invoices.read"], ["invoice"]));
builder.Services.AddScoped<ISearchProviderScopeInitializer, TenantScopeInitializer>();
builder.Services.AddScoped<ISearchProviderAvailability, ConnectorAvailability>(); // optional
builder.Services.AddTasselliSearchInterpreter<InvoiceNumberInterpreter>();
builder.Services.AddTasselliSearchInterpreter<AmountInterpreter>();

app.MapTasselliSearch("/search", "app-user", "search"); // a policy partitioned per session
```

A provider searches its own tables and filters rows to what the person may
see, in the database query itself:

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

Tasselli ships no interpreter. Recognizing a document number, an amount or
a tax code depends on the product's formats and the person's locale, so the
interpreter port is the extension point and the product writes each one.
Tasselli ships only the filter shapes that interpreters produce. An
interpreter is pure, synchronous code with no I/O:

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

### Register usage memory

```csharp
builder.Services.AddTasselliUsage(options => options.HalfLife = TimeSpan.FromDays(14));
builder.Services.AddTasselliUsageStore<AppDbContext>(); // or AddTasselliUsageMemoryStore()
builder.Services.AddScoped<IUsageItemResolver, AppUsageResolver>();
builder.Services.AddTasselliUsageErasure<AppDbContext>();
// OnModelCreating:
//   modelBuilder.ApplyConfiguration(new UsageEntryConfiguration("app"));
//   modelBuilder.ApplyConfiguration(new UsageOptOutConfiguration("app"));

app.MapTasselliUsage("/usage", "app-user", "usage");
```

The resolver is called once per read with every candidate id. It returns only
the items the person may see now, with their display data:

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

A product can also record usage on the server, for example when a record
opens in a server-rendered page, through `IUsageMemory.RecordAsync`.

### What the person sees

Anna presses Ctrl+K. The palette opens with "Frequently used" (the order
list page, customer 31, the "new invoice" action) and "Recent" (order 8812,
opened an hour ago). She types `INV-2026-000142`. The interpreter recognizes
an invoice number, the invoice provider returns that invoice with score 1, and
the customer provider returns two fuzzy matches below it. She has no right to
the payroll module, so its provider is never called and nothing in the answer
mentions it. The product provider is slow today, so the palette shows the
other results and a quiet "Some results could not be loaded". She presses
Enter. The page opens the invoice and the browser queues a usage event, which
reaches the server with the next batch. If she later loses access to that
customer, it disappears from her "Recent" list at the next read. In her
preferences she turns usage memory off, and both lists are empty from then
on, on every device.

## Reference-level explanation

Not implemented: everything below is new unless a path is cited as existing.
Out of scope: full-text indexing, a search index service, result previews,
saved searches, search analytics and cross-person popularity (see [Future
possibilities](#future-possibilities)).

### Current source boundaries

- **Permissions.** `PermissionDefinition` ids (`PermissionDefinition.cs`)
  are lowercase dotted identifiers of up to 128 characters, registered once
  in `PermissionCatalog` through `AddTasselliAuthorization`
  (`src/Tasselli.Kernel.AspNetCore/TasselliPermissionAuthorization.cs`).
  `PermissionChecker.IsGrantedAsync(actor, permission, resource)`
  (`PermissionAuthorization.cs`) answers false for an unknown id or a
  missing `IPermissionAuthorizer`, and never caches. The product's
  `IPermissionRequestBinder` (Kernel.AspNetCore) turns a principal and an
  optional resource object into a `PermissionActor` and an optional
  `PermissionResource`. Tasselli has no "section" concept.
- **The presence precedent** (RFC 0003, on the integration branch, paths as
  they will be on main): ports and redacted records in
  `src/Tasselli.Application/Presence/`; the service, the stores, the sweep
  and `PresenceStartCheck : IHostedLifecycleService` in
  `src/Tasselli.Infrastructure/Presence/`; routes in
  `src/Tasselli.Presence.AspNetCore/`. `PresenceService.AuthorizeAsync`
  (`PresenceService.cs`, around lines 144 to 200) bounds a product call
  with a linked `CancellationTokenSource` and `WaitAsync(timeout, clock,
  cancellationToken)`, rethrowing only the caller's own cancellation.
  `PresenceCallers.From` reads the session identity, and its
  `tasselli:actor_key` claim marks impersonation.
- **Errors.** `Error` lists the Kernel subtypes with `[JsonDerivedType]`
  (`src/Tasselli.Kernel/Common/Error.cs`). `ErrorHttpStatus.Default` maps
  `AccessPolicyUnavailableError` and `PresenceUnavailableError` to 503.
- **Erasure.** `ISubjectErasureStore` is internal to `Tasselli.Application`
  (`SubjectErasureScope.cs`), visible to `Tasselli.Infrastructure`. A store
  receives `SubjectErasureScope` with the `AccountKey` (the lowercase hex
  SHA-256 of authority, a 0x00 byte and the "D" user id, the same value as
  `InboxRealtimeGroups.SubjectKey`) and `Probe`, which must write nothing.
  `SubjectEraser` runs the stages listed in its `Ordered` array, then the
  identity stage, then a second Notifications and Mail pass
  (`src/Tasselli.Authentication/SubjectEraser.cs`). The closest precedents
  are `AddTasselliNotificationErasure` (Infrastructure) and
  `AddTasselliDetectionErasure`
  (`src/Tasselli.Detection.EntityFrameworkCore/DetectionErasure.cs`).
- **Export.** The only export is the audit export (`IAuditExporter`,
  `src/Tasselli.Auditing/AuditExporter.cs`). Tasselli has no export of
  personal data and no tenant erasure.
- **Telemetry.** Meters and sources are listed in
  `src/Tasselli.Observability/TelemetryNames.cs`. Span tag keys are checked
  against the closed allowlist in `tests/Tasselli.Testing/FlowSpans.cs`. The
  MCP catalog search (`src/Tasselli.Mcp/McpDispatcher.cs`,
  `docs/content/mcp.md`) is the precedent for a search: its query is bounded
  to 200 characters, and its span and metrics carry only the caller kind, the
  outcome, a result count and an error code, never the query.
- **Persistence.** EF Core only, no SQL text in `src/` (TAS0002), no
  shipped migrations ([persistence rules](../engineering/persistence-rules.md)).
  `Npgsql.EntityFrameworkCore.PostgreSQL` 10.0.3 is pinned in
  `Directory.Packages.props` and referenced only by test projects today.

### Packages and layering

| Package | Contents |
| --- | --- |
| `Tasselli.Application` | Namespaces `Tasselli.Application.Search` and `Tasselli.Application.Usage`: records, ports, options, errors, validation, `SearchPatterns` and `SearchText`. `IWorkScopeSource` and `WorkScope` in `Tasselli.Application.Scoping`. No ASP.NET or EF dependency. |
| `Tasselli.Kernel` | `SearchUnavailableError` and `UsageUnavailableError`. |
| `Tasselli.Infrastructure` | The search service and fan-out, the usage service, `EfUsageStore` and `MemoryUsageStore`, `UsageSweep`, the start checks, the erasure store and the meters. |
| `Tasselli.Search.AspNetCore` (new) | `MapTasselliSearch` and `MapTasselliUsage`. References `Tasselli.Application` and `Tasselli.Kernel.AspNetCore`, as `Tasselli.Presence.AspNetCore` does. |

### Scope

```csharp
namespace Tasselli.Application.Scoping;

public sealed record WorkScope(string Tenant, string Company, string App)
{
    public override string ToString() => "[work scope]";
}

public interface IWorkScopeSource
{
    // The caller's tenant, company and app from trusted context; null refuses.
    ValueTask<WorkScope?> ResolveAsync(ClaimsPrincipal user, CancellationToken cancellationToken);
}
```

Search and usage share one port. Both answer the same question, "which
context is this person working in", and they must agree: an item recorded
under one scope and read under another would vanish or leak between
companies. One port also means one class for a product that uses both.
Presence keeps `IPresenceScopeSource`, which a product can implement over the
same class. The segments follow presence's rules: 1 to 200 characters, not
blank, no control characters. A null scope answers `Search.Forbidden` or
`Usage.Forbidden`.

### Search: public API

```csharp
namespace Tasselli.Application.Search;

public sealed record SearchProviderDescriptor(
    string Id, ImmutableArray<string> Permissions, ImmutableArray<string> Types)
{
    // Overrides SearchOptions.ProviderTimeout and is overridden by
    // SearchOptions.ProviderTimeouts; 100 ms to 15 s, cut to Deadline at use.
    public TimeSpan? Timeout { get; init; }
}

// Optional. Runs in each provider's own DI scope before the provider is
// resolved, so request-scoped state (tenant accessors, current user) can be
// set from trusted values.
public interface ISearchProviderScopeInitializer
{
    ValueTask InitializeAsync(
        IServiceProvider services, WorkScope scope, SearchCaller caller,
        CancellationToken cancellationToken);
}

// Optional. Resolved from the same scope as ISearch, once per search, and
// only when at least one provider is allowed. providerIds is an immutable
// copy of the allowed ids in catalog order. Returns the ids that take part
// in this scope; ids it does not return are off, and a null set is a
// failure. Not registered: every allowed provider takes part.
public interface ISearchProviderAvailability
{
    ValueTask<IReadOnlySet<string>> GetEnabledAsync(
        WorkScope scope, IReadOnlyCollection<string> providerIds,
        CancellationToken cancellationToken);
}

public interface ISearchProvider
{
    Task<IReadOnlyList<SearchHit>> SearchAsync(SearchQuery query, CancellationToken cancellationToken);
}

public sealed record SearchQuery(
    string Text,                          // trimmed, whitespace collapsed
    string Residual,                      // Text without the spans of every filter
    ImmutableArray<SearchFilter> Filters,
    WorkScope Scope,
    PermissionActor Actor,
    PermissionResource? Resource,
    int Limit)                            // MaximumResultsPerProvider + 1
{
    public override string ToString() => "[search query]";
}

public sealed record SearchHit(string Type, string Id, string Title, double Score)
{
    public string? Subtitle { get; init; }
    public string Link { get; init; } = "";
    public string Group { get; init; } = "";  // empty: the provider id
    public override string ToString() => "[search hit]";
}

public sealed record SearchResult(
    string Type, string Id, string Title, string? Subtitle,
    string Link, double Score, string Group)
{
    public override string ToString() => "[search result]";
}

public sealed record SearchAnswer(
    ImmutableArray<SearchResult> Results,
    ImmutableArray<string> Incomplete,    // allowed and enabled provider ids that timed out or failed
    bool Truncated);

public sealed record SearchCaller(
    AuthenticationSubject Subject, Guid SessionId,
    PermissionActor Actor, PermissionResource? Resource)
{
    public bool Impersonated { get; init; }
    public override string ToString() => "[search caller]";
}

public interface ISearch
{
    Task<SearchAnswer> SearchAsync(
        SearchCaller caller, WorkScope scope, string text, int limit,
        CancellationToken cancellationToken = default);
}

public interface ISearchInterpreter
{
    string Id { get; }     // catalog id grammar
    int Order { get; }     // ascending; ties by Id, ordinal
    IEnumerable<SearchFilter> Interpret(string text, CultureInfo culture);
}

public abstract record SearchFilter
{
    public SearchSpan Span { get; init; }
    public string Interpreter { get; internal set; } = ""; // set by Tasselli
    public override string ToString() => "[search filter]";
}

public readonly record struct SearchSpan(int Start, int Length);

public sealed record SearchIdentifierFilter(string Kind, string Value) : SearchFilter;
public sealed record SearchAmountFilter(decimal Value, string? Currency) : SearchFilter;
public sealed record SearchDateRangeFilter(DateOnly From, DateOnly To) : SearchFilter;
```

Every record that carries query text, filter values or result data has a
redacted `ToString`, as presence's records do, so an accidental log call
prints a placeholder. Products may derive their own filters from
`SearchFilter`: providers run in process and match on type.

Registration, in `Tasselli.Infrastructure`:

- `AddTasselliSearch(Action<SearchOptions>?)` registers `ISearch` as scoped,
  the options, validated by `SearchStartCheck`, the singleton options
  snapshot and the singleton that holds every provider's bulkhead and
  breaker, `TimeProvider.System` unless one is registered, and
  `SearchStartCheck`. An internal `SearchOptionsValidator` checks values and
  ranges only; provider ids used as keys are checked by `SearchStartCheck`.
- `AddTasselliSearchProvider<TProvider>(SearchProviderDescriptor)` registers
  the provider as scoped and adds its descriptor to the catalog. The
  descriptor is given at registration, so the catalog is known without
  resolving a provider.
- `AddTasselliSearchInterpreter<TInterpreter>()` registers a singleton.
- `ISearchProviderAvailability` is registered by the host as scoped, like
  the initializer. As with any service, the last registration wins.

The catalog stays closed: every provider, connector or not, is registered at
start. What changes without a restart is which of them take part
(availability) and how they run (options, below). A host that registers no
availability and never reloads its options sees the behavior of a fixed
catalog.

### Search: catalog and start check

`SearchStartCheck` runs in `StartingAsync`, as `PresenceStartCheck` does, and
fails the start when:

- a provider id or interpreter id is not 1 to 64 of `[a-z0-9.-]` starting
  with a letter, or appears twice;
- there are more than 32 providers or 16 interpreters;
- a descriptor declares no permission or more than 8, or names an id that is
  not in the registered `PermissionCatalog`. `PermissionChecker` silently
  denies an unknown id, so a typo would otherwise hide a provider for
  everybody without an error;
- `PermissionCatalog` or `PermissionChecker` is not registered
  (`AddTasselliAuthorization` is missing);
- a descriptor's `Timeout` is outside 100 ms to 15 s;
- a `SearchOptions` value is outside its range (`SearchOptionsValidator`);
- a descriptor declares no type or more than 16, or a type that breaks the
  hit `Type` grammar;
- a key of `SearchOptions.Weights` or `SearchOptions.ProviderTimeouts` is
  not a registered provider id.

`MapTasselliSearch` throws `InvalidOperationException` when `ISearch`,
`IWorkScopeSource` or `IPermissionRequestBinder` is missing, as
`MapTasselliPresence` does for its scope source. Every provider needs at least
one permission. A module whose data everyone in the scope may search declares
a permission that the product's authorizer grants to everyone. That makes the
choice explicit and keeps the default closed.

### Search: options

```csharp
public sealed class SearchOptions
{
    public int MinimumQueryLength { get; set; } = 2;                           // 1 to 10, after trimming
    public int MaximumQueryLength { get; set; } = 200;                         // 16 to 500
    public TimeSpan Deadline { get; set; } = TimeSpan.FromSeconds(2);          // 200 ms to 15 s
    public TimeSpan ProviderTimeout { get; set; } = TimeSpan.FromSeconds(1);   // 100 ms to 15 s; cut to Deadline at use
    public TimeSpan AuthorizationTimeout { get; set; } = TimeSpan.FromSeconds(2); // 100 ms to 10 s
    public int MaximumResultsPerProvider { get; set; } = 20;                   // 1 to 100
    public int MaximumResults { get; set; } = 50;                              // 1 to 200
    public int MaximumFilters { get; set; } = 8;                               // 0 to 32
    public int MaximumFiltersPerInterpreter { get; set; } = 4;                 // 1 to MaximumFilters
    public TimeSpan InterpreterBudget { get; set; } = TimeSpan.FromMilliseconds(20); // 1 ms to 500 ms, warning only
    public int MaximumConcurrentCalls { get; set; } = 16;                      // per provider and instance, 1 to 256
    public int MaximumAbandonedCalls { get; set; } = 4;                        // per provider and instance, 1 to MaximumConcurrentCalls
    public TimeSpan BreakDuration { get; set; } = TimeSpan.FromSeconds(30);    // 5 s to 5 min
    public IDictionary<string, double> Weights { get; } =                      // each > 0 and <= 10; default 1
        new Dictionary<string, double>(StringComparer.Ordinal);
    public IDictionary<string, TimeSpan> ProviderTimeouts { get; } =           // each 100 ms to 15 s
        new Dictionary<string, TimeSpan>(StringComparer.Ordinal);
}
```

`AuthorizationTimeout` bounds the scope source, the binder, the
availability call and all permission checks of one request together.

**Provider timeout.** A provider's timeout is the first that is set of
`ProviderTimeouts[id]`, the descriptor's `Timeout` and `ProviderTimeout`,
then cut to the time left before the request's `Deadline`. The fan-out uses
this rule. A reload that shortens `Deadline` therefore shortens every
provider's timeout with it instead of being rejected.

**Options change without a restart.** `IOptionsMonitor<T>` alone cannot
keep a last valid value: after a reload, every read of `CurrentValue`
validates again and throws while the configuration is invalid. Tasselli
therefore keeps a singleton snapshot:

- `SearchOptions` has no `IValidateOptions` and no `ValidateOnStart`.
  `IOptionsMonitor<T>` validates before it calls `OnChange` listeners, so
  an invalid reload would never reach the snapshot and would throw an
  `AggregateException` into the configuration reload. The snapshot
  subscribes with `ChangeToken.OnChange` to every
  `IOptionsChangeTokenSource<SearchOptions>` whose name is
  `Options.DefaultName`, and on each change builds the value with
  `IOptionsFactory<SearchOptions>.Create(Options.DefaultName)` and runs
  `SearchOptionsValidator`, both inside a `try`.
- `SearchStartCheck` builds the snapshot in `StartingAsync` from the value
  it validates. The snapshot keeps that start value alongside the published
  one, and the guard holder takes its sizes from the start value.
- On success it drops `Weights` and `ProviderTimeouts` keys that name no
  registered provider, logs a warning naming each dropped key, and
  publishes the filtered copy to a volatile field. Dropped keys are not
  counted as a rejection, because the snapshot was accepted.
- On failure it keeps the published snapshot, logs one warning with the
  failing member names and counts `tasselli.search.options.rejected` once
  for that change.
- The route reads the published snapshot once per request and passes it to
  the service through an internal overload, so the route's caps, the
  binder, the scope resolution and the search all use one configuration.
  `ISearch.SearchAsync`, called directly, reads the snapshot itself.

`MaximumConcurrentCalls`, `MaximumAbandonedCalls` and `BreakDuration` size
the bulkheads and breakers, which the singleton guard holder creates from
the snapshot validated at start, for every provider at once. They stay
fixed for the life of the process. A reload that changes them is accepted
for the other members and logs a warning that names them and says a
restart is needed. `Deadline` is also the reference for the BFF's
`timeoutMs`; the guide says that raising it live needs the BFF's timeout
raised too, or the browser sees a timeout instead of `incomplete`. The same
holds for the BFF's query length check when `MaximumQueryLength` changes. A
caller outside a request creates a DI scope per search, as the guide shows,
because `ISearch` and the availability are scoped.

### Search: one request

`SearchAsync` runs, in order:

1. **Validate.** The caller passes `NotificationKeys.IsSubject` with a
   non-empty session id; otherwise `ArgumentException` (a programming error).
   The text is trimmed and runs of whitespace become one space. Its length
   must be within `MinimumQueryLength` and `MaximumQueryLength`, and control
   characters are refused. `limit` must be 1 to `MaximumResults`. Any
   failure answers `Search.InvalidInput`.
2. **Authorize providers.** Collect the distinct permission ids of the
   catalog and call `PermissionChecker.IsGrantedAsync(caller.Actor, id,
   caller.Resource)` once per id, sequentially, all within
   `AuthorizationTimeout`. A provider is allowed when every one of its ids is
   granted. If any check throws or the timeout passes, the whole search
   answers `Search.Unavailable` (503) and no provider runs. A partial answer
   here would have to drop providers whose check failed, and the person
   could not tell "forbidden" from "check failed". Failing closed keeps both
   invisible. With no allowed provider the answer is an empty 200 and
   availability is not called: the caller already knows their own
   permissions. Otherwise, when `ISearchProviderAvailability` is
   registered, call it once with the allowed ids, cut with `WaitAsync` at
   what is left of the same `AuthorizationTimeout`, as the permission
   checks are. The enabled set is `allowed.Where(returned.Contains)`, so
   ids it was not asked for are ignored and the host's set comparer cannot
   add any. Allowed providers it leaves out are dropped exactly as
   forbidden ones are: not constructed, not called, not in `incomplete`,
   not in the metrics. If it throws, returns null or the timeout passes,
   the whole search answers `Search.Unavailable` with no provider called,
   for the same reason as a failed permission check. With no enabled
   provider the answer is an empty 200.
3. **Interpret** (below), producing `Filters` and `Residual`.
4. **Fan out** (below) to the allowed and enabled providers only.
5. **Merge and rank** (below), cut to `limit`, and return.

The binder call and the scope resolution happen at the route, before step 1,
and count against the same `AuthorizationTimeout`.

### Search: interpreters

Interpreters run sequentially before the fan-out, in ascending `Order`, with
ties broken by `Id` in ordinal order. Each one receives the normalized text
and the request culture (`CultureInfo.CurrentCulture` as set by the host's
request localization), so a product's amount interpreter can read
"1.234,56" as an amount in Italian and not in English. The rules:

- **Every interpreter sees the same original text.** An interpreter does
  not see what an earlier one matched, so the result of one never depends
  on whether another is registered.
- **Overlapping filters are all kept.** "142" may be a document number and
  an amount at once. Tasselli keeps both readings and lets each provider use
  the one it understands. The ranking settles which result comes first. A
  first-match-wins rule would make the outcome depend on registration order
  and lose the reading that mattered.
- **Limits.** Tasselli keeps at most `MaximumFiltersPerInterpreter` filters
  of one interpreter and `MaximumFilters` in total, in interpreter order. It
  drops a filter whose span falls outside the text and sets `Interpreter` on
  every filter it keeps.
- **Failure.** An interpreter that throws is skipped and counted under its
  id. The search goes on.
- **Time.** Interpreters are synchronous and must not do I/O. Tasselli
  measures each call and logs a warning with the interpreter id when it
  exceeds `InterpreterBudget`. It cannot interrupt synchronous code, so the
  guide requires `RegexOptions.NonBacktracking` or a match timeout for every
  pattern.
- **Residual.** `Residual` is the text with the union of all kept spans
  removed and whitespace collapsed. A provider that searches free text uses
  `Residual` so that "INV-2026-000142 example" matches "example" in names. A
  provider that ignores filters may use `Text`.

Filters are hints. A provider may ignore every filter, and Tasselli never
drops a hit because it does not match a filter.

### Search: fan-out

Each allowed and enabled provider runs in its own DI scope created from
`IServiceScopeFactory`. EF Core forbids concurrent use of one `DbContext`,
and the request scope's context is shared by every scoped provider.

**Request state does not follow.** A provider scope is a new root-level
scope: nothing that the request scope holds is in it, such as a tenant
accessor that middleware filled, the current user service or a request's
`DbContext` with a tenant filter set. A provider must not reach into
`HttpContext.RequestServices` through `IHttpContextAccessor` either: that is
the request scope again, shared by the parallel calls. Before the provider
is resolved, every registered `ISearchProviderScopeInitializer` runs in the
provider scope with the trusted `WorkScope` and `SearchCaller`, within the
provider's timeout, and sets that state. An initializer that throws makes
that provider incomplete. A product whose tenant filter reads an accessor
must make the accessor fail closed when it is empty (throw, or match no
rows), so a missing initializer never means "all tenants". The guide says
this in its first section on providers.

The calls start together, without waiting for each other. Each one follows
the pattern of `PresenceService.AuthorizeAsync`:

```csharp
if (!bulkhead.TryEnter(provider)) return Skipped(provider, "bulkhead"); // slot taken here
var limit = CancellationTokenSource.CreateLinkedTokenSource(overall.Token);
limit.CancelAfter(providerTimeout);
AsyncServiceScope scope = scopes.CreateAsyncScope();
Task<IReadOnlyList<SearchHit>> call = RunInScopeAsync(scope, query, limit.Token);
// Runs when the call really ends, abandoned or not: the scope, the CTS and
// the bulkhead slot are released together, in that order.
_ = ReleaseWhenDoneAsync(call, scope, limit, provider);
hits = await call.WaitAsync(providerTimeout, clock, overall.Token);

async Task ReleaseWhenDoneAsync(
    Task call, AsyncServiceScope scope, CancellationTokenSource limit, string provider)
{
    try { await call.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing); }
    finally
    {
        await scope.DisposeAsync();
        limit.Dispose();
        bulkhead.Exit(provider);     // slot released here, never at the timeout
    }
}
```

- **Deadline.** `overall` is linked to the caller's token, which the route
  sets to `HttpContext.RequestAborted`, and cancels once `Deadline` has
  passed since the start of the request: the route passes its start
  timestamp, so the binder, the scope and the authorization count against
  it. When no time is left at the fan-out, every enabled provider is listed
  in `incomplete` and none is called. The provider timeout follows the rule
  in [Search: options](#search-options).
- **Outcomes.** A provider that times out or throws is recorded as
  incomplete by catalog id, and the others go on. Its exception is logged
  with the provider id and the exception type only, never the message: a
  database exception may quote the query's parameters.
- **Uncooperative providers.** A provider that ignores its token is
  abandoned by `WaitAsync`. Its DI scope and its linked
  `CancellationTokenSource` are disposed together when its task actually
  ends, not at the timeout, so a `DbContext` or a token still in use is not
  disposed under it. The deadline and the rate limit do not bound these
  calls: an abandoned call keeps running after its request has answered.
  Two limits per provider and per instance do:
  - **Bulkhead.** At most `MaximumConcurrentCalls` calls of one provider run
    at once, abandoned ones included. When the bulkhead is full, the
    provider is skipped for this request and listed in `incomplete`.
  - **Breaker.** A call is abandoned when `WaitAsync` gives up on it
    because of its provider timeout or `Deadline`, and stops being
    abandoned when its task ends. A call that the caller cancelled holds its
    bulkhead slot until it ends but does not count toward the breaker, so a
    person typing fast cannot open it for everyone. The breaker is checked
    before `bulkhead.TryEnter`, so a provider whose slots are all held by
    abandoned calls is skipped with reason `breaker`, and a breaker skip
    never takes a slot. When `MaximumAbandonedCalls`
    abandoned calls of one provider are running, the breaker opens: the
    provider is skipped and listed in `incomplete`. When `BreakDuration` has
    passed, calls resume only if fewer than `MaximumAbandonedCalls`
    abandoned calls are still running. Otherwise the break is extended by
    another `BreakDuration`, and the same rule applies at its end. A
    provider whose calls never end therefore stays skipped, instead of
    receiving a new batch of calls every `BreakDuration`.

  Both are counted. The guide requires every provider to set a database
  command timeout no longer than its provider timeout, so the database ends
  the work that the token could not, and recommends `DbContext` pooling for
  provider scopes.
- **Caller cancellation.** When the caller cancels (the browser typed again
  and the BFF aborted), the search ends with `OperationCanceledException`,
  answers nothing and logs nothing, as a cancelled MCP call does.
- **Per-provider cap.** `query.Limit` is `MaximumResultsPerProvider + 1`.
  Tasselli takes at most `MaximumResultsPerProvider` hits from each
  provider, in the provider's order. `Truncated` follows the raw count the
  provider returned, before validation drops any hit: more than
  `MaximumResultsPerProvider` hits sets it, even if some of them are then
  dropped as invalid. A provider should not compute more than
  `query.Limit`.

### Search: validation of hits

A hit that breaks a rule is dropped and counted under its provider id, and
the other hits of that provider are kept:

| Member | Rule |
| --- | --- |
| `Type` | 1 to 64 of `[a-z0-9.-]`, starting with a letter or digit (presence's resource type grammar), and one of the provider's declared `Types` |
| `Id` | 1 to 128 of `[A-Za-z0-9._:-]` (presence's resource id grammar), a surrogate id |
| `Title` | 1 to 200 characters, no control characters (`Cc`) and no bidirectional format characters (U+202A to U+202E, U+2066 to U+2069) |
| `Subtitle` | null, or 1 to 200 characters, under the `Title` rule |
| `Link` | 1 to 2048 characters, a relative path: starts with `/` and not `//` or `/\`, no control characters, no scheme |
| `Score` | finite, 0 to 1 inclusive |
| `Group` | empty (becomes the provider id), or 1 to 64 of `[a-z0-9.-]` |

Out-of-range scores are dropped rather than clamped. A provider that returns
1.7 has a bug, and clamping it to 1 would put its noise at the top of
everybody's list. A relative link keeps a provider from sending the person to
another origin or to a `javascript:` URL. Titles and subtitles are plain text
and the Kit never renders them as HTML. Bidirectional format characters are
refused because they can make a title display text in an order that hides
what it says.

**Surrogate ids only.** The guide requires hit ids and usage ids to be
surrogate keys (a row id such as `142`), never natural keys such as a tax
code, a document number or an email address. Ids travel in links, reach the
browser and, for usage, are stored per person: a natural key would turn
them into personal data that outlives the record. Natural keys may appear in
titles, which are never stored.

### Search: ranking

1. **Weight.** Each hit's final score is `Score * Weights[provider]`. The
   weight defaults to 1, so with no weights configured the final score is
   the provider's score.
2. **Deduplicate.** Results are keyed by (`Type`, `Id`). A hit's type must
   be one its provider declares, so two providers meet on a key only when
   both declare that type, which says they return the same entity. Then the
   one with the higher final score is kept, and an equal score keeps the
   provider registered first. Its title, subtitle, link and group are kept
   whole, never mixed between providers. Two modules that happen to use the
   same type name for different things must rename one at registration.
3. **Order.** The sort is by final score, descending. Ties go to the
   provider with the higher weight, then the provider registered first,
   then the provider's own order of its hits. The order is total and
   deterministic: the same answers always give the same list, which tests
   and the person's muscle memory both need.
4. **Cut.** The list is cut to `limit`. `Truncated` is true when hits were
   dropped by the cut, or when a provider returned more than
   `MaximumResultsPerProvider`.

Final scores are rounded to four decimals on the wire. The response carries
no per-provider counts and no total. Groups are labels, not ranks: the Kit
lists groups in the order of each group's best result.

**Normalization.** Providers own their scores. The guide gives a scale: 1.0
for an exact identifier match, 0.8 to 0.9 for a prefix match on a key field,
and a trigram similarity or a fixed 0.3 to 0.6 for fuzzy text. Weights then
correct a provider that is systematically too high or too low. Tasselli does
not rescale scores per answer (for example, dividing by the best score). Doing
so would make a weak best match look as good as an exact one.

### Search: core helpers

`SearchPatterns` and `SearchText` live in `Tasselli.Application.Search` and
depend on no provider:

```csharp
public static class SearchPatterns
{
    public const string EscapeCharacter = "\\";
    // Escapes \, %, _ and [ ([ is a set on SQL Server).
    public static string Escape(string value);
    public static string Contains(string value);    // %escaped%
    public static string StartsWith(string value);  // escaped%
}

public static class SearchText
{
    // Unicode NFD, nonspacing marks removed, lowercase invariant, whitespace collapsed.
    public static string Fold(string value);
}
```

The pattern is used with `EF.Functions.Like(column, pattern,
SearchPatterns.EscapeCharacter)`, which SQLite, PostgreSQL and SQL Server all
translate to `LIKE ... ESCAPE`. Case sensitivity differs: SQLite's `LIKE`
ignores case for ASCII only, PostgreSQL's `LIKE` is case-sensitive, and SQL
Server follows the column's collation. Matching a folded column against
folded text gives the same answer on all three, which is why the guide
example does that. Without escaping, a person who types `%` or
`_` gets every row, which is a cost problem and a probe for row counts.
`SearchText.Fold` gives products a folded copy of a column, kept on save, for
accent-insensitive matching on any provider. The PostgreSQL example in the
guide builds on it.

### Usage memory: public API

```csharp
namespace Tasselli.Application.Usage;

public enum UsageKind { Page = 0, Action = 1, Record = 2 }

public readonly record struct UsageKey(UsageKind Kind, string Id); // Id: 1 to 200 of [A-Za-z0-9._:-]

public sealed record UsageCaller(AuthenticationSubject Subject, Guid SessionId)
{
    public bool Impersonated { get; init; }
    public override string ToString() => "[usage caller]";
}

public sealed record UsageItem(UsageKey Key, string Title, string Link)
{
    public string? Subtitle { get; init; }
    public override string ToString() => "[usage item]";
}

public sealed record UsageResolution(IReadOnlyList<UsageItem> Allowed)
{
    // Requested ids the product knows are gone (deleted records); Tasselli
    // removes their rows. A key that was not requested is ignored.
    public IReadOnlyList<UsageKey> Forget { get; init; } = [];
}

public interface IUsageItemResolver
{
    ValueTask<UsageResolution> ResolveAsync(
        UsageCaller caller, WorkScope scope, IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken);
}

public sealed record UsageList(ImmutableArray<UsageItem> Items, bool OptedOut, bool Incomplete);

public interface IUsageMemory
{
    Task RecordAsync(UsageCaller caller, WorkScope scope, IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default);
    Task<UsageList> ReadFrequentAsync(UsageCaller caller, WorkScope scope, UsageKind? kind,
        int limit, CancellationToken cancellationToken = default);
    Task<UsageList> ReadRecentAsync(UsageCaller caller, WorkScope scope, UsageKind? kind,
        int limit, CancellationToken cancellationToken = default);
    Task ForgetAsync(UsageCaller caller, WorkScope scope, IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default);
    Task ForgetScopeAsync(UsageCaller caller, WorkScope scope,
        CancellationToken cancellationToken = default);
    Task<bool> IsEnabledAsync(AuthenticationSubject subject,
        CancellationToken cancellationToken = default);
    Task SetEnabledAsync(UsageCaller caller, bool enabled,
        CancellationToken cancellationToken = default);
}

public interface IUsageStore { /* operations under Persistence */ }
```

`Tasselli.Search.AspNetCore` exports `UsageCallers.From(ClaimsPrincipal)`
and `SearchCallers.From(ClaimsPrincipal, PermissionBinding)`. They read the
`TasselliSession` identity as `PresenceCallers.From` does and set
`Impersonated` from `tasselli:actor_key`, and they answer null for any other
principal. A product that calls `IUsageMemory.RecordAsync` from its own code
must build the caller with `UsageCallers.From`, as the API documentation of
`RecordAsync` says. A caller built by hand would miss the impersonation
flag, and staff would write into the person's memory.

A search result is recorded as a `Record` with the id `{type}:{id}`, which
is at most 193 characters. A type holds no `:`, so the first `:` splits it.
A page or action id is a stable product key such as `orders.list` or
`invoice.create`, never a URL with query values. Usage stores no free text: no
title, no query and no URL. Failures throw `UsageException`
(`IClientErrorException`) with the codes under [Errors](#errors).

### Usage memory: options

```csharp
public sealed class UsageOptions
{
    public TimeSpan HalfLife { get; set; } = TimeSpan.FromDays(14);          // 1 hour to 365 days
    public TimeSpan CoalesceWindow { get; set; } = TimeSpan.FromSeconds(60); // 30 s to 1 hour
    public TimeSpan Retention { get; set; } = TimeSpan.FromDays(90);         // 1 day to 730 days
    public int MaximumEntriesPerScope { get; set; } = 500;                   // per subject and scope, 50 to 5000
    public int MaximumEventsPerBatch { get; set; } = 32;                     // 1 to 32, also the forget cap
    public int MaximumReadLimit { get; set; } = 20;                          // 1 to 50
    public double MaximumScore { get; set; } = 10_000;                       // 10 to 1,000,000
    public IDictionary<UsageKind, double> KindWeights { get; } =             // each 0.1 to 10
        new Dictionary<UsageKind, double> { [UsageKind.Page] = 1, [UsageKind.Action] = 1, [UsageKind.Record] = 1 };
    public TimeSpan ResolverTimeout { get; set; } = TimeSpan.FromSeconds(2); // 100 ms to 10 s
    public TimeSpan WriteTimeout { get; set; } = TimeSpan.FromSeconds(5);    // 1 s to 10 s, one RecordAsync
    public TimeSpan ErasureRerunAfter { get; set; } = TimeSpan.FromMinutes(2); // 30 s to 30 min
    public TimeSpan SweepInterval { get; set; } = TimeSpan.FromHours(1);     // 1 min to 24 h
}
```

`AddTasselliUsage` validates the options at start and registers
`IUsageMemory`, `UsageSweep` and `UsageStartCheck`. The start fails without
an `IUsageStore` or an `IUsageItemResolver`. `MapTasselliUsage` also needs
`IWorkScopeSource`.

### Usage memory: the frecency formula

For one entry, used and counted at instants `t_1 ... t_n` with kind weight
`w`, the score at instant `now` is

```text
S(now) = sum over i of  w * 2^(-(now - t_i) / h)
```

where `h` is `HalfLife`. A use contributes `w` and halves every `h`. With
`h` = 14 days, a record used ten times a month ago (`10 * 2^(-30/14)`, about
2.3) still ranks above one used once today (1.0). Three uses two months ago
(about 0.15) rank below it.

The sum needs no event log. The row stores two numbers that are updated on
each counted use at instant `t`:

```text
score' = min(MaximumScore, score * 2^(-(t - counted_at) / h) + w)
rank'  = log2(score') + t / h        (t and h in days since the Unix epoch, as doubles)
```

A new row starts with `score = w` and `rank = log2(w) + t / h`. Because
`S(now) = 2^(rank - now / h)` and `now / h` is the same for every row,
ordering by `rank` is ordering by the current score, at any read time. "Most
used" and eviction are plain column sorts that every provider runs and an
index serves. SQLite, PostgreSQL and SQL Server cannot compute the decay
portably in SQL, and they never need to: the update is computed in .NET from
the row just read.

The row also stores the half-life its rank was computed with, in seconds.
The rank is linear in `1 / h`, so a change of `HalfLife` needs no per-row
read and no logarithm in SQL:

```text
rank_new = rank_old + days(counted_at) * (1 / h_new - 1 / h_old)
```

The sweep applies it with one `ExecuteUpdateAsync` per batch of up to 500
subject keys, filtered on `RankHalfLifeSeconds` differing from the
current value, using plain arithmetic that every provider translates. Until
it finishes, rows of the old and the new half-life are ordered slightly
wrong among themselves, and nothing else is affected. `t - counted_at` is
floored at zero, so a few seconds of clock skew between instances never
raises a score. The magnitudes
are safe for doubles: `t / h` is about 1500 for 14 days in 2026, and the
rank keeps a resolution near 1e-12.

**Counted use and last use.** A use at `t` counts, and so changes `score`
and `rank`, only when `t >= counted_at + CoalesceWindow`. Every use sets
`last_used`, which orders "Recent" and drives expiry. Opening the same record
five times in a minute is one use. This is also how a replayed batch stays
harmless (see [Batching and idempotency](#batching-and-idempotency)).

### Usage memory: writes

`RecordAsync` validates every key, refuses a batch over
`MaximumEventsPerBatch` with `Usage.InvalidInput` and removes duplicates
within the batch. Then:

1. **Impersonation.** In an impersonation session nothing is written and the
   call returns. Staff working as the person must not shape the person's
   memory.
2. **Opt-out.** If the subject has opted out, nothing is written. The call
   returns as if it had written, so a page that missed the setting does no
   harm.
3. **Read.** One query reads the existing rows for the batch's keys (an
   `IN` over at most 32 ids, well under SQL Server's limit of 2100
   parameters).
4. **Write.** For each key the new values are computed in .NET:
   - an existing row gets one conditional `ExecuteUpdateAsync`, filtered on
     the `CountedUtcTicks` it was read with. If it affects no row, a
     concurrent write won, and this use is dropped. That loses at most one
     count, which nobody can see;
   - a new key is inserted. On `DbUpdateException` the row is read again: a
     row means a concurrent insert won and this use coalesces into it. No
     row means another failure, which answers `Usage.Unavailable`.
5. **Cap.** After any insert, the subject and scope's rows are counted. If
   there are more than `MaximumEntriesPerScope`, the up to 32 lowest rows in
   eviction order (`Rank`, `LastUsedUtcTicks`, `Kind`, `ItemKey`) are
   selected, and the delete statement removes only those that still have at
   least `MaximumEntriesPerScope` rows above them. Concurrent inserts can
   pass the cap for a moment, as presence's resource cap can, but concurrent
   trims never go below it. The memory store uses the same rule.

Each statement runs on its own with no ambient transaction, as in
`EfPresenceStore`. Usage writes are not audited: they are frequent, carry no
security decision and would put an activity log into the audit trail.

**Writes are not authorized.** A write names an opaque id and is stored
without asking the product whether the person may see that item. This is a
deliberate choice: the alternative is a product call on every batch, on the
hottest path, for a check that the read must repeat anyway, because rights
change after the write. A person who stores an id they cannot see pollutes
only their own memory, capped at `MaximumEntriesPerScope`, and the item is
never shown to them, because every read goes through the resolver.

### Usage memory: reads

`ReadFrequentAsync` orders by `rank` descending and `ReadRecentAsync` by
`last_used` descending (then `rank`), both filtered by subject key, scope
key and optionally kind; ties go to `Kind` and then `ItemKey`, the same
order on every collation. Each reads candidates in steps of `2 * limit`, where
`limit` is 1 to `MaximumReadLimit`, and resolves each step. When the
resolver drops enough items that `limit` is not filled, the next step reads
further down the same order. There are at most three steps, sharing one
`ResolverTimeout`, so a memory crowded with items the person can no longer
see costs at most three store reads and three resolver calls. Then:

1. In an impersonation session, or when the subject has opted out, the
   answer is an empty list (with `OptedOut` set in the second case), and
   the resolver is not called.
2. The resolver is called once per step, with every candidate key of the
   step, within what is left of `ResolverTimeout`, using the linked token
   and `WaitAsync` pattern.
3. **Fail closed.** If the resolver throws, times out or returns an item
   whose key was not asked for, the answer is an empty list with
   `Incomplete` set. Nothing is shown without a fresh decision.
4. The allowed items are returned in store order, cut to `limit`. Their
   titles, subtitles and links are validated with the hit rules.
5. The keys in `Forget` that were requested are deleted. Keys the resolver
   silently left out are kept: a right that is gone today may come back
   tomorrow, and those rows expire with the retention period anyway.

### Usage memory: forget, opt-out and expiry

- **Forget.** `ForgetAsync` deletes the caller's rows for the given keys in
  the current scope. `ForgetScopeAsync` deletes all of the caller's rows in
  the current scope. Both answer the same whether rows existed or not.
- **Opt-out.** `SetEnabledAsync(false)` inserts the subject's opt-out row
  and then deletes every usage row of the subject in every scope. Its effect
  covers all tenants, because it is the person's choice and not a tenant
  setting. The rows go at once, not at the next sweep: "do not remember"
  must also mean "forget what you remembered". From then on writes are
  ignored and reads are empty. A write that read "not opted out" just before
  the flag was inserted can still commit after the delete. Two rules remove
  such a row: the sweep deletes every row of a subject that has an opt-out
  row, and `SetEnabledAsync(true)` deletes the subject's rows in every scope
  before it deletes the opt-out row. Memory therefore starts empty after
  opting in again. Impersonation sessions can neither read nor change the
  setting: the route answers the existing `ImpersonationRefusedError` (409
  `Impersonation.ActorRefused`, action `usage.settings`), as other actions
  refused to staff do.
- **Expiry.** `UsageSweep` runs on every instance every `SweepInterval`,
  with a random offset of up to a quarter interval, as `PresenceSweep` does.
  Each batch selects up to 500 distinct `SubjectKey` values that have
  expired rows, then deletes with `SubjectKey IN (...)` and
  `LastUsedUtcTicks <= cutoff`: 501 parameters, under SQL Server's limit
  of 2100, where a list of four-column primary keys would not be. A run does
  at most ten batches. The same pass deletes the rows of subjects with an
  opt-out row, then rebuilds stale ranks (see above). A failure is logged and
  counted, and the sweep runs again at the next interval.

### Usage memory: persistence

`UsageEntryConfiguration(string? schema)` maps `usage_entries`. Columns keep
the property names, as the other Tasselli mappings do:

| Column | Type | Notes |
| --- | --- | --- |
| `SubjectKey` | 64 ASCII | The account key of the subject |
| `ScopeKey` | 64 ASCII | Hex SHA-256 of `usage`, tenant, company and app, each prefixed by its UTF-8 byte length as four big-endian bytes (presence's resource key scheme) |
| `TenantKey` | 64 ASCII | Hex SHA-256 of `usage-tenant` and the tenant, length-prefixed the same way |
| `Kind` | int | 0 Page, 1 Action, 2 Record |
| `ItemId` | 200 ASCII | The opaque id, kept as payload |
| `ItemKey` | 64 ASCII | Lowercase hex SHA-256 of the id's UTF-8 bytes |
| `Score` | double | The decayed score at `CountedUtcTicks` |
| `Rank` | double | `log2(score) + counted_at / h` |
| `RankHalfLifeSeconds` | int | The `h` the rank was computed with |
| `CountedUtcTicks` | long | Last counted use |
| `LastUsedUtcTicks` | long | Last use of any kind |

The primary key is (`SubjectKey`, `ScopeKey`, `Kind`, `ItemKey`), about
200 bytes, under SQL Server's 900-byte clustered key limit. Every lookup,
removal and tie order uses `ItemKey` and never `ItemId`, so ids that differ
only in case are two items on every database, whatever the column
collation, with no collation in the mapping. Indexes:
(`SubjectKey`, `ScopeKey`, `Rank`) for "most used" and eviction,
(`SubjectKey`, `ScopeKey`, `LastUsedUtcTicks`) for "recent",
`LastUsedUtcTicks` for the sweep, `TenantKey` for tenant removal,
(`TenantKey`, `Kind`, `ItemKey`) for item removal and
`RankHalfLifeSeconds` for the rebuild. None is filtered. Tenant,
company and app are pseudonymized: the keys are unkeyed hashes, which an
operator who can guess a tenant id can recompute, so they keep ids out of
indexes and logs but are not confidentiality. The table holds no title and
no free text.

`UsageOptOutConfiguration(string? schema)` maps `usage_opt_outs`:
`SubjectKey` (64 ASCII, primary key) and `OptedOutUtcTicks`. The flag is
kept in its own table so that deleting the usage rows never deletes it.

`IUsageStore` is public so a host can supply another shared store. Its
operations: `ReadAsync` (keys), `UpdateAsync` (conditional),
`InsertAsync`, `TrimAsync` (cap), `ListAsync` (by rank or by last use),
`RemoveAsync` (keys), `RemoveScopeAsync`, `RemoveSubjectAsync`,
`RemoveTenantAsync`, `RemoveItemAsync`, `GetOptOutAsync`, `SetOptOutAsync`,
`SweepAsync` and `RebuildRanksAsync`. `RemoveItemAsync(tenant, kind, id)`
deletes the item from every subject's memory in that tenant, filtered on
`TenantKey`: a product that erases a third party's record (a customer who
asked for erasure) calls it, so the record's id does not stay in the memory
of every colleague who opened it. It filters on the tenant and not on the
scope, because one shared record of a tenant sits under several company and
app scope keys. It does not reach other tenants, because surrogate ids
repeat across tenants and a delete by id alone would remove another
tenant's unrelated item.
`AddTasselliUsageStore<TContext>` uses
`IDbContextFactory<TContext>` and opens a context per operation, so it never
joins the caller's transaction. `AddTasselliUsageMemoryStore` keeps the same
contract in one process and is documented as single-instance only and lost
on restart.

**Which database.** Usage lives in one database: the one of the context
registered with `AddTasselliUsageStore<TContext>`. A host with a database
per tenant registers its account-level context (the database
`ITenantDatabaseRouter.AccountDatabase` names). Opt-out and subject erasure
are per person across every tenant, and one database makes each of them one
statement that cannot miss a tenant. The rows are small, and their tenant
values are pseudonymized. Routing usage by scope across
`ITenantDatabaseRouter` is out of scope, as it is for presence. The guide
says that a host which registers a tenant database's context gets opt-out
and erasure for that database only.

### Usage memory: erasure, tenant removal and export

- **Subject erasure.** Usage rows are durable personal data, unlike presence
  entries, which expire within minutes. `AddTasselliUsageErasure<TContext>`
  registers an internal `ISubjectErasureStore` named `tasselli.usage`, with
  the stores `usage_entries` and `usage_opt_outs`. It deletes the rows whose
  `SubjectKey` equals `scope.AccountKey`. It throws
  `InvalidOperationException` unless `AddTasselliUsageStore<TContext>` was
  registered first over the same context, as `AddTasselliDetectionErasure`
  requires its own store. Under `Probe` it runs the same lookups, writes
  nothing and reports zeros, as `EfNotificationErasure` does, so a decoy run
  cannot tell whether the subject has rows. A legacy scope (no request)
  looks up only the old account key, as the notification and detection
  stores do. Every run is idempotent.
- **The same `RerunAfter` in every run.** The store computes `RerunAfter`
  (below) before it looks at `Probe` or at the kind of scope, as
  `EfDetectionErasure` computes `rerun` before it calls the eraser, and
  reports it the same way in a real run, a decoy run and a legacy run.
  `SubjectEraser` marks a run Incomplete when any store reports a
  `RerunAfter` (`SubjectEraser.cs`, around lines 529 to 545). A decoy that
  left it out would end Completed while a real erasure ends Incomplete, and
  the status alone would tell them apart.
- **Stage.** `SubjectErasureStage.Product`, with no change to
  `SubjectEraser` or to the enum. It is the last stage before the identity
  stage, so it runs as late as any store can. Tasselli stores at a stage
  run before that stage's participants and are never skipped by
  `StopProductsAfterFailure`, which applies only to participants
  (`SubjectEraser.StageAsync`). The store loop also runs in a legacy
  erasure. `Detection` or `Notifications` would put usage under another
  feature's name in reports.
- **Writes in flight.** `SubjectEraser` publishes the `Erased` session end
  only after the whole run, the identity stage included, has returned
  (`SubjectEraser.cs`, around lines 214 to 227). Until that end reaches
  every instance, an open tab can still flush a batch, and a request that
  passed authentication can still commit within `WriteTimeout`. The store
  therefore asks for a rerun, as `EfDetectionErasure` does for signals still
  queued: it reports `RerunAfter = ErasureRerunAfter` (2 minutes by
  default), counted from the erasure event (`scope.EventAt`). A rerun with
  the same `ErasureId` after that delay deletes what arrived in between and
  asks for nothing more. A host that obeys `RerunAfter` leaves no usage row
  of the erased subject. The guide tells hosts to count the delay from the
  report they received, not from the start of their own job, and to keep
  `ErasureRerunAfter` well above `WriteTimeout`. Their ranges (30 seconds
  at least against 10 seconds at most) already keep it so.
- **Tenant removal.** Tasselli has no tenant erasure. A host that deletes a
  tenant calls `IUsageStore.RemoveTenantAsync(tenant)`, which hashes the
  tenant and deletes with `TenantKey = @key`, one parameter, in batches of
  up to 500 subject keys as the sweep does. It walks the subject keys in
  order with a cursor, so it always ends and deletes every row present at
  its start. Framework support for
  tenant erasure is deferred (see [Future
  possibilities](#future-possibilities)).
- **Export.** Tasselli has no export of personal data. The only export is
  the audit export, and usage events are never audited. "Excluded from admin
  export" therefore holds because nothing exports usage data. If a personal
  data export is added later, its RFC decides whether the person's own
  usage memory belongs in it.

### Errors

| Code | Status | When |
| --- | --- | --- |
| `Search.InvalidInput` | 400 | Query blank, too short, too long or with control characters; limit out of range; malformed body (`ErrorType.Failure`) |
| `Search.Forbidden` | 403 | No Tasselli session identity, a null scope or a null permission binding (`ErrorType.Forbidden`) |
| `Search.Unavailable` | 503 | The scope source, the binder or a permission check threw or timed out |
| `Usage.InvalidInput` | 400 | A malformed kind, id, limit, batch or body (`ErrorType.Failure`) |
| `Usage.Forbidden` | 403 | No Tasselli session identity or a null scope (`ErrorType.Forbidden`) |
| `Impersonation.ActorRefused` | 409 | A settings read or change in an impersonation session (the existing `ImpersonationRefusedError`) |
| `Usage.Unavailable` | 503 | The scope source or the store threw or timed out |

Only a failure of authorization answers `Search.Unavailable`. Provider
failures never do: they make the answer incomplete. A resolver failure never
answers `Usage.Unavailable`: it empties the list. Following RFC 0002 and RFC
0003, the Kernel gains `SearchUnavailableError` and `UsageUnavailableError`
(`ErrorType.Failure`). Each needs three edits: its file in
`src/Tasselli.Kernel/Common/`, a `[JsonDerivedType]` on `Error` in `Error.cs`,
and a 503 line in `ErrorHttpStatus.Default`, so the status is the same
through `ToApiResult` and `UseTasselliExceptionHandler`. A 403 and not a 404
answers a missing scope: there is no resource whose existence could leak, and
the Kit reads 404 as "this host has no search" and stops.

### HTTP routes

`MapTasselliSearch(prefix, authorizationPolicy, rateLimitPolicy)` and
`MapTasselliUsage(prefix, authorizationPolicy, rateLimitPolicy)` return their
`RouteGroupBuilder` and require both named policies. A blank name throws
`ArgumentException`. The caller is read as `PresenceCallers.From` reads it:
from the identity of the `TasselliSession` scheme, with `tasselli:actor_key`
marking impersonation. An API key principal answers 403. The search route
calls `IPermissionRequestBinder.BindAsync(user, scope)` with the
`WorkScope` as the resource object, so the product can map the scope to a
`PermissionResource`. A restricted session never reaches the routes, because
they do not call `AllowRestrictedSession`. Answers use the result envelope
with the trace id and `Cache-Control: no-store`. The session handler checks
`X-Session-CSRF` on browser writes.

**Rate limit.** The policy is required and must be partitioned per session
or per subject. It matters more here than for presence: one keystroke
becomes one query to each of up to 32 providers. A person typing fast with
a palette that does not debounce can multiply the product's database load
by both numbers. A partition by tenant or address would also let one
person's typing exhaust a colleague's bucket, and that 429 would reveal the
colleague's activity. The guide recommends a token bucket of 3 to 5
searches per second per session, with a burst of 10. The Kit's debounce
keeps a normal typist under that.

| Route | Body | Cap | Answer |
| --- | --- | --- | --- |
| `POST {prefix}` (search) | `{ query, limit? }` | `6 * MaximumQueryLength + 256` bytes | 200 answer |
| `POST {usage}/events` | `{ events: [{ kind, id }] }` | 8 KiB | 204 |
| `GET {usage}/frequent?kind=&limit=` | | | 200 list |
| `GET {usage}/recent?kind=&limit=` | | | 200 list |
| `POST {usage}/forget` | `{ items: [{ kind, id }] }` or `{ all: true }` | 8 KiB | 204 |
| `GET {usage}/settings` | | | 200 `{ enabled }` |
| `POST {usage}/settings` | `{ enabled }` | 256 B | 204 |

The search is a POST so that the query never appears in a URL, where access
logs, proxies and browser history would keep it. Its body cap follows the
query cap: a JSON string may escape each character as six bytes
(`\uXXXX`), so `6 * MaximumQueryLength + 256` bytes, 1456 by default and
3256 at the largest allowed query. `kind` on the wire is
`page`, `action` or `record`. The body is read up to its cap and no
further, as presence reads it; a larger body answers 400 with
`Search.InvalidInput` or `Usage.InvalidInput`.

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

```json
{
  "items": [
    { "kind": "record", "id": "order:8812", "title": "Order 8812", "subtitle": null, "link": "/orders/8812" }
  ],
  "optedOut": false,
  "incomplete": false
}
```

### Batching and idempotency

Usage events reach the server in batches (see the Kit side). Every write is
"item used now", and the instant is the server's clock when the batch
arrives, never a value from the browser. Writes are idempotent by
construction, with no stored ids:

- a use within `CoalesceWindow` of the entry's last counted use changes
  `last_used` only, and setting `last_used` twice to almost the same instant
  is the same as setting it once;
- a retry adds nothing only when both attempts reach the store within one
  `CoalesceWindow`. Three bounds make that hold. The BFF's events route has
  a `timeoutMs` of 5 seconds, the Kit retries a failed batch at most once,
  after at most 10 seconds, and the host bounds one `RecordAsync` with
  `WriteTimeout` (5 seconds by default, at most 10). The worst gap between
  the two attempts committing is 5 + 10 + 10 = 25 seconds, under the
  smallest allowed `CoalesceWindow` of 30 seconds. The start check also
  fails when `WriteTimeout` plus 15 seconds is not below `CoalesceWindow`.
  With today's ranges it cannot fail; it stays as a guard so that a later
  change of either range cannot break the rule unnoticed;
- a `keepalive` send is never retried, so it cannot double a count.

Outside those bounds (a process paused for longer than the window between
reading and writing), a replay can count twice. That adds one use to one
person's own score and is accepted.

A batch id or per-event ids would need a table of seen ids with its own
expiry, which is the event log this design avoids. The cost is that a use
delayed by batching is recorded at arrival time, at most a flush interval
late, which does not matter for a score with a 14-day half-life.

### Observability

**Meter `Tasselli.Search`** and an activity source of the same name, both
added to `TelemetryNames`:

| Instrument or span | Tags |
| --- | --- |
| Span `tasselli.search` | `tasselli.search.providers` (allowed and enabled count), `tasselli.search.filters` (count), `tasselli.search.result_count`, `tasselli.search.incomplete` (count); `error.type` on failure |
| Span `tasselli.search.provider`, a child | `tasselli.search.provider` (catalog id), `tasselli.search.provider.outcome` (`success`, `timeout`, `failed`, `cancelled`) |
| `tasselli.search.requests` | `tasselli.search.outcome` (`success`, `refused`, `failed`, `cancelled`), `error.type` |
| `tasselli.search.duration` (s) | the same |
| `tasselli.search.provider.calls` and `.provider.duration` (s) | `tasselli.search.provider`, `tasselli.search.provider.outcome` |
| `tasselli.search.provider.abandoned` | `tasselli.search.provider` |
| `tasselli.search.provider.skipped` | `tasselli.search.provider`, `tasselli.search.skip.reason` (`bulkhead`, `breaker`, `initializer`) |
| `tasselli.search.invalid_hits` | `tasselli.search.provider` |
| `tasselli.search.interpreter.failures` and `.interpreter.slow` | `tasselli.search.interpreter` (catalog id) |
| `tasselli.search.options.rejected` | none |

**Meter `Tasselli.Usage`**, also listed: `tasselli.usage.events` (tag
`tasselli.usage.result`: `counted`, `coalesced`, `ignored`),
`tasselli.usage.reads` (tags `tasselli.usage.read`: `frequent` or `recent`,
and `tasselli.usage.outcome`: `success`, `resolver_failed`, `opted_out`,
`impersonated`), `tasselli.usage.evictions`, `tasselli.usage.expiries`,
`tasselli.usage.refusals` (tag `tasselli.usage.reason`: `invalid`,
`forbidden`, `impersonated`, `unavailable`; each refusal counted once, by
the route or the service that raised it) and
`tasselli.usage.sweep_failures`. Usage has no spans.

The new span tag keys are added to the allowlist in `FlowSpans.cs`. Provider
and interpreter ids come from the startup catalog, so they form a closed set
of at most 48 values, as MCP tool names do. The query text, the residual,
the interpreter output, result titles and ids, usage item ids, subjects and
scopes never reach a span name, tag, event, status description, log line or
metric. A tax code that an interpreter extracted is as personal as the text
it came from. `[LoggerMessage]` warnings name the part, the catalog id and
the exception type only. The guide warns that ASP.NET Core's `HttpLogging`
with request bodies enabled would log the query, and asks hosts to exclude
the search prefix.

### Kit side

Targets a Kit minor after the Tasselli release that ships phases (a) and
(b), and after the Kit minor that ships presence.

- **BFF.** `@tasselli/sveltekit-bff/search` exports
  `searchRoutes(upstream = '/search')`, `usageRoutes(upstream = '/usage')`
  and `createSearch(bff, options)` with the handlers `search`, `events`,
  `frequent`, `recent`, `forget` and `settings`, as `presenceRoutes` and
  `createPresence` do in `packages/tasselli-sveltekit-bff/src/presence.ts`.
  Each handler opens the browser's context and checks the input before any
  upstream call (400 `Bff.InvalidInput`): query length, kinds, the id
  grammar and batch size. It calls the backend with the sealed session and
  rebuilds the answer from checked fields, dropping any result whose link is
  not a relative path. `Search.*` and `Usage.*` codes pass through. Answers
  are `private, no-store`, and the BFF never logs a body.
- **Cancellation reaches the host.** Today the transport aborts an upstream
  call only on its own timeout (`AbortSignal.timeout` in
  `packages/tasselli-sveltekit-bff/src/transport.ts`), and the call's probe
  reports an aborted `probe.signal` as `timeout`. For the search route the
  fetch gets `AbortSignal.any([timeout, event.request.signal])`, while
  `probe.signal` stays the timeout signal alone, so a browser abort is never
  reported as a timeout. When the browser aborts a stale search, the BFF
  aborts the upstream fetch, and Tasselli sees `RequestAborted` and cancels
  the providers. A runtime that does not abort `request.signal` when the
  client disconnects still caps the work at `Deadline`. On Cloudflare
  Workers this may need the `enable_request_signal` compatibility flag; that
  is to be verified and written into `docs/content/runtimes.md`. The search
  route sets a `timeoutMs` a little above `Deadline`, and the events route a
  `timeoutMs` of 5 seconds (see [Batching and
  idempotency](#batching-and-idempotency)).
- **Browser client.** `@tasselli/sveltekit-presentation/search-client`
  exports `createSearchClient(client, options)`. Its `search(text)` aborts
  the previous request, debounces input by 120 ms, skips text below
  `minimumLength` and answers the checked results. It exports
  `createUsageRecorder(client, options)` with `record(kind, id)`. This is
  the Kit's first batching mechanism:
  - events go into an in-memory queue, deduplicated by (kind, id), capped at
    64 with the oldest dropped;
  - the queue flushes when it holds `maxBatch` events (default 16, at most
    32), every `flushInterval` (default 10 s) and on `visibilitychange` to
    hidden;
  - a failed flush is retried once after 2 to 10 seconds with jitter, and
    then dropped;
  - on `pagehide` the rest is sent with `client.keepalive('/usage/events',
    { events })` and never retried. Fetch keepalive bodies share a 64 KiB
    budget per page with presence's leave and anything else in flight, so a
    keepalive batch is capped at 8 KiB and 32 events. What does not fit is
    lost. Usage memory is a convenience, and losing a few uses is accepted;
  - the recorder reads `settings` once and records nothing while the person
    has opted out;
  - it renders nothing.
- **Command palette.** `@tasselli/sveltekit-ui/CommandPalette.svelte`,
  built inside the existing native-`<dialog>` `Dialog.svelte`, which already
  owns inertness, Escape, the first focus and the return of focus. The Kit
  has no combobox or listbox primitive yet, so the palette follows the
  WAI-ARIA APG combobox pattern with a listbox popup:
  - the input has `role="combobox"`, `aria-expanded`, `aria-controls`,
    `aria-autocomplete="list"` and `aria-activedescendant`, and focus stays
    in the input;
  - the list has `role="listbox"`, each group is a `role="group"` labelled
    by its heading, and each item is a `role="option"` with
    `aria-selected`;
  - Up and Down move the active option and wrap. Enter activates it. Home
    and End stay with the text field;
  - Escape clears a non-empty input, and closes the dialog when the input is
    empty. `Dialog.svelte` lets the browser close on Escape through the
    native `cancel` event (`cancelled`), and vetoes it only when it is not
    `dismissible`. The palette's input handles `keydown` for Escape first:
    with text in it, it clears the text and calls `preventDefault()` and
    `stopPropagation()`, which keeps the browser from turning the key into a
    close request. `Dialog.svelte` also gains an optional `oncancel(event)`
    prop that runs before its own handling and may call `preventDefault()`,
    as a second guard. Chromium routes Escape through close watchers and
    ignores a `preventDefault()` on `cancel` that has no user activation
    since the last one, so the guard on `keydown` is the one relied on.
    Each engine (Chromium, Firefox, WebKit) gets a test for both cases;
  - a polite live region announces the result count after results settle,
    at most once per second, and the list has `aria-busy` while loading;
  - a shortcut hint is shown on the right as `<kbd>` elements and exposed
    with `aria-keyshortcuts` on the option;
  - the footer lists the keys (move, open, close), with the text from the
    catalog;
  - with an empty input it shows "Frequently used" and "Recent" from the
    usage routes, five each, without repeating an item;
  - zero results shows an empty state, and a non-empty `incomplete` shows
    "Some results could not be loaded" without naming a provider;
  - closing the palette aborts any request in flight.

  Props: `open` (bindable), `search`, `frequent`, `recent`, `commands`
  (local items with optional shortcuts), `groupLabel(key)`, `onselect(item)`
  and `minimumLength`. Snippets: `item`, `empty`, `footer` and
  `groupHeading`. The product supplies the visual design through `--kit-*`
  tokens, props and snippets, as `docs/content/ui.md` requires, never with
  custom CSS that reaches into the component. New tokens:
  `--kit-palette-width`, `--kit-palette-max-height` and
  `--kit-color-option-active`. The component carries no strings of its own:
  new keys under `kit.palette.*` (label, placeholder, frequent, recent,
  no results, incomplete, loading, result count and the footer hints) ship
  in `messages/en.json` and `messages/it.json`.
- **Shortcuts.** `@tasselli/sveltekit-ui/shortcuts` exports
  `createShortcuts({ bindings, enabled, characterShortcuts })`:
  - the default opening binding is Ctrl+K, or Cmd+K on macOS;
  - sequences such as "G then E" have a 1-second gap limit.

  Single-character keys and sequences of printable keys without a modifier
  fall under WCAG 2.1.4 (Character Key Shortcuts):
  - they are off unless the product turns them on, and every binding can be
    remapped;
  - the product must give the person a way to turn them off. The product
    stores that switch and passes it as `characterShortcuts`. The Kit's
    accessibility preferences are not changed: their record is strict and
    versioned (`accessibilitySchemaVersion`, `exactObject` in
    `accessibility-model.ts`), so a new member there is a schema change of
    its own (see [Future possibilities](#future-possibilities));
  - no character or sequence shortcut fires while focus is in an `input`,
    `textarea`, `select` or `contenteditable` element.

  Modified shortcuts such as Ctrl+K are not character shortcuts and work
  from a text field too, which is where the person usually is. No shortcut
  of either kind fires during IME composition (`isComposing`) or while a
  modal dialog other than the palette is open.
- **Compatibility.** A host without the routes answers 404. The search
  client and the recorder then stop, and the palette shows only local
  commands.

### Test plan

- **Unit.**
  - Option bounds.
  - Validation of queries, hits, keys, filters and spans.
  - `SearchPatterns.Escape` for `\`, `%`, `_` and `[`.
  - `SearchText.Fold` for combining marks, precomposed letters and
    whitespace.
  - The frecency update against a direct evaluation of the sum, with
    `ManualClock` (`tests/Tasselli.Testing/`): ordering by rank equals
    ordering by current score at several read instants, the coalescing
    window, the score cap, negative time deltas from skew, and the rebuild
    after a half-life change.
  - Scope key collisions that length prefixes prevent.
- **Search service** with fake providers:
  - fan-out in parallel, proved by total time less than the sum;
  - a slow provider cut at its timeout and listed in `Incomplete`;
  - a throwing provider listed with its message absent from logs;
  - a provider that ignores its token abandoned, with its scope and its
    token source disposed only after it ends;
  - the bulkhead full skipping the provider and listing it in
    `incomplete`, and its slot released only when an abandoned call ends;
  - the breaker opening at `MaximumAbandonedCalls` abandoned calls, calls
    resuming after `BreakDuration` once fewer are running, and the break
    extended when as many are still running;
  - a provider scope without request state: a tenant accessor left empty
    (no initializer) failing closed and returning no row, and an
    initializer that throws making only that provider incomplete;
  - the deadline cutting every provider;
  - caller cancellation ending the search with nothing logged;
  - a forbidden provider never constructed, never called and never named,
    in the answer, the logs or the metrics;
  - a permission check that throws or times out answering 503 with no
    provider called;
  - a permission id missing from the catalog, a duplicate id, an unknown
    weight key and an unknown `ProviderTimeouts` key failing the start;
  - caller aborts never opening the breaker, and the breaker skipping with
    reason `breaker` when `MaximumAbandonedCalls` equals
    `MaximumConcurrentCalls` and every slot is held by an abandoned call;
  - each permission id checked once per request;
  - availability: a provider it leaves out never constructed, called or
    named, exactly like a forbidden one; one call per request with only the
    allowed ids; an extra id it returns ignored; a throw or a timeout
    answering 503 with no provider called; a provider turned off and on
    between two requests; no availability registered meaning every allowed
    provider runs; an empty set answering an empty 200 with no provider
    constructed;
  - live options: a reload of `Weights`, `ProviderTimeouts`, `Deadline` and
    `MaximumResults` applied from the next request, one request that spans
    a reload using one snapshot, an invalid reload keeping the last valid
    snapshot and counting `options.rejected`, an unknown provider key
    ignored after start, and the bulkhead and breaker sizes unchanged by a
    reload;
  - a bad reload logged and counted once, not once per request, with
    requests still served from the last valid snapshot;
  - one snapshot used by the route and the service when a reload lands
    between them;
  - availability returning null answering 503; with no allowed provider,
    availability not called and an empty 200; an availability that ignores
    its token answering 503 at `AuthorizationTimeout` without waiting for
    it; availability not called when a permission check fails;
  - a disabled provider's id, set to a canary value, absent from logs, span
    tags, the `providers` count and the error body;
  - a reload lowering `Deadline` below a descriptor `Timeout` capping that
    provider's timeout, and the precedence `ProviderTimeouts`, then the
    descriptor, then `ProviderTimeout`;
  - a reload changing only the bulkhead and breaker members logging the
    restart warning, with providers first called after it using the start
    sizes.
- **Ranking.** Weights, ties by weight and then registration order,
  deduplication of one (type, id) from two providers that both declare the
  type, keeping one provider's fields whole, a hit of an undeclared type
  dropped, the per-provider cap with `Limit + 1` setting `Truncated`, and
  dropped invalid hits (score 1.7, `javascript:` and `//host` links, a title
  with U+202E).
- **Interpreters.** Overlapping filters both kept, order and ties, the
  per-interpreter and total caps, out-of-range spans dropped, `Residual`, a
  throwing interpreter skipped and a slow one logged. A sample amount
  interpreter in the test project reads amounts in English and Italian, to
  prove that the request culture reaches interpreters.
- **Usage service** over the memory store:
  - record, coalesce and count, with impersonation writing nothing and
    reading empty;
  - opt-out deleting every scope's rows and blocking writes, and opting in
    again starting empty;
  - the resolver throwing, timing out or returning a key not asked for,
    each answering an empty list with `Incomplete`;
  - hidden items crowding the candidates: further steps filling `limit`,
    stopping after three;
  - `Forget` deleting only requested keys, and omitted keys kept;
  - `RemoveItemAsync` removing an item from every subject under every
    company and app scope of its tenant, and leaving the same id in another
    tenant;
  - a settings change in impersonation answering 409
    `Impersonation.ActorRefused`;
  - `UsageCallers.From` setting `Impersonated` for an impersonation
    session;

  - the cap evicting the lowest rank;
  - the sweep deleting at `Retention`;
  - a replayed batch within the window changing no score.
- **EF store on SQLite, PostgreSQL 16 and live SQL Server 2022**, as the
  persistence rules require:
  - every store operation;
  - concurrent writes of one key from two store instances (one row, at most
    one lost count);
  - concurrent inserts at the cap;
  - two concurrent sweeps;
  - a rank rebuild;
  - tenant removal;
  - DDL checked without filtered indexes and the `IN` parameter count
    against SQL Server's limit;
  - a failing database answering `Usage.Unavailable`.

  A row is added to the persistence rules table.
- **Erasure.**
  - Rows deleted by account key at the `Product` stage, even when
    `StopProductsAfterFailure` stopped participants.
  - `RerunAfter` on the first run, a row written after the run deleted by
    the rerun, and no `RerunAfter` on a rerun after the delay.
  - `Probe` writing nothing and reporting zeros with the same shape, the
    same `RerunAfter` and the same final status as a real run, and a legacy
    scope looking up the old key and reporting the same `RerunAfter`.
  - The registration refused without the store or over another context.
- **HTTP.**
  - Golden route shapes, `no-store`, CSRF, every body cap (the search cap
    derived from `MaximumQueryLength`), the API key principal, the envelope
    and trace id.
  - 503 through both error paths with no `Retry-After` header.
  - A blank policy name throwing, and the missing-port exceptions of both
    `Map` methods.
  - The query never in the request URL.
- **Telemetry.**
  - A canary query, a canary tax code and canary titles never appearing in
    any span, tag, log line or metric (test sink and `FlowSpans`).
  - The new tag keys added to the `FlowSpans` allowlist.
  - Provider ids limited to the catalog.
- **Kit.**
  - BFF input checks before upstream, link rechecks, abort propagation to
    the upstream fetch with the probe still reporting only real timeouts,
    the events route timeout, and pass-through of codes.
  - Recorder batching: size, interval, hidden, `pagehide` through
    `keepalive` with the 8 KiB cap, one retry, the opt-out, and the queue
    cap.
  - Palette keyboard and ARIA tests against the APG pattern, an axe pass, a
    live region at most once a second, and abort on close.
  - Escape clearing a non-empty input without closing, and closing on an
    empty input, in Chromium, Firefox and WebKit.
  - Character and sequence shortcuts never firing in inputs or
    contenteditable, Ctrl+K working from an input, nothing firing during IME
    composition, sequences off by default, remapped bindings, and both
    catalogs complete.
  - Contract tests against a real host.

### Delivery plan

One RFC and one tracking issue, with three phases. Each phase ships on its
own, one commit per slice:

1. **(a) Search core with interpreters**, in a Tasselli minor:
   - contracts, `IWorkScopeSource`, `SearchPatterns` and `SearchText`, with
     unit tests;
   - the service, fan-out, interpreters, ranking, start check and meter,
     tested with fake providers;
   - `SearchUnavailableError`;
   - `Tasselli.Search.AspNetCore` with `MapTasselliSearch`, with HTTP tests;
   - the guide `docs/content/search.md` with its Italian copy, API reference
     entries and a changelog entry naming this RFC.
2. **(b) Usage memory**, in the same or the next Tasselli minor:
   - contracts, the service, the memory store, the sweep and the meter;
   - the EF store with provider tests and a persistence rules row;
   - `UsageUnavailableError`;
   - the erasure store at the `Product` stage, with `RerunAfter`;
   - `MapTasselliUsage`;
   - the guide section, and an erasure guide entry.
3. **(c) The Kit**, in a Kit minor after the Tasselli release of (a) and
   (b):
   - the transport's abort change;
   - the BFF module;
   - the search client and the usage recorder;
   - the shortcuts module, the command palette and the catalog keys;
   - contract tests and guides.

### PostgreSQL trigram search in the guide

Tasselli ships no provider-specific search package. The guide
`docs/content/search.md` has a PostgreSQL section with the code a product
copies into its own provider. A product on PostgreSQL already references
`Npgsql.EntityFrameworkCore.PostgreSQL`; in Npgsql's EF provider 10, the
trigram translations (`EF.Functions.TrigramsWordSimilarity`,
`TrigramsAreWordSimilar` and the rest of
`NpgsqlTrigramsDbFunctionsExtensions`) and `EF.Functions.Unaccent` are part
of the main package, with no plugin package and no `UseTrigrams()` call.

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

The ordering and the limit run on an anonymous type, which EF translates;
the `SearchHit` constructor runs in memory afterwards, on at most
`query.Limit` rows. The guide section states:

- **Accent folding goes in a column, not an index expression.**
  `unaccent()` is `STABLE`, not `IMMUTABLE`, so PostgreSQL refuses it in an
  index expression. The supported path is a folded column that the product
  fills on save with `SearchText.Fold`, indexed with `gin_trgm_ops`, and
  queried with the folded text. A product that prefers `unaccent()` on
  small tables can call `EF.Functions.Unaccent` in a query without an
  index. An index over `unaccent()` needs an immutable wrapper function in
  the product's own migration. `SearchText.Fold` and the `unaccent`
  dictionary differ on a few letters (such as German sharp s and the `ae`
  ligature), and the guide lists them.
- **Index use and thresholds.** A `similarity(...) > x` filter cannot use
  the index, but the `%` and `<%` operators can. `TrigramsAreWordSimilar`
  translates to `<%`, which matches a short query inside a longer value. Its
  cut-off is the `pg_trgm.word_similarity_threshold` setting (0.6 by
  default); a product that wants another threshold sets it for its database
  or role in its own migration (`ALTER DATABASE ... SET`).
- **Score.** `word_similarity`, which is 0 to 1, is the hit score. That
  fits the normalization rule without rescaling.

Because the code is the product's, it lives outside `src/`, so TAS0002 and
the Tasselli persistence rules do not apply to it, and Tasselli takes no
dependency on Npgsql. The guide sample is not compiled or tested by
Tasselli.

## Implementation notes

The implementation follows the RFC. These are the places where it differs or
adds to it, written when the Tasselli side landed; the sections above are
updated to match. The status stays Accepted until the Kit part ships.

- **Item key.** `usage_entries` is keyed on `ItemKey`, the lowercase hex
  SHA-256 of the item id, instead of the id, and `ItemId` stays as payload.
  Keying on the id would make case count on PostgreSQL and not on SQL Server's
  default collation; a collation in the mapping would break "any provider" in
  the persistence rules, and `src/` has no `UseCollation` precedent.
- **Column names** are the property names (`SubjectKey`, `LastUsedUtcTicks`),
  as in the other Tasselli mappings, not snake_case.
- **Deadline.** The search service takes the route's start timestamp instead
  of the remaining authorization time, so `Deadline` counts from the start of
  the request.
- **Settings read.** `GET {usage}/settings` in an impersonation session
  answers 409 `Impersonation.ActorRefused`, like the change.
- **Refusals.** `tasselli.usage.refusals` gains the reason `forbidden`, and
  each refusal is counted once.
- **Cap and tenant removal.** The trim deletes only rows that still have the
  cap of rows above them, so concurrent trims never go below the cap.
  `RemoveTenantAsync` walks subject keys with a cursor.
- **Memory store.** It has no erasure participant: `AddTasselliUsageErasure`
  needs the EF store, and the guide keeps the memory store for development and
  tests.
- **Resolver answers.** A resolution whose `Forget` list is null fails closed,
  as a null answer does.

## Security considerations

| Threat | Effect if unhandled | Control in this design |
| --- | --- | --- |
| Cross-tenant search or usage | A caller searches or reads memory of another tenant, company or app | The scope comes from `IWorkScopeSource` on the server, never from the request. Providers receive it in `SearchQuery.Scope`. Usage rows are keyed by the scope key, so another scope's rows never match. |
| Leaking that a provider exists | A person learns that a module they may not use is installed, or its id | A forbidden provider is never constructed or called, and its id appears nowhere: not in `incomplete`, an error, a header, a count or the time taken. `incomplete` lists only allowed and enabled providers. A failed permission check answers 503 for the whole search, so "failed" and "forbidden" are never distinguishable per provider. |
| Availability leaking a connector | A person learns that a connector exists but is off in this scope, or a failed availability call drops it silently and the person reads that as "no results" | A provider that is off is treated as forbidden: never called and never named. A failed or slow availability call answers 503 for the whole search, as a failed permission check does. Availability runs only on the allowed ids, so it cannot turn on a provider the person may not use. Turning a provider off takes effect from the next request: searches already past availability, and abandoned calls, still run to their end, so a host that needs a hard stop for compliance also stops the connector at its source. |
| Enumeration through counts | Result counts reveal rows the person cannot see | Row-level filtering is the provider's job, inside its database query. The answer has no per-provider counts and no total, only `truncated`. The guide requires filtering in the query, not after it. |
| Enumeration through timing | Response time reveals hidden rows or forbidden modules | Forbidden providers are not called, so timing reflects only the caller's own permissions, which the caller already knows. Each provider is capped by its timeout and the request by `Deadline`. A provider that fetches hidden rows and drops them later can still leak through its own latency; the guide calls this out, and it is the provider's to fix. |
| Query in logs | A tax code or a name typed into search reaches access logs, traces or log storage | The query is in a POST body, never in a URL. It never reaches spans, tags, logs or metrics, and neither does the interpreter output. Records have redacted `ToString`. Provider exceptions are logged by type only. The guide asks hosts to exclude the prefix from body logging. Tested with canary values. |
| Interpreter output as personal data | Extracted tax codes or amounts leak through filters | Filters exist only in memory for one request. They are never echoed on the wire, never logged and never stored. |
| Cache poisoning across scopes | A cached answer for one scope or person is served to another | Tasselli caches no search or usage answer. Routes answer `no-store` and the BFF `private, no-store`. A provider that caches must key by scope and actor, which the guide requires. The Kit keeps results only in memory for the open palette. |
| A 429 revealing activity | One person's typing exhausts a shared bucket, and the 429 tells a colleague someone is active | The rate limit policy is required and must be partitioned per session or subject, as for presence. |
| Load amplification | One keystroke becomes up to 32 provider queries | Required rate limit (3 to 5 per second recommended), `MinimumQueryLength`, the Kit's debounce, cancellation from the browser to the providers, `Deadline`, per-provider timeouts and caps, and bounded query and body sizes. |
| Abandoned provider calls pile up | Providers that ignore cancellation keep running after their requests answered, until the database or the pool is exhausted | A per-provider bulkhead counts abandoned calls and frees a slot only when a call ends; a breaker skips a provider with too many of them, and extends the break while they keep running; the guide requires a database command timeout in every provider. Skipped providers are listed in `incomplete`, never hidden. |
| Provider runs without tenant state | A provider scope lacks the request's tenant accessor, and a tenant filter that reads an empty accessor returns every tenant's rows | `ISearchProviderScopeInitializer` sets the state from the trusted scope in each provider scope; the guide requires accessors to fail closed when empty and forbids `HttpContext.RequestServices` in providers; a test proves an empty accessor returns nothing. |
| Natural keys as ids | A tax code or document number used as an id reaches links, the browser and every person's usage memory | The guide requires surrogate ids for hits and usage; `RemoveItemAsync(tenant, kind, id)` purges an erased record's id from every subject's memory in every scope of its tenant. |
| Malicious or buggy provider output | A result links to another origin or a `javascript:` URL, or injects markup | Links must be relative paths, checked in Tasselli and again in the BFF. Titles are plain text and rendered as text. Invalid hits are dropped and counted. |
| Regular expression denial of service | A crafted query makes an interpreter spin | Interpreters are host code. The guide requires `NonBacktracking` or a match timeout. Slow calls are logged by interpreter id. The query length is bounded. |
| Usage write for a record the person cannot see | Memory stores an id the person has no right to | It is stored, and never shown: every read goes through the resolver, and a refused id is dropped. A write cannot reveal anything, because it answers 204 whatever the id. Pollution affects only the person's own memory, capped per scope. |
| Lost right keeps showing a record | A removed member keeps seeing a record title in "Recent" | Titles are never stored. The resolver decides on every read, with the current rights. |
| Resolver fails | Items shown without a decision | Fail closed: an empty list with `incomplete`, bounded by `ResolverTimeout`. |
| Activity profiling | Usage memory becomes a timeline of who opened what and when | One aggregate row per item, no events, no titles. Only the last use and a decayed score are kept, and rows expire after 90 days without use. Reads are self only; there is no admin read, and impersonation reads are empty. Nothing exports it. Usage is not audited. |
| Opt-out that only hides | Data kept after the person asked not to be remembered | Opting out deletes every row of the subject in every scope at once, keeps a flag so later writes are dropped, and is honored by the recorder. A write racing the opt-out can commit after the delete; the sweep deletes rows of opted-out subjects, and opting in again deletes every row before removing the flag, so such a row is never shown. |
| Erasure misses usage data | Rows survive the person's erasure | A Tasselli erasure store over the account key at the `Product` stage. Writes in flight until the `Erased` session end, which is published after the run, are removed by the rerun that the store requests with `RerunAfter`. `Probe` writes nothing and reports zeros. |
| Tenant removal misses usage data | Rows of a deleted tenant remain | `IUsageStore.RemoveTenantAsync`, which the host calls. Framework tenant erasure is deferred and stated as a gap. |
| Impersonation | Staff shape or read the person's memory | Impersonation sessions write nothing, read empty lists and get 409 `Impersonation.ActorRefused` on a settings read or change. Product code builds callers with `UsageCallers.From`, which sets the flag. Search in impersonation runs with the permissions the product's binder grants to that session. |
| Cross-site writes | A page of another origin records usage or changes the setting | Writes are POST under the session's CSRF check. The Kit adds its own origin checks. |
| Keyboard shortcuts | Speech-input users trigger actions by accident (WCAG 2.1.4) | Character and sequence shortcuts are off by default, can be remapped, can be turned off by the person, and never fire in text inputs or during composition. |

An unauthenticated caller learns nothing: every route needs a Tasselli
session. Refusals are counted. Search and usage write no audit rows: a search
or a usage event per keystroke or page view would swamp the audit trail and
record nothing a security review needs.

## Drawbacks

- Three features in one RFC make it long. Phasing keeps each release small,
  but reviewers face more surface at once.
- A new shared port, `IWorkScopeSource`, next to presence's own scope port.
  Products that use both implement two interfaces, usually over one class.
- Two new tables, a migration per host, and an hourly sweep on every
  instance.
- Up to 32 provider queries per search. The product's database load is
  bounded by the rate limit, not removed.
- The resolver runs on every usage read and must be cheap and batched.
- Permission checks are not cached across requests, so each search runs one
  check per distinct permission id. That is intended, but it costs.
- Interpreters cannot be interrupted. A bad regex in product code can still
  stall a request thread, and Tasselli only logs it.
- Each provider runs in a scope of its own, so a product must set its
  request state through an initializer and keep its tenant accessors fail
  closed.
- A subject erasure owes a rerun after `ErasureRerunAfter`, which a host
  must schedule.
- The Kit's first batching mechanism, a new shortcut module and the first
  combobox are all new browser code to maintain and test across engines.

## Rationale and alternatives

- **A search index service** (a separate engine fed by events). It gives
  better relevance and one query, but it needs its own infrastructure, a
  sync pipeline and a second copy of every row's permissions. Fan-out over
  the product's own databases fits products that already have the data and
  the row rules in place. An index can be one provider later.
- **Authorizing results instead of providers.** Calling every provider and
  filtering results afterwards costs queries the person cannot use and leaks
  through timing and counts. Checking the declared permissions first means a
  forbidden module is never touched.
- **Reporting forbidden providers as excluded.** That would tell the page
  why results are missing, but naming a provider reveals that it exists.
- **A partial answer when a permission check fails.** Dropping the providers
  whose check failed would make "check failed" look like "forbidden" to the
  person, and differ from it in timing. A 503 is honest and closed.
- **Rescaling scores per answer.** Simple, but it hides the difference
  between an exact match and the least bad fuzzy match.
- **First-claim-wins interpreters.** Deterministic, but it loses readings
  ("142" as a number and as an amount), and the result depends on
  registration order.
- **Asynchronous interpreters with I/O.** These would allow lookups
  ("is this a known customer code?"), but every keystroke would pay for
  them. Lookups belong in providers, which already run in parallel with
  timeouts.
- **A usage event log with a periodic aggregation.** It keeps exact history,
  which is exactly the activity timeline that privacy rules argue against,
  and it grows without bound between aggregations.
- **Decay computed at read time in SQL.** Portable `POWER` or `EXP` support
  differs across SQLite, PostgreSQL and SQL Server, and a computed sort
  cannot use an index. The rank column makes the sort a column sort.
- **Storing titles with usage rows.** This saves the resolver call, but
  titles are personal or confidential data that outlive rights and need
  their own erasure. Fail-closed resolution is the price of storing none.
- **Authorizing usage writes.** This would keep stored ids clean, but adds a
  product call per batch on the hottest path. The read must check again
  anyway.
- **A batch id table for idempotency.** Exact, but it stores ids per event,
  which is an event log in disguise. The coalescing window gives the same
  effect for retries within it.
- **One scope port per feature.** Independent, but the two ports could
  disagree, and an item recorded in one scope would be read in another.
- **A new erasure stage with a second pass after the identity stage.** It
  would change a public enum and `SubjectEraser`, and it would still miss
  writes made before the `Erased` session end, which is published after the
  whole run. A rerun after a delay, as the detection stage asks, covers
  that window with no change to the eraser.
- **Running providers in the request scope.** No initializer would be
  needed, but parallel providers would share one `DbContext`, which EF Core
  forbids. Running them one by one would lose the point of the fan-out.
- **Registering providers at runtime.** A registry with `Register` and
  `Unregister` would let a connector appear without a restart. It would move
  the start checks into each registration, open the set of provider ids that
  metrics carry, need a policy for calls in flight on a removed provider and
  differ between nodes unless the registry is shared. Tasselli has no
  runtime plugin model today. Availability and live options cover turning a
  registered connector on or off and changing how it runs, which keeps the
  catalog closed.
- **pg_trgm in the core.** It would make every host carry Npgsql, and the
  persistence rules keep the core provider-free.
- **A `Tasselli.Search.PostgreSql` helper package.** Model and query helpers
  over Npgsql would save each product a few lines. It would be the first
  package under `src/` with a provider-specific production dependency and
  would tie hosts to the Npgsql major that Tasselli pins. The guide example
  gives products the same queries as their own code.
- **A custom palette per product.** Every product would rebuild focus,
  keyboard, ARIA and cancellation and get them subtly wrong. The Kit owns
  the behavior, and the product keeps the look.

If nothing is done, each product keeps building these parts on its own,
usually without the authorization, telemetry and privacy controls above.

## Prior art

- **VS Code's command palette** and **GitHub's command palette** open with
  Ctrl+K or Ctrl+Shift+P, group results by kind, show shortcut hints on the
  right and list recent commands on an empty input. GitHub scopes results to
  the current repository or organization, much as the scope does here.
- **GitHub's keyboard shortcuts** use sequences such as "g c" and can be
  turned off in settings, which is the WCAG 2.1.4 mechanism this design
  follows.
- **Firefox's address bar frecency** combines how often and how recently a
  page was visited, weighted by the kind of visit, and ranks address bar
  suggestions by it. This design keeps the idea and replaces Firefox's
  recency buckets with one exponential decay. The decayed score is stored as
  a time-shifted logarithm, so the order does not depend on when it is
  read.
- **The WAI-ARIA APG combobox and listbox patterns** define the roles,
  states and keyboard behavior the palette follows.
- **PostgreSQL pg_trgm and unaccent** provide trigram similarity, its
  operators and index support. Their documentation explains the `STABLE`
  limit of `unaccent` and the similarity thresholds.

Sources:
[VS Code command palette](https://code.visualstudio.com/docs/getstarted/userinterface#_command-palette),
[GitHub command palette](https://docs.github.com/en/get-started/accessibility/github-command-palette),
[GitHub keyboard shortcuts](https://docs.github.com/en/get-started/accessibility/keyboard-shortcuts),
[Firefox address bar ranking](https://firefox-source-docs.mozilla.org/browser/urlbar/ranking.html),
[APG combobox](https://www.w3.org/WAI/ARIA/apg/patterns/combobox/),
[APG listbox](https://www.w3.org/WAI/ARIA/apg/patterns/listbox/),
[WCAG 2.1.4 Character Key Shortcuts](https://www.w3.org/WAI/WCAG21/Understanding/character-key-shortcuts.html),
[pg_trgm](https://www.postgresql.org/docs/current/pgtrgm.html),
[unaccent](https://www.postgresql.org/docs/current/unaccent.html),
[Npgsql EF Core translations](https://www.npgsql.org/efcore/mapping/translations.html),
[fetch keepalive](https://developer.mozilla.org/en-US/docs/Web/API/RequestInit#keepalive).

## Unresolved questions

None. The questions raised while the RFC was Proposed were settled at
acceptance:

- **Direction:** agreed in the Ideas discussion
  [#12](https://github.com/fabricatorsltd/tasselli-dotnet/discussions/12).
- **Target version:** search (a) and usage memory (b) both ship in
  0.37.0. The Kit (c) follows in the Kit minor after that release.
- **Splitting the RFC:** one RFC, because the scope port, the error
  pattern, the route package and the Kit palette tie the parts together.
  Usage memory moves to its own RFC only if review of one part stalls the
  others.

## Future possibilities

- A usage boost in search ranking: a frecency term added to the final score
  of results the person used before, with its own weight.
- Echoing the interpreted filters to the palette as chips the person can
  remove, once the wire can carry them without leaking into logs.
- Per-group limits and "show more" in a group.
- Framework tenant erasure that calls every Tasselli store, usage included.
- A personal data export, with its own decision on usage memory.
- Search for workload principals (API keys), with an actor and no session.
- Provider-specific helper packages (PostgreSQL trigram, SQL Server
  full-text), if several products end up repeating the guide example.
- A search index service as one more provider.
- A runtime provider registry, and several configured instances of one
  connector type (two external sources of the same kind) each with its own
  id, timeout and breaker, if Tasselli gains a runtime plugin model.
- Combobox and listbox primitives in the Kit, extracted from the palette
  once a second component needs them.
- A `characterShortcuts` member in the Kit's accessibility preferences, with
  a switch in `AccessibilityPanel`, as a versioned schema change.
