# Cache without weakening data guarantees

Cache is a performance layer. The database remains authoritative for balances,
quota consumption, permissions and licenses.

## Define trusted scope

CacheScope combines tenant, company and app identifiers with escaping and explicit
segment boundaries. Obtain those identifiers from authorized server context. Use
an application-specific resource key and revision when the cached representation
changes. Avoid user-controlled cross-scope lookups.

## Select the adapter

Tasselli.Caching.FusionCache implements ICacheService without requiring EF.
Tasselli.Infrastructure retains its existing facade for compatibility. New
cache-only consumers should reference the separate adapter.

The default registration is process-local. Multiple replicas require a deliberate
distributed store/backplane, serialization and invalidation strategy. Decide which
read paths may tolerate stale values and which must consult the authority directly.

### Choose what leaves the process

With a distributed cache on the FusionCache of the host, every value of `ICacheService`
goes there. Give `AddTasselliCache` a rule to send only what you name:

```csharp
HashSet<Type> shared = [typeof(MenuDto), typeof(MailTemplateContent)];
builder.Services.AddTasselliCache((key, type) => shared.Contains(type));
```

Everything else stays in the memory of the instance that loaded it, and is neither read
from nor written to the distributed cache. The rule sees the key and the type of the call:
`SetAsync<object>` asks for `object`. Prefer the type, because a key prefix is easy to get
wrong: `user:1` may be a person with a password hash and `user:search:a` a public list.
Answer the same for the same key and type each time, and use one type for one key.

For a value that stays in memory:

- a set or a remove tells the other instances to drop their copy, through the backplane if
  there is one. That message carries the key, so keep personal data out of keys;
- a set also deletes what the distributed cache still holds under that key, such as a value
  from before the rule, so that nobody reads it back. It waits for that delete, within the
  timeouts of the host;
- a load with `GetOrSetAsync` tells them nothing, because nothing changed.

Registration throws when another `ICacheService` or another rule is already there, since
the rule would not apply.

`RemoveAsync` waits for the distributed delete, within the timeouts of the host, also when
the host lets distributed operations run in the background. To empty the cache of every
instance, call `ClearAsync` on the `IFusionCache` of the host. FusionCache cannot list keys:
list those of your own memory and distributed stores.

## Do not cache ambient execution state

Keep per-request tenant context, EF contexts, credentials and rendering contexts
out of shared cache entries. Compiled Scriban templates are not automatically safe
to distribute across processes. Choose explicit DTOs and invalidate on meaningful
domain changes after their transaction commits.

Verify isolation with identical resource names under different tenant/company/app
scopes. Verify invalidation and failure behavior against the selected deployment.

## Default metadata and template caches

`AddTasselliHandlers` and `AddEndpoints` cache immutable discovery results per
explicitly approved assembly. Weak assembly keys allow collectible assemblies to
be unloaded. They do not scan all loaded assemblies, cache service instances or
cache authorization decisions. Module order is snapshotted once per service
provider composed with `AddModules`; activation changes require a new host.
EF keeps its own model cache: when the module set varies within one process, the
host must include that set in its EF model cache key.

`AddTasselliTemplates()` enables a private process-local cache of parsed
Scriban syntax: 128 entries, 30-minute lifetime, with local stampede protection.
Keys hash the exact source content, so changed content is parsed immediately.
Parse errors are not cached. Each render creates a fresh context, data object and
output writer, preserving escaping, cancellation and existing resource limits.
Neither rendered output nor recipient data is cached. Identical template source
may share syntax across tenants because no tenant state is attached to the AST.

```csharp
services.AddTasselliTemplates(options =>
{
    options.MaximumEntries = 256;
    options.Duration = TimeSpan.FromMinutes(15);
    // Set Enabled = false to disable parsed-template reuse.
});
```

The allowed bounds are 1-4096 entries and 1 second-1 day. This cache never uses the
host's shared `IFusionCache`, distributed cache or backplane; syntax trees remain
inside the renderer process. Disposal releases the private cache.
`ScribanTemplateRenderer.CacheStatistics` exposes parse/entry counts only, without
source text, cache keys or input data. These are diagnostic snapshots, not billing
or exact hit-rate metrics.

Do not add transparent caching to session validation, credential revocation,
membership/license decisions, quota consumption, balances or write admission.
Product query caches require explicit freshness and invalidation rules after
commit. The general FusionCache adapter remains opt-in for those read models;
it does not guarantee distributed single execution or transaction consistency.

Continue with [the executable example](/tasselli-dotnet/0.41.0/en/getting-started) or
[FusionCache adapter API](/tasselli-dotnet/0.41.0/en/api.tasselli.caching.fusioncache).

## Related integration guides

For variable EF models, see [persistence composition](/tasselli-dotnet/0.41.0/en/module-persistence). For already localized values, include the [effective presentation](/tasselli-dotnet/0.41.0/en/presentation-localization) in cache variation.
