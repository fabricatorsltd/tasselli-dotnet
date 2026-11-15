# Cache without weakening data guarantees

Cache is a performance layer. The database remains authoritative for balances,
quota consumption, permissions and licenses.

## Define trusted scope

CacheScope combines tenant, company and app identifiers with escaping and explicit
segment boundaries. Obtain those identifiers from authorized server context. Use
an application-specific resource key and revision when the cached representation
changes. Avoid user-controlled cross-scope lookups.

## Select the adapter

Fabricators.Caching.FusionCache implements ICacheService without requiring EF.
Fabricators.Infrastructure retains its existing facade for compatibility. New
cache-only consumers should reference the separate adapter.

The default registration is process-local. Multiple replicas require a deliberate
distributed store/backplane, serialization and invalidation strategy. Decide which
read paths may tolerate stale values and which must consult the authority directly.

## Do not cache ambient execution state

Keep per-request tenant context, EF contexts, credentials and rendering contexts
out of shared cache entries. Compiled Scriban templates are not automatically safe
to distribute across processes. Choose explicit DTOs and invalidate on meaningful
domain changes after their transaction commits.

Verify isolation with identical resource names under different tenant/company/app
scopes. Verify invalidation and failure behavior against the selected deployment.

Continue with [the executable example](doc:getting-started) or
[FusionCache adapter API](doc:api.fabricators.caching.fusioncache).
