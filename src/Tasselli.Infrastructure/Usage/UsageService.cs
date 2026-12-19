using System.Collections.Immutable;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Notifications;
using Tasselli.Application.Scoping;
using Tasselli.Application.Search;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Application.Usage;

namespace Tasselli.Infrastructure.Usage;

// Writes, reads and settings of one caller over the registered store. Every
// store call carries the subject key and the scope key of the caller, so no
// call reaches another person's or another scope's rows. Titles and links
// never reach the store: every read goes through the resolver.
internal sealed class UsageService(
    IUsageStore store,
    IUsageItemResolver resolver,
    IOptions<UsageOptions> options,
    TimeProvider clock,
    ILogger<UsageService> logger
) : IUsageMemory
{
    private const int MaximumReadSteps = 3;

    public async Task RecordAsync(
        UsageCaller caller,
        WorkScope scope,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    )
    {
        Require(caller, scope);
        UsageOptions settings = options.Value;
        UsageKey[] batch = Batch(keys, settings);
        if (batch.Length == 0)
        {
            return;
        }
        if (caller.Impersonated)
        {
            UsageTelemetry.Event("ignored", batch.Length);
            return;
        }
        string subject = UsageKeys.SubjectKey(caller.Subject);
        string scopeKey = UsageKeys.ScopeKey(scope);
        string tenantKey = UsageKeys.TenantKey(scope.Tenant);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(settings.WriteTimeout);
        try
        {
            await WriteAsync(
                    subject,
                    scopeKey,
                    tenantKey,
                    batch,
                    settings,
                    limit.Token
                )
                .WaitAsync(settings.WriteTimeout, clock, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            throw Unavailable("store", error);
        }
    }

    public Task<UsageList> ReadFrequentAsync(
        UsageCaller caller,
        WorkScope scope,
        UsageKind? kind,
        int limit,
        CancellationToken cancellationToken = default
    ) =>
        ReadAsync(
            caller,
            scope,
            kind,
            limit,
            UsageOrder.Rank,
            "frequent",
            cancellationToken
        );

    public Task<UsageList> ReadRecentAsync(
        UsageCaller caller,
        WorkScope scope,
        UsageKind? kind,
        int limit,
        CancellationToken cancellationToken = default
    ) =>
        ReadAsync(
            caller,
            scope,
            kind,
            limit,
            UsageOrder.LastUsed,
            "recent",
            cancellationToken
        );

    public async Task ForgetAsync(
        UsageCaller caller,
        WorkScope scope,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    )
    {
        Require(caller, scope);
        UsageKey[] batch = Batch(keys, options.Value);
        if (batch.Length == 0 || caller.Impersonated)
        {
            return;
        }
        string subject = UsageKeys.SubjectKey(caller.Subject);
        string scopeKey = UsageKeys.ScopeKey(scope);
        await StoreAsync(
                () =>
                    store.RemoveAsync(
                        subject,
                        scopeKey,
                        batch,
                        cancellationToken
                    ),
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    public async Task ForgetScopeAsync(
        UsageCaller caller,
        WorkScope scope,
        CancellationToken cancellationToken = default
    )
    {
        Require(caller, scope);
        if (caller.Impersonated)
        {
            return;
        }
        string subject = UsageKeys.SubjectKey(caller.Subject);
        string scopeKey = UsageKeys.ScopeKey(scope);
        await StoreAsync(
                () =>
                    store.RemoveScopeAsync(
                        subject,
                        scopeKey,
                        cancellationToken
                    ),
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    public async Task<bool> IsEnabledAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken = default
    )
    {
        if (!NotificationKeys.IsSubject(subject))
        {
            throw new ArgumentException("Invalid subject.", nameof(subject));
        }
        string key = UsageKeys.SubjectKey(subject);
        return !await StoreAsync(
                () => store.GetOptOutAsync(key, cancellationToken),
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    public async Task SetEnabledAsync(
        UsageCaller caller,
        bool enabled,
        CancellationToken cancellationToken = default
    )
    {
        if (!UsageKeys.IsCaller(caller))
        {
            throw new ArgumentException(
                "Invalid usage caller.",
                nameof(caller)
            );
        }
        if (caller.Impersonated)
        {
            throw Refuse(UsageErrors.ImpersonationRefused, "impersonated");
        }
        string subject = UsageKeys.SubjectKey(caller.Subject);
        DateTimeOffset now = clock.GetUtcNow();
        if (enabled)
        {
            // The rows go first, so memory starts empty and a write that
            // slipped in after an opt-out is never shown.
            await StoreAsync(
                    async () =>
                    {
                        await store
                            .RemoveSubjectAsync(subject, cancellationToken)
                            .ConfigureAwait(false);
                        await store
                            .SetOptOutAsync(
                                subject,
                                false,
                                now,
                                cancellationToken
                            )
                            .ConfigureAwait(false);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
            return;
        }
        // "Do not remember" also means "forget what you remembered": the
        // flag first, so no later write is kept, then every row.
        await StoreAsync(
                async () =>
                {
                    await store
                        .SetOptOutAsync(subject, true, now, cancellationToken)
                        .ConfigureAwait(false);
                    await store
                        .RemoveSubjectAsync(subject, cancellationToken)
                        .ConfigureAwait(false);
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private async Task WriteAsync(
        string subject,
        string scopeKey,
        string tenantKey,
        UsageKey[] batch,
        UsageOptions settings,
        CancellationToken cancellationToken
    )
    {
        if (
            await store
                .GetOptOutAsync(subject, cancellationToken)
                .ConfigureAwait(false)
        )
        {
            UsageTelemetry.Event("ignored", batch.Length);
            return;
        }
        IReadOnlyList<UsageRow> rows = await store
            .ReadAsync(subject, scopeKey, batch, cancellationToken)
            .ConfigureAwait(false);
        long now = clock.GetUtcNow().UtcTicks;
        bool inserted = false;
        foreach (UsageKey key in batch)
        {
            UsageRow? existing = rows.FirstOrDefault(row =>
                row.Kind == key.Kind
                && string.Equals(row.ItemId, key.Id, StringComparison.Ordinal)
            );
            if (existing is null)
            {
                UsageCount first = UsageFrecency.Count(
                    null,
                    now,
                    settings.KindWeights[key.Kind],
                    settings.HalfLife,
                    settings.MaximumScore
                );
                bool added = await store
                    .InsertAsync(
                        subject,
                        scopeKey,
                        tenantKey,
                        new UsageRow(
                            key.Kind,
                            key.Id,
                            first.Score,
                            first.Rank,
                            first.RankHalfLifeSeconds,
                            now,
                            now
                        ),
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                inserted |= added;
                UsageTelemetry.Event(added ? "counted" : "coalesced");
                continue;
            }
            if (!UsageFrecency.Counts(existing, now, settings.CoalesceWindow))
            {
                await store
                    .UpdateAsync(
                        subject,
                        scopeKey,
                        key,
                        existing.CountedUtcTicks,
                        null,
                        now,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                UsageTelemetry.Event("coalesced");
                continue;
            }
            // A conditional update: if it matches no row a concurrent write
            // won, and this use is dropped, which loses at most one count.
            bool counted = await store
                .UpdateAsync(
                    subject,
                    scopeKey,
                    key,
                    existing.CountedUtcTicks,
                    UsageFrecency.Count(
                        existing,
                        now,
                        settings.KindWeights[key.Kind],
                        settings.HalfLife,
                        settings.MaximumScore
                    ),
                    now,
                    cancellationToken
                )
                .ConfigureAwait(false);
            UsageTelemetry.Event(counted ? "counted" : "coalesced");
        }
        if (inserted)
        {
            int evicted = await store
                .TrimAsync(
                    subject,
                    scopeKey,
                    settings.MaximumEntriesPerScope,
                    cancellationToken
                )
                .ConfigureAwait(false);
            UsageTelemetry.Evictions.Add(evicted);
        }
    }

    private async Task<UsageList> ReadAsync(
        UsageCaller caller,
        WorkScope scope,
        UsageKind? kind,
        int limit,
        UsageOrder order,
        string read,
        CancellationToken cancellationToken
    )
    {
        Require(caller, scope);
        UsageOptions settings = options.Value;
        if (
            limit < 1
            || limit > settings.MaximumReadLimit
            || kind is { } only && !Enum.IsDefined(only)
        )
        {
            throw Refuse(UsageErrors.InvalidInput, "invalid");
        }
        if (caller.Impersonated)
        {
            UsageTelemetry.Read(read, "impersonated");
            return new UsageList([], false, false);
        }
        string subject = UsageKeys.SubjectKey(caller.Subject);
        string scopeKey = UsageKeys.ScopeKey(scope);
        if (
            await StoreAsync(
                    () => store.GetOptOutAsync(subject, cancellationToken),
                    cancellationToken
                )
                .ConfigureAwait(false)
        )
        {
            UsageTelemetry.Read(read, "opted_out");
            return new UsageList([], true, false);
        }
        long started = clock.GetTimestamp();
        using var resolving = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        resolving.CancelAfter(settings.ResolverTimeout);
        ImmutableArray<UsageItem>.Builder items =
            ImmutableArray.CreateBuilder<UsageItem>();
        int take = 2 * limit;
        int forgotten = 0;
        for (
            int step = 0;
            step < MaximumReadSteps && items.Count < limit;
            step++
        )
        {
            // Rows forgotten in an earlier step shift the later ones up.
            int skip = Math.Max(0, step * take - forgotten);
            IReadOnlyList<UsageRow> candidates = await StoreAsync(
                    () =>
                        store.ListAsync(
                            subject,
                            scopeKey,
                            kind,
                            order,
                            skip,
                            take,
                            cancellationToken
                        ),
                    cancellationToken
                )
                .ConfigureAwait(false);
            if (candidates.Count == 0)
            {
                break;
            }
            UsageKey[] asked =
            [
                .. candidates.Select(row => new UsageKey(row.Kind, row.ItemId)),
            ];
            UsageResolution? resolution = await ResolveAsync(
                    caller,
                    scope,
                    asked,
                    settings.ResolverTimeout - clock.GetElapsedTime(started),
                    resolving.Token,
                    cancellationToken
                )
                .ConfigureAwait(false);
            if (resolution is null)
            {
                UsageTelemetry.Read(read, "resolver_failed");
                return new UsageList([], false, true);
            }
            HashSet<UsageKey> requested = [.. asked];
            Dictionary<UsageKey, UsageItem> allowed = [];
            foreach (UsageItem item in resolution.Allowed)
            {
                if (item is null || !requested.Contains(item.Key))
                {
                    // An id nobody asked for: nothing is shown without a
                    // fresh decision.
                    UsageTelemetry.Read(read, "resolver_failed");
                    return new UsageList([], false, true);
                }
                if (Displayable(item))
                {
                    allowed.TryAdd(item.Key, item);
                }
            }
            foreach (UsageKey key in asked)
            {
                if (
                    items.Count < limit
                    && allowed.TryGetValue(key, out UsageItem? item)
                )
                {
                    items.Add(item);
                }
            }
            UsageKey[] gone =
            [
                .. resolution
                    .Forget.Where(key =>
                        requested.Contains(key) && !allowed.ContainsKey(key)
                    )
                    .Distinct(),
            ];
            if (gone.Length > 0)
            {
                await StoreAsync(
                        () =>
                            store.RemoveAsync(
                                subject,
                                scopeKey,
                                gone,
                                cancellationToken
                            ),
                        cancellationToken
                    )
                    .ConfigureAwait(false);
                forgotten += gone.Length;
            }
            if (candidates.Count < take)
            {
                break;
            }
        }
        UsageTelemetry.Read(read, "success");
        return new UsageList([.. items], false, false);
    }

    // Null when the resolver threw, timed out or answered nothing usable.
    private async Task<UsageResolution?> ResolveAsync(
        UsageCaller caller,
        WorkScope scope,
        UsageKey[] keys,
        TimeSpan left,
        CancellationToken limit,
        CancellationToken cancellationToken
    )
    {
        if (left <= TimeSpan.Zero)
        {
            UsageTelemetry.PartTimedOut(logger, "resolver");
            return null;
        }
        try
        {
            UsageResolution? resolution = await resolver
                .ResolveAsync(caller, scope, keys, limit)
                .AsTask()
                .WaitAsync(left, clock, cancellationToken)
                .ConfigureAwait(false);
            // A null list from a resolver that set it by hand fails closed,
            // like a null answer.
            return resolution?.Allowed is null || resolution.Forget is null
                ? null
                : resolution;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
            when (error is TimeoutException or OperationCanceledException)
        {
            UsageTelemetry.PartTimedOut(logger, "resolver");
            return null;
        }
        catch (Exception error)
        {
            UsageTelemetry.PartFailed(logger, "resolver", error.GetType().Name);
            return null;
        }
    }

    // The hit rules for the display data of a resolved item.
    private static bool Displayable(UsageItem item) =>
        SearchKeys.IsText(item.Title)
        && (item.Subtitle is null || SearchKeys.IsText(item.Subtitle))
        && SearchKeys.IsLink(item.Link);

    private static UsageKey[] Batch(
        IReadOnlyList<UsageKey> keys,
        UsageOptions settings
    )
    {
        if (keys is null || keys.Count > settings.MaximumEventsPerBatch)
        {
            throw Refuse(UsageErrors.InvalidInput, "invalid");
        }
        foreach (UsageKey key in keys)
        {
            if (!UsageKeys.IsKey(key))
            {
                throw Refuse(UsageErrors.InvalidInput, "invalid");
            }
        }
        return [.. keys.Distinct()];
    }

    private static void Require(UsageCaller caller, WorkScope scope)
    {
        if (!UsageKeys.IsCaller(caller))
        {
            throw new ArgumentException(
                "Invalid usage caller.",
                nameof(caller)
            );
        }
        if (!WorkScopes.IsValid(scope))
        {
            throw new ArgumentException("Invalid scope.", nameof(scope));
        }
    }

    private static UsageException Refuse(string code, string reason)
    {
        UsageTelemetry.Refused(reason);
        return new UsageException(code);
    }

    private UsageException Unavailable(string part, Exception error)
    {
        UsageTelemetry.PartFailed(logger, part, error.GetType().Name);
        return Refuse(UsageErrors.Unavailable, "unavailable");
    }

    private async Task<T> StoreAsync<T>(
        Func<Task<T>> call,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (Exception error)
            when (error is not UsageException
                && !cancellationToken.IsCancellationRequested
            )
        {
            throw Unavailable("store", error);
        }
    }

    private async Task StoreAsync(
        Func<Task> call,
        CancellationToken cancellationToken
    ) =>
        await StoreAsync(
                async () =>
                {
                    await call().ConfigureAwait(false);
                    return true;
                },
                cancellationToken
            )
            .ConfigureAwait(false);
}
