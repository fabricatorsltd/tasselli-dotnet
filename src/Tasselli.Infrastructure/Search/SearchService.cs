using System.Collections.Immutable;
using System.Diagnostics;
using System.Globalization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;
using Tasselli.Application.Search;
using Tasselli.Kernel.Security.Authorization;
using static Tasselli.Infrastructure.Search.SearchGuards;

namespace Tasselli.Infrastructure.Search;

// One search: validate, authorize the providers, interpret, fan out, merge.
// A provider the person may not use, or that availability turned off, is never
// constructed, called or named. A failed permission check or availability
// answers Search.Unavailable for the whole search, so "failed" and
// "forbidden" cannot be told apart.
internal sealed class SearchService(
    SearchCatalog catalog,
    IEnumerable<ISearchInterpreter> interpreters,
    SearchOptionsSnapshot snapshot,
    SearchGuards guards,
    PermissionChecker checker,
    IServiceScopeFactory scopes,
    TimeProvider clock,
    ILogger<SearchService> logger,
    ISearchProviderAvailability? availability = null
) : ISearch, ISearchWithOptions
{
    private readonly ISearchInterpreter[] _interpreters =
    [
        .. interpreters
            .OrderBy(interpreter => interpreter.Order)
            .ThenBy(interpreter => interpreter.Id, StringComparer.Ordinal),
    ];

    public Task<SearchAnswer> SearchAsync(
        SearchCaller caller,
        WorkScope scope,
        string text,
        int limit,
        CancellationToken cancellationToken = default
    )
    {
        return SearchAsync(
            snapshot.Current,
            clock.GetTimestamp(),
            caller,
            scope,
            text,
            limit,
            cancellationToken
        );
    }

    public async Task<SearchAnswer> SearchAsync(
        SearchOptions options,
        long requestStarted,
        SearchCaller caller,
        WorkScope scope,
        string text,
        int limit,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!SearchKeys.IsCaller(caller))
        {
            throw new ArgumentException(
                "Invalid search caller.",
                nameof(caller)
            );
        }
        if (!WorkScopes.IsValid(scope))
        {
            throw new ArgumentException("Invalid scope.", nameof(scope));
        }
        using Activity? span = SearchTelemetry.Source.StartActivity(
            "tasselli.search"
        );
        long started = clock.GetTimestamp();
        string outcome = "failed";
        string? code = null;
        try
        {
            SearchAnswer answer = await RunAsync(
                    options,
                    requestStarted,
                    caller,
                    scope,
                    text,
                    limit,
                    span,
                    cancellationToken
                )
                .ConfigureAwait(false);
            outcome = "success";
            span?.SetTag("tasselli.search.result_count", answer.Results.Length);
            span?.SetTag(
                "tasselli.search.incomplete",
                answer.Incomplete.Length
            );
            return answer;
        }
        catch (SearchException error)
        {
            outcome = "refused";
            code = error.Code;
            span?.SetTag("error.type", code);
            span?.SetStatus(ActivityStatusCode.Error);
            throw;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            outcome = "cancelled";
            throw;
        }
        catch (Exception error)
        {
            code = error.GetType().Name;
            span?.SetTag("error.type", code);
            span?.SetStatus(ActivityStatusCode.Error);
            throw;
        }
        finally
        {
            KeyValuePair<string, object?>[] tags =
            [
                new("tasselli.search.outcome", outcome),
                new("error.type", code),
            ];
            SearchTelemetry.Requests.Add(1, tags);
            SearchTelemetry.Duration.Record(
                clock.GetElapsedTime(started).TotalSeconds,
                tags
            );
        }
    }

    // Timeout of a provider: the first set of ProviderTimeouts[id], the
    // descriptor's Timeout and ProviderTimeout, cut to the Deadline. The
    // fan-out cuts it again to the time left before the request's Deadline.
    internal static TimeSpan ProviderTimeout(
        SearchProviderEntry entry,
        SearchOptions options
    )
    {
        TimeSpan timeout = options.ProviderTimeouts.TryGetValue(
            entry.Descriptor.Id,
            out TimeSpan configured
        )
            ? configured
            : entry.Descriptor.Timeout ?? options.ProviderTimeout;
        return timeout < options.Deadline ? timeout : options.Deadline;
    }

    private async Task<SearchAnswer> RunAsync(
        SearchOptions options,
        long requestStarted,
        SearchCaller caller,
        WorkScope scope,
        string text,
        int limit,
        Activity? span,
        CancellationToken cancellationToken
    )
    {
        // 1. Validate.
        string? normalized = SearchKeys.NormalizeQuery(text);
        if (
            normalized is null
            || normalized.Length < options.MinimumQueryLength
            || normalized.Length > options.MaximumQueryLength
            || limit < 1
            || limit > options.MaximumResults
        )
        {
            throw new SearchException(SearchErrors.InvalidInput);
        }

        // 2. Authorize the providers, then ask availability.
        List<SearchProviderEntry> enabled = await EnabledAsync(
                caller,
                scope,
                options.AuthorizationTimeout
                    - clock.GetElapsedTime(requestStarted),
                cancellationToken
            )
            .ConfigureAwait(false);
        span?.SetTag("tasselli.search.providers", enabled.Count);
        if (enabled.Count == 0)
        {
            span?.SetTag("tasselli.search.filters", 0);
            return new SearchAnswer([], [], false);
        }

        // 3. Interpret.
        (ImmutableArray<SearchFilter> filters, string residual) = Interpret(
            normalized,
            options
        );
        span?.SetTag("tasselli.search.filters", filters.Length);
        SearchQuery query = new(
            normalized,
            residual,
            filters,
            scope,
            caller.Actor,
            caller.Resource,
            options.MaximumResultsPerProvider + 1
        );

        // 4. Fan out, 5. merge and rank.
        ProviderCall[] calls = await FanOutAsync(
                enabled,
                query,
                caller,
                options,
                options.Deadline - clock.GetElapsedTime(requestStarted),
                cancellationToken
            )
            .ConfigureAwait(false);
        return Merge(calls, options, limit);
    }

    private async Task<List<SearchProviderEntry>> EnabledAsync(
        SearchCaller caller,
        WorkScope scope,
        TimeSpan authorizationLeft,
        CancellationToken cancellationToken
    )
    {
        long started = clock.GetTimestamp();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limit.CancelAfter(authorizationLeft);

        async Task<T> Bounded<T>(
            string part,
            Func<CancellationToken, Task<T>> call
        )
        {
            TimeSpan left = authorizationLeft - clock.GetElapsedTime(started);
            if (left <= TimeSpan.Zero)
            {
                SearchTelemetry.PartTimedOut(logger, part);
                throw new SearchException(SearchErrors.Unavailable);
            }
            try
            {
                return await call(limit.Token)
                    .WaitAsync(left, clock, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
                when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception error)
                when (error is TimeoutException or OperationCanceledException)
            {
                SearchTelemetry.PartTimedOut(logger, part);
                throw new SearchException(SearchErrors.Unavailable);
            }
            catch (Exception error)
            {
                SearchTelemetry.PartFailed(logger, part, error.GetType().Name);
                throw new SearchException(SearchErrors.Unavailable);
            }
        }

        // One check per distinct permission id, in catalog order.
        Dictionary<string, bool> granted = new(StringComparer.Ordinal);
        foreach (
            string permission in catalog
                .Providers.SelectMany(entry => entry.Descriptor.Permissions)
                .Distinct(StringComparer.Ordinal)
        )
        {
            granted[permission] = await Bounded("permission check", token =>
                    checker.IsGrantedAsync(
                        caller.Actor,
                        permission,
                        caller.Resource,
                        token
                    )
                )
                .ConfigureAwait(false);
        }
        List<SearchProviderEntry> allowed =
        [
            .. catalog.Providers.Where(entry =>
                entry.Descriptor.Permissions.All(permission =>
                    granted[permission]
                )
            ),
        ];
        // The caller knows their own permissions: with nothing allowed the
        // answer is an empty 200 and availability is not asked.
        if (allowed.Count == 0 || availability is null)
        {
            return allowed;
        }
        ImmutableArray<string> ids =
        [
            .. allowed.Select(entry => entry.Descriptor.Id),
        ];
        IReadOnlySet<string>? returned = await Bounded(
                "availability",
                async token =>
                    (IReadOnlySet<string>?)
                        await availability
                            .GetEnabledAsync(scope, ids, token)
                            .ConfigureAwait(false)
            )
            .ConfigureAwait(false);
        if (returned is null)
        {
            SearchTelemetry.PartFailed(logger, "availability", "NullSet");
            throw new SearchException(SearchErrors.Unavailable);
        }
        // Ids it was not asked for are ignored, and its set comparer cannot
        // add any.
        return
        [
            .. allowed.Where(entry => returned.Contains(entry.Descriptor.Id)),
        ];
    }

    private (ImmutableArray<SearchFilter> Filters, string Residual) Interpret(
        string text,
        SearchOptions options
    )
    {
        List<SearchFilter> kept = [];
        CultureInfo culture = CultureInfo.CurrentCulture;
        foreach (ISearchInterpreter interpreter in _interpreters)
        {
            if (kept.Count >= options.MaximumFilters)
            {
                break;
            }
            long started = clock.GetTimestamp();
            List<SearchFilter> found = [];
            bool failed = false;
            try
            {
                // Every interpreter sees the same original text, and
                // overlapping filters are all kept.
                foreach (
                    SearchFilter? filter in interpreter.Interpret(text, culture)
                        ?? []
                )
                {
                    if (filter is null || !InText(filter.Span, text.Length))
                    {
                        continue;
                    }
                    found.Add(filter with { Interpreter = interpreter.Id });
                    if (found.Count >= options.MaximumFiltersPerInterpreter)
                    {
                        break;
                    }
                }
            }
            catch (Exception error)
            {
                failed = true;
                SearchTelemetry.InterpreterFailures.Add(
                    1,
                    new KeyValuePair<string, object?>(
                        "tasselli.search.interpreter",
                        interpreter.Id
                    )
                );
                SearchTelemetry.InterpreterThrew(
                    logger,
                    interpreter.Id,
                    error.GetType().Name
                );
            }
            if (clock.GetElapsedTime(started) > options.InterpreterBudget)
            {
                SearchTelemetry.InterpreterSlow.Add(
                    1,
                    new KeyValuePair<string, object?>(
                        "tasselli.search.interpreter",
                        interpreter.Id
                    )
                );
                SearchTelemetry.InterpreterWasSlow(logger, interpreter.Id);
            }
            if (!failed)
            {
                kept.AddRange(found.Take(options.MaximumFilters - kept.Count));
            }
        }
        return ([.. kept], Residual(text, kept));
    }

    private static bool InText(SearchSpan span, int length) =>
        span.Start >= 0
        && span.Length >= 0
        && (long)span.Start + span.Length <= length;

    // The text without the union of every kept span, whitespace collapsed.
    private static string Residual(string text, List<SearchFilter> filters)
    {
        if (filters.Count == 0)
        {
            return text;
        }
        bool[] removed = new bool[text.Length];
        foreach (SearchFilter filter in filters)
        {
            for (
                int index = filter.Span.Start;
                index < filter.Span.Start + filter.Span.Length;
                index++
            )
            {
                removed[index] = true;
            }
        }
        char[] rest = [.. text.Where((_, index) => !removed[index])];
        return SearchKeys.NormalizeQuery(new string(rest)) ?? "";
    }

    // The deadline counts from the request's start, so the time the scope
    // source, the binder, the permission checks and the interpreters took is
    // already spent. With nothing left no provider is called: every one is
    // incomplete, and none is abandoned toward its breaker.
    private async Task<ProviderCall[]> FanOutAsync(
        List<SearchProviderEntry> enabled,
        SearchQuery query,
        SearchCaller caller,
        SearchOptions options,
        TimeSpan deadlineLeft,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (deadlineLeft <= TimeSpan.Zero)
        {
            SearchTelemetry.PartTimedOut(logger, "deadline");
            return [.. enabled.Select(ProviderCall.Incomplete)];
        }
        using var overall = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        overall.CancelAfter(deadlineLeft);
        ProviderCall[] calls = await Task.WhenAll(
                enabled.Select(entry =>
                    CallAsync(
                        entry,
                        query,
                        caller,
                        options,
                        deadlineLeft,
                        overall.Token,
                        cancellationToken
                    )
                )
            )
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return calls;
    }

    private async Task<ProviderCall> CallAsync(
        SearchProviderEntry entry,
        SearchQuery query,
        SearchCaller caller,
        SearchOptions options,
        TimeSpan deadlineLeft,
        CancellationToken overallToken,
        CancellationToken callerToken
    )
    {
        string id = entry.Descriptor.Id;
        string? skip = guards.TryEnter(id, out GuardSlot? slot);
        if (skip is not null || slot is null)
        {
            SearchTelemetry.ProviderSkipped.Add(
                1,
                SearchTelemetry.Provider(id),
                new KeyValuePair<string, object?>(
                    "tasselli.search.skip.reason",
                    skip
                )
            );
            return ProviderCall.Incomplete(entry);
        }
        TimeSpan timeout = ProviderTimeout(entry, options);
        if (timeout > deadlineLeft)
        {
            timeout = deadlineLeft;
        }
        using Activity? span = SearchTelemetry.Source.StartActivity(
            "tasselli.search.provider"
        );
        span?.SetTag("tasselli.search.provider", id);
        long started = clock.GetTimestamp();
#pragma warning disable CA2000 // Released with the scope and the slot when the call ends, by ReleaseWhenDoneAsync.
        var limit = CancellationTokenSource.CreateLinkedTokenSource(
            overallToken
        );
#pragma warning restore CA2000
        AsyncServiceScope scope;
        Task<RunResult> call;
        try
        {
            limit.CancelAfter(timeout);
            scope = scopes.CreateAsyncScope();
            // Task.Run starts every call at once, even a provider that blocks
            // before its first await.
#pragma warning disable CA2025 // The scope and the token source outlive the call: ReleaseWhenDoneAsync disposes them when it ends.
            call = Task.Run(
                () => RunInScopeAsync(scope, entry, query, caller, limit.Token),
                CancellationToken.None
            );
#pragma warning restore CA2025
        }
        catch
        {
            limit.Dispose();
            slot.Exit();
            throw;
        }
        // Runs when the call really ends, abandoned or not: the scope, the
        // token source and the bulkhead slot are released together, in that
        // order, never at the timeout.
#pragma warning disable CA2025 // Disposal is the point of this method, and it waits for the call.
        _ = ReleaseWhenDoneAsync(call, scope, limit, slot);
#pragma warning restore CA2025
        string outcome;
        IReadOnlyList<SearchHit>? hits = null;
        try
        {
            RunResult result = await call.WaitAsync(
                    timeout,
                    clock,
                    overallToken
                )
                .ConfigureAwait(false);
            hits = result.Hits;
            outcome = "success";
            if (result.InitializerError is { } initializer)
            {
                // The initializer's failure makes only this provider
                // incomplete.
                outcome = "failed";
                SearchTelemetry.ProviderSkipped.Add(
                    1,
                    SearchTelemetry.Provider(id),
                    new KeyValuePair<string, object?>(
                        "tasselli.search.skip.reason",
                        "initializer"
                    )
                );
                SearchTelemetry.ProviderFailed(logger, id, initializer);
            }
        }
        catch (TimeoutException)
        {
            outcome = Abandon(call, slot, id, "timeout");
        }
        catch (OperationCanceledException)
        {
            if (callerToken.IsCancellationRequested)
            {
                // A caller abort holds its slot until the call ends and never
                // counts toward the breaker.
                outcome = "cancelled";
            }
            else
            {
                outcome = Abandon(call, slot, id, "timeout");
            }
        }
        catch (Exception error)
        {
            outcome = "failed";
            // The type only: a database exception may quote the parameters.
            SearchTelemetry.ProviderFailed(logger, id, error.GetType().Name);
        }
        span?.SetTag("tasselli.search.provider.outcome", outcome);
        KeyValuePair<string, object?>[] tags =
        [
            SearchTelemetry.Provider(id),
            SearchTelemetry.ProviderOutcome(outcome),
        ];
        SearchTelemetry.ProviderCalls.Add(1, tags);
        SearchTelemetry.ProviderDuration.Record(
            clock.GetElapsedTime(started).TotalSeconds,
            tags
        );
        return outcome == "success"
            ? new ProviderCall(entry, hits ?? [], true)
            : ProviderCall.Incomplete(entry);
    }

    private static string Abandon(
        Task call,
        GuardSlot slot,
        string id,
        string outcome
    )
    {
        // A call that ended with its own cancellation is not abandoned.
        if (!call.IsCompleted && slot.Abandon())
        {
            SearchTelemetry.ProviderAbandoned.Add(
                1,
                SearchTelemetry.Provider(id)
            );
        }
        return outcome;
    }

    private static async Task<RunResult> RunInScopeAsync(
        AsyncServiceScope scope,
        SearchProviderEntry entry,
        SearchQuery query,
        SearchCaller caller,
        CancellationToken cancellationToken
    )
    {
        foreach (
            ISearchProviderScopeInitializer initializer in scope.ServiceProvider.GetServices<ISearchProviderScopeInitializer>()
        )
        {
            try
            {
                await initializer
                    .InitializeAsync(
                        scope.ServiceProvider,
                        query.Scope,
                        caller,
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            catch (Exception error)
                when (!cancellationToken.IsCancellationRequested)
            {
                return new RunResult([], error.GetType().Name);
            }
        }
        var provider = (ISearchProvider)
            scope.ServiceProvider.GetRequiredService(entry.ProviderType);
        return new RunResult(
            await provider
                .SearchAsync(query, cancellationToken)
                .ConfigureAwait(false)
                ?? [],
            null
        );
    }

    private static async Task ReleaseWhenDoneAsync(
        Task call,
        AsyncServiceScope scope,
        CancellationTokenSource limit,
        GuardSlot slot
    )
    {
        try
        {
            await call.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        finally
        {
            try
            {
                await scope.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception error) when (error is not OutOfMemoryException)
            {
                // A provider's own disposal failing must not hold the slot.
            }
            finally
            {
                limit.Dispose();
                slot.Exit();
            }
        }
    }

    private SearchAnswer Merge(
        ProviderCall[] calls,
        SearchOptions options,
        int limit
    )
    {
        List<Candidate> candidates = [];
        bool truncated = false;
        List<string> incomplete = [];
        foreach (ProviderCall call in calls)
        {
            SearchProviderDescriptor descriptor = call.Entry.Descriptor;
            if (!call.Succeeded)
            {
                incomplete.Add(descriptor.Id);
                continue;
            }
            // The raw count decides Truncated, before validation drops any.
            if (call.Hits.Count > options.MaximumResultsPerProvider)
            {
                truncated = true;
            }
            double weight = options.Weights.TryGetValue(
                descriptor.Id,
                out double configured
            )
                ? configured
                : 1;
            int order = 0;
            foreach (
                SearchHit? hit in call.Hits.Take(
                    options.MaximumResultsPerProvider
                )
            )
            {
                order++;
                if (!Valid(hit, descriptor))
                {
                    SearchTelemetry.InvalidHits.Add(
                        1,
                        SearchTelemetry.Provider(descriptor.Id)
                    );
                    continue;
                }
                candidates.Add(
                    new Candidate(
                        call.Entry.Index,
                        order,
                        hit.Score * weight,
                        weight,
                        new SearchResult(
                            hit.Type,
                            hit.Id,
                            hit.Title,
                            hit.Subtitle,
                            hit.Link,
                            hit.Score * weight,
                            hit.Group.Length == 0 ? descriptor.Id : hit.Group
                        )
                    )
                );
            }
        }
        // Deduplicate by (type, id): the higher final score wins, an equal
        // score keeps the provider registered first, and its fields stay
        // whole.
        Dictionary<(string, string), Candidate> best = [];
        foreach (
            Candidate candidate in candidates
                .OrderBy(item => item.ProviderIndex)
                .ThenBy(item => item.Order)
        )
        {
            (string, string) key = (candidate.Result.Type, candidate.Result.Id);
            if (
                !best.TryGetValue(key, out Candidate? current)
                || candidate.Final > current.Final
            )
            {
                best[key] = candidate;
            }
        }
        Candidate[] ranked =
        [
            .. best
                .Values.OrderByDescending(item => item.Final)
                .ThenByDescending(item => item.Weight)
                .ThenBy(item => item.ProviderIndex)
                .ThenBy(item => item.Order),
        ];
        return new SearchAnswer(
            [.. ranked.Take(limit).Select(item => item.Result)],
            [.. incomplete],
            truncated || ranked.Length > limit
        );
    }

    // The rules of the hit table: a hit that breaks one is dropped and
    // counted, and the provider's other hits are kept. Out-of-range scores are
    // dropped rather than clamped.
    private static bool Valid(
        SearchHit? hit,
        SearchProviderDescriptor descriptor
    ) =>
        hit is not null
        && SearchKeys.IsHitType(hit.Type)
        && descriptor.Types.Contains(hit.Type)
        && SearchKeys.IsHitId(hit.Id)
        && SearchKeys.IsText(hit.Title)
        && (hit.Subtitle is null || SearchKeys.IsText(hit.Subtitle))
        && SearchKeys.IsLink(hit.Link)
        && SearchKeys.IsScore(hit.Score)
        && (hit.Group is { Length: 0 } || SearchKeys.IsGroup(hit.Group));

    private sealed record Candidate(
        int ProviderIndex,
        int Order,
        double Final,
        double Weight,
        SearchResult Result
    );

    private sealed record ProviderCall(
        SearchProviderEntry Entry,
        IReadOnlyList<SearchHit> Hits,
        bool Succeeded
    )
    {
        public static ProviderCall Incomplete(SearchProviderEntry entry) =>
            new(entry, [], false);
    }

    private sealed record RunResult(
        IReadOnlyList<SearchHit> Hits,
        string? InitializerError
    );
}
