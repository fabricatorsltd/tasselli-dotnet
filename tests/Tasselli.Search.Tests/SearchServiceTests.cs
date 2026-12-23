#pragma warning disable CA2000 // The using declaration owns the harness; the analyzer cannot follow the fluent chain that builds it.
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;
using Tasselli.Application.Search;
using Tasselli.Infrastructure.Search;
using Tasselli.Kernel.Security.Authorization;
using static Tasselli.Search.Tests.SearchHarness;

namespace Tasselli.Search.Tests;

public sealed class SearchServiceTests
{
    [Fact]
    public async Task ProvidersRunTogetherAndTheAnswerIsRankedByFinalScore()
    {
        // Every provider waits until all three have started: a sequential
        // fan-out would never release the barrier.
        int started = 0;
        TaskCompletionSource all = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Func<
            SearchQuery,
            CancellationToken,
            Task<IReadOnlyList<SearchHit>>
        > gated(params SearchHit[] hits) =>
            async (_, token) =>
            {
                if (Interlocked.Increment(ref started) == 3)
                {
                    all.SetResult();
                }
                await all.Task.WaitAsync(TimeSpan.FromSeconds(10), token);
                return hits;
            };
        await using SearchHarness h = await new SearchHarness(o =>
            o.Weights["orders"] = 1.2
        )
            .Standard()
            .StartAsync();
        h.Scripts.Of<TagA>().Run = gated(Hit("order", "1", 0.5));
        h.Scripts.Of<TagB>().Run = gated(Hit("customer", "7", 0.7));
        h.Scripts.Of<TagC>().Run = gated(Hit("invoice", "142", 1.0));

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Equal(
            ["invoice:142", "customer:7", "order:1"],
            answer.Results.Select(r => r.Type + ":" + r.Id)
        );
        Assert.Equal(
            [1.0, 0.7, 0.5 * 1.2],
            answer.Results.Select(r => r.Score)
        );
        Assert.Equal(
            ["invoices", "customers", "orders"],
            answer.Results.Select(r => r.Group)
        );
        Assert.Empty(answer.Incomplete);
        Assert.False(answer.Truncated);
    }

    [Fact]
    public async Task ATiePrefersTheHigherWeightThenTheProviderRegisteredFirstThenItsOwnOrder()
    {
        await using SearchHarness h = await new SearchHarness(o =>
            o.Weights["customers"] = 2
        )
            .Standard()
            .StartAsync();
        // orders 0.5 * 1, customers 0.25 * 2 and invoices 0.5 * 1 tie at 0.5.
        h.Scripts.Of<TagA>().Run = Returns(
            Hit("order", "a2", 0.5),
            Hit("order", "a1", 0.5)
        );
        h.Scripts.Of<TagB>().Run = Returns(Hit("customer", "b", 0.25));
        h.Scripts.Of<TagC>().Run = Returns(Hit("invoice", "c", 0.5));

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Equal(
            ["customer:b", "order:a2", "order:a1", "invoice:c"],
            answer.Results.Select(r => r.Type + ":" + r.Id)
        );
        // The same answers always give the same list.
        SearchAnswer again = await h.SearchAsync("example");
        Assert.Equal(
            answer.Results.AsEnumerable(),
            again.Results.AsEnumerable()
        );
    }

    [Fact]
    public async Task OneEntityFromTwoProvidersKeepsTheHigherScoreWhole()
    {
        await using SearchHarness h = await new SearchHarness()
            .Provider<TagA>(new("a", ["orders.read"], ["order"]))
            .Provider<TagB>(new("b", ["orders.read"], ["order"]))
            .StartAsync();
        h.Scripts.Of<TagA>().Run = Returns(
            new SearchHit("order", "1", "From a", 0.4)
            {
                Subtitle = "sub-a",
                Link = "/a/1",
                Group = "ga",
            }
        );
        h.Scripts.Of<TagB>().Run = Returns(
            new SearchHit("order", "1", "From b", 0.9)
            {
                Subtitle = "sub-b",
                Link = "/b/1",
                Group = "gb",
            }
        );

        SearchResult only = Assert.Single(
            (await h.SearchAsync("example")).Results
        );

        Assert.Equal("From b", only.Title);
        Assert.Equal("sub-b", only.Subtitle);
        Assert.Equal("/b/1", only.Link);
        Assert.Equal("gb", only.Group);

        // An equal score keeps the provider registered first.
        h.Scripts.Of<TagA>().Run = Returns(
            new SearchHit("order", "1", "From a", 0.9) { Link = "/a/1" }
        );
        Assert.Equal(
            "From a",
            Assert.Single((await h.SearchAsync("example")).Results).Title
        );
    }

    [Fact]
    public async Task InvalidHitsAreDroppedAndTheOthersOfTheProviderKept()
    {
        using MeterSink meters = new();
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();
        h.Scripts.Of<TagA>().Run = Returns(
            Hit("order", "ok", 0.5),
            Hit("order", "high", 1.7),
            Hit("order", "nan", double.NaN),
            Hit("order", "negative", -0.1),
            new SearchHit("order", "js", "T", 0.5)
            {
                Link = "javascript:alert(1)",
            },
            new SearchHit("order", "host", "T", 0.5)
            {
                Link = "//evil.example/x",
            },
            new SearchHit("order", "back", "T", 0.5)
            {
                Link = "/\\evil.example",
            },
            new SearchHit("order", "bidi", "evil" + (char)0x202E + "txt", 0.5)
            {
                Link = "/o",
            },
            new SearchHit("order", "nolink", "T", 0.5),
            new SearchHit("order", "sub", "T", 0.5)
            {
                Link = "/o",
                Subtitle = "a\u0007b",
            },
            new SearchHit("order", "group", "T", 0.5)
            {
                Link = "/o",
                Group = "Bad Group",
            },
            new SearchHit("customer", "7", "undeclared type", 0.9)
            {
                Link = "/c/7",
            },
            Hit("order", "bad id", 0.5)
        );

        SearchResult only = Assert.Single(
            (await h.SearchAsync("example")).Results
        );

        Assert.Equal("ok", only.Id);
        Assert.Equal(
            12,
            meters.Count(
                "tasselli.search.invalid_hits",
                ("tasselli.search.provider", "orders")
            )
        );
    }

    [Fact]
    public async Task ThePerProviderCapTakesTheFirstHitsAndSetsTruncatedFromTheRawCount()
    {
        await using SearchHarness h = await new SearchHarness(o =>
            o.MaximumResultsPerProvider = 3
        )
            .Standard()
            .StartAsync();
        h.Scripts.Of<TagA>().Run = Returns(
            Hit("order", "1", 0.9),
            Hit("order", "2", 0.8),
            Hit("order", "3", 0.7),
            Hit("order", "4", 0.6)
        );

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Equal(["1", "2", "3"], answer.Results.Select(r => r.Id));
        Assert.True(answer.Truncated);
        Assert.Equal(4, Assert.Single(h.Scripts.Of<TagA>().Queries).Limit);

        // The raw count counts even when the extra hit is invalid.
        h.Scripts.Of<TagA>().Run = Returns(
            Hit("order", "1", 0.9),
            Hit("order", "2", 0.8),
            Hit("order", "3", 0.7),
            Hit("order", "4", 7)
        );
        Assert.True((await h.SearchAsync("example")).Truncated);

        h.Scripts.Of<TagA>().Run = Returns(Hit("order", "1", 0.9));
        Assert.False((await h.SearchAsync("example")).Truncated);
    }

    [Fact]
    public async Task TheLimitCutsTheListAndSetsTruncated()
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();
        h.Scripts.Of<TagA>().Run = Returns(
            Hit("order", "1", 0.9),
            Hit("order", "2", 0.8),
            Hit("order", "3", 0.7)
        );

        SearchAnswer cut = await h.SearchAsync("example", limit: 2);
        SearchAnswer whole = await h.SearchAsync("example", limit: 3);

        Assert.Equal(["1", "2"], cut.Results.Select(r => r.Id));
        Assert.True(cut.Truncated);
        Assert.Equal(3, whole.Results.Length);
        Assert.False(whole.Truncated);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("a")]
    [InlineData("  a  ")]
    public async Task ATooShortOrBlankQueryAnswersInvalidInput(string text)
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();

        SearchException error = await Assert.ThrowsAsync<SearchException>(() =>
            h.SearchAsync(text)
        );

        Assert.Equal(SearchErrors.InvalidInput, error.Code);
        Assert.Equal(0, h.Scripts.Of<TagA>().Calls);
        Assert.Empty(h.Permissions.Checked);
    }

    [Fact]
    public async Task ATooLongQueryAControlCharacterAndABadLimitAnswerInvalidInput()
    {
        await using SearchHarness h = await new SearchHarness(o =>
            o.MaximumQueryLength = 20
        )
            .Standard()
            .StartAsync();

        foreach (
            (string text, int limit) in ((string, int)[])
                [
                    (new string('x', 21), 10),
                    ("bad\u0007text", 10),
                    ("good text", 0),
                    ("good text", 51),
                ]
        )
        {
            SearchException error = await Assert.ThrowsAsync<SearchException>(
                () =>
                    h.SearchAsync(text, limit)
            );
            Assert.Equal(SearchErrors.InvalidInput, error.Code);
        }
        // Whitespace collapses first, so the normalized text decides.
        SearchAnswer ok = await h.SearchAsync(
            "  " + new string('x', 20) + "  "
        );
        Assert.Empty(ok.Results);
        Assert.Equal(
            new string('x', 20),
            Assert.Single(h.Scripts.Of<TagA>().Queries).Text
        );
    }

    [Fact]
    public async Task ABadCallerOrScopeIsAProgrammingError()
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();
        await using AsyncServiceScope scope = h.Services.CreateAsyncScope();
        ISearch search = scope.ServiceProvider.GetRequiredService<ISearch>();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            search.SearchAsync(
                Caller() with
                {
                    SessionId = Guid.Empty,
                },
                Scope(),
                "example",
                5
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            search.SearchAsync(
                Caller(),
                new WorkScope("", "c", "a"),
                "example",
                5
            )
        );
    }

    [Fact]
    public async Task EveryProviderReceivesTheTrustedScopeActorAndTheNormalizedText()
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();
        PermissionResource resource = new("company", "c-7", "t-42");

        await h.SearchAsync(
            "  some   text ",
            caller: Caller() with
            {
                Resource = resource,
            }
        );

        SearchQuery query = Assert.Single(h.Scripts.Of<TagB>().Queries);
        Assert.Equal("some text", query.Text);
        Assert.Equal("some text", query.Residual);
        Assert.Equal(Scope(), query.Scope);
        Assert.Equal(Actor(), query.Actor);
        Assert.Equal(resource, query.Resource);
        Assert.Empty(query.Filters);
    }

    [Fact]
    public async Task ASlowProviderIsCutAtItsTimeoutAndListedAsIncomplete()
    {
        await using SearchHarness h = await new SearchHarness()
            .Provider<TagA>(
                new("slow", ["orders.read"], ["order"])
                {
                    Timeout = TimeSpan.FromMilliseconds(150),
                }
            )
            .Provider<TagB>(Descriptor("fast", "customers.read", "customer"))
            .StartAsync();
        h.Scripts.Of<TagA>().Run = async (_, token) =>
        {
            await Task.Delay(Timeout.Infinite, token);
            return [];
        };
        h.Scripts.Of<TagB>().Run = Returns(Hit("customer", "7", 0.9));

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Equal(["slow"], answer.Incomplete.AsEnumerable());
        Assert.Equal("7", Assert.Single(answer.Results).Id);
        // A call that honors its token ends, so nothing is abandoned.
        await Eventually(() => h.Scripts.Of<TagA>().Disposed == 1);
    }

    [Fact]
    public async Task AThrowingProviderIsIncompleteAndItsMessageNeverReachesTheLogs()
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();
        h.Scripts.Of<TagA>().Run = (query, _) =>
            throw new InvalidOperationException(
                "SELECT secret-parameter-value FROM orders"
            );
        h.Scripts.Of<TagB>().Run = Returns(Hit("customer", "7", 0.9));

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Equal(["orders"], answer.Incomplete.AsEnumerable());
        Assert.Equal("7", Assert.Single(answer.Results).Id);
        string logs = h.Logs.All;
        Assert.Contains("orders", logs, StringComparison.Ordinal);
        Assert.Contains(
            "InvalidOperationException",
            logs,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "secret-parameter-value",
            logs,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("SELECT", logs, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AProviderThatIgnoresItsTokenIsAbandonedAndItsScopeDisposedOnlyWhenItEnds()
    {
        using MeterSink meters = new();
        await using SearchHarness h = await new SearchHarness()
            .Provider<TagA>(
                new("stuck", ["orders.read"], ["order"])
                {
                    Timeout = TimeSpan.FromMilliseconds(150),
                }
            )
            .Provider<TagB>(Descriptor("fast", "customers.read", "customer"))
            .StartAsync();
        TaskCompletionSource release = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        h.Scripts.Of<TagA>().Run = async (_, _) =>
        {
            await release.Task;
            return [];
        };
        h.Scripts.Of<TagB>().Run = Returns(Hit("customer", "7", 0.9));

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Equal(["stuck"], answer.Incomplete.AsEnumerable());
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.provider.abandoned",
                ("tasselli.search.provider", "stuck")
            )
        );
        // The answer is out, the call still runs, and its scope is alive.
        await Task.Delay(100);
        Assert.Equal(0, h.Scripts.Of<TagA>().Disposed);
        release.SetResult();
        await Eventually(() => h.Scripts.Of<TagA>().Disposed == 1);
    }

    [Fact]
    public async Task AFullBulkheadSkipsTheProviderAndListsItAsIncomplete()
    {
        using MeterSink meters = new();
        await using SearchHarness h = await new SearchHarness(o =>
        {
            o.MaximumConcurrentCalls = 1;
            o.MaximumAbandonedCalls = 1;
        }).Provider<TagA>(Descriptor("orders", "orders.read", "order")).StartAsync();
        TaskCompletionSource entered = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        TaskCompletionSource release = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        h.Scripts.Of<TagA>().Run = async (_, token) =>
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(token);
            return [Hit("order", "1", 0.5)];
        };

        Task<SearchAnswer> first = h.SearchAsync("example");
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        SearchAnswer second = await h.SearchAsync("example");

        Assert.Equal(["orders"], second.Incomplete.AsEnumerable());
        Assert.Equal(1, h.Scripts.Of<TagA>().Calls);
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.provider.skipped",
                ("tasselli.search.skip.reason", "bulkhead")
            )
        );
        release.SetResult();
        Assert.Single((await first).Results);
        // The slot is free again once the call ended.
        await Eventually(() => h.Scripts.Of<TagA>().Disposed == 1);
        Assert.Empty((await h.SearchAsync("example")).Incomplete);
    }

    [Fact]
    public async Task TheBreakerOpensAtTheAbandonedLimitAndResumesWhenFewerStillRun()
    {
        using MeterSink meters = new();
        await using SearchHarness h = await new SearchHarness(o =>
        {
            o.MaximumConcurrentCalls = 4;
            o.MaximumAbandonedCalls = 2;
            o.BreakDuration = TimeSpan.FromSeconds(30);
            o.Deadline = TimeSpan.FromSeconds(10);
        }).Provider<TagA>(new("stuck", ["orders.read"], ["order"]) { Timeout = TimeSpan.FromSeconds(5) }).StartAsync();
        List<TaskCompletionSource> gates = [];
        h.Scripts.Of<TagA>().Run = async (_, _) =>
        {
            TaskCompletionSource gate = new(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            lock (gates)
            {
                gates.Add(gate);
            }
            await gate.Task;
            return [Hit("order", "1", 0.5)];
        };

        // Together, so that a timeout long enough for the search that resumes
        // is waited for once.
        await Task.WhenAll(h.SearchAsync("example"), h.SearchAsync("example"));
        Assert.Equal(2, h.Scripts.Of<TagA>().Calls);

        // Two abandoned calls are running: the breaker skips the provider.
        SearchAnswer skipped = await h.SearchAsync("example");
        Assert.Equal(["stuck"], skipped.Incomplete.AsEnumerable());
        Assert.Equal(2, h.Scripts.Of<TagA>().Calls);
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.provider.skipped",
                ("tasselli.search.skip.reason", "breaker")
            )
        );

        // After BreakDuration with both still running, the break is extended.
        h.Clock.Advance(TimeSpan.FromSeconds(31));
        Assert.Equal(
            ["stuck"],
            (await h.SearchAsync("example")).Incomplete.AsEnumerable()
        );
        Assert.Equal(2, h.Scripts.Of<TagA>().Calls);
        h.Clock.Advance(TimeSpan.FromSeconds(29));
        Assert.Equal(
            ["stuck"],
            (await h.SearchAsync("example")).Incomplete.AsEnumerable()
        );
        Assert.Equal(2, h.Scripts.Of<TagA>().Calls);

        // One call ends: fewer than two abandoned, so calls resume at the
        // end of the extended break.
        gates[0].SetResult();
        await Eventually(() => h.Scripts.Of<TagA>().Disposed == 1);
        h.Clock.Advance(TimeSpan.FromSeconds(2));
        gates.Add(null!);
        h.Scripts.Of<TagA>().Run = Returns(Hit("order", "1", 0.5));
        SearchAnswer resumed = await h.SearchAsync("example");
        Assert.Empty(resumed.Incomplete);
        Assert.Equal(3, h.Scripts.Of<TagA>().Calls);
        gates[1].SetResult();
    }

    [Fact]
    public async Task ACallerAbortHoldsItsSlotButNeverOpensTheBreaker()
    {
        await using SearchHarness h = await new SearchHarness(o =>
        {
            o.MaximumConcurrentCalls = 4;
            o.MaximumAbandonedCalls = 1;
        }).Provider<TagA>(Descriptor("orders", "orders.read", "order")).StartAsync();
        TaskCompletionSource entered = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        TaskCompletionSource release = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        h.Scripts.Of<TagA>().Run = async (_, _) =>
        {
            entered.TrySetResult();
            await release.Task;
            return [];
        };
        using CancellationTokenSource abort = new();

        Task<SearchAnswer> typing = h.SearchAsync(
            "example",
            cancellationToken: abort.Token
        );
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await abort.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => typing);

        // The aborted call still runs, but it does not count as abandoned:
        // the next search calls the provider.
        h.Scripts.Of<TagA>().Run = Returns(Hit("order", "1", 0.5));
        SearchAnswer next = await h.SearchAsync("example");
        Assert.Empty(next.Incomplete);
        Assert.Single(next.Results);
        release.SetResult();
    }

    [Fact]
    public async Task TheBreakerSkipsWhenEverySlotIsHeldByAnAbandonedCall()
    {
        using MeterSink meters = new();
        await using SearchHarness h = await new SearchHarness(o =>
        {
            o.MaximumConcurrentCalls = 1;
            o.MaximumAbandonedCalls = 1;
        }).Provider<TagA>(new("stuck", ["orders.read"], ["order"]) { Timeout = TimeSpan.FromMilliseconds(100) }).StartAsync();
        TaskCompletionSource release = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        h.Scripts.Of<TagA>().Run = async (_, _) =>
        {
            await release.Task;
            return [];
        };

        await h.SearchAsync("example");
        SearchAnswer skipped = await h.SearchAsync("example");

        Assert.Equal(["stuck"], skipped.Incomplete.AsEnumerable());
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.provider.skipped",
                ("tasselli.search.skip.reason", "breaker")
            )
        );
        Assert.Equal(
            0,
            meters.Count(
                "tasselli.search.provider.skipped",
                ("tasselli.search.skip.reason", "bulkhead")
            )
        );
        release.SetResult();
    }

    [Fact]
    public async Task TheDeadlineCutsEveryProvider()
    {
        await using SearchHarness h = await new SearchHarness(o =>
        {
            o.Deadline = TimeSpan.FromMilliseconds(250);
            o.ProviderTimeout = TimeSpan.FromSeconds(10);
        }).Standard().StartAsync();
        foreach (
            Script script in new[]
            {
                h.Scripts.Of<TagA>(),
                h.Scripts.Of<TagB>(),
                h.Scripts.Of<TagC>(),
            }
        )
        {
            script.Run = async (_, token) =>
            {
                await Task.Delay(Timeout.Infinite, token);
                return [];
            };
        }

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Empty(answer.Results);
        Assert.Equal(
            ["orders", "customers", "invoices"],
            answer.Incomplete.AsEnumerable()
        );
    }

    [Fact]
    public async Task ACallerCancellationEndsTheSearchAndLogsNothing()
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();
        TaskCompletionSource entered = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        h.Scripts.Of<TagA>().Run = async (_, token) =>
        {
            entered.TrySetResult();
            await Task.Delay(Timeout.Infinite, token);
            return [];
        };
        using CancellationTokenSource abort = new();

        Task<SearchAnswer> search = h.SearchAsync(
            "example",
            cancellationToken: abort.Token
        );
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
        await abort.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => search);
        Assert.Empty(h.Logs.Entries);
    }

    [Fact]
    public async Task AForbiddenProviderIsNeverConstructedCalledOrNamed()
    {
        using MeterSink meters = new();
        const string secret = "payroll-canary-9f3a";
        await using SearchHarness h = await new SearchHarness()
            .Provider<TagA>(Descriptor("orders", "orders.read", "order"))
            .Provider<TagB>(new(secret, ["invoices.read"], ["invoice"]))
            .StartAsync();
        h.Permissions.Granted.Remove("invoices.read");
        h.Scripts.Of<TagA>().Run = Returns(Hit("order", "1", 0.5));
        h.Scripts.Of<TagB>().Run = (_, _) =>
            throw new InvalidOperationException("must not run");

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Equal("1", Assert.Single(answer.Results).Id);
        Assert.Empty(answer.Incomplete);
        Assert.Equal(0, h.Scripts.Of<TagB>().Constructed);
        Assert.Equal(0, h.Scripts.Of<TagB>().Calls);
        Assert.DoesNotContain(secret, h.Logs.All, StringComparison.Ordinal);
        Assert.DoesNotContain(
            secret,
            meters.Everything,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            secret,
            answer.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task WithNothingAllowedTheAnswerIsAnEmptySuccess()
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();
        h.Permissions.Granted.Clear();

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Empty(answer.Results);
        Assert.Empty(answer.Incomplete);
        Assert.False(answer.Truncated);
        Assert.Equal(0, h.Scripts.Of<TagA>().Constructed);
    }

    [Fact]
    public async Task APermissionCheckThatThrowsAnswersUnavailableAndNoProviderRuns()
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();
        h.Permissions.Fault = (request, _) =>
            request.Permission.Id == "customers.read"
                ? throw new InvalidOperationException("db down")
                : Task.FromResult(true);

        SearchException error = await Assert.ThrowsAsync<SearchException>(() =>
            h.SearchAsync("example")
        );

        Assert.Equal(SearchErrors.Unavailable, error.Code);
        Assert.Equal(0, h.Scripts.Of<TagA>().Constructed);
        Assert.Equal(0, h.Scripts.Of<TagC>().Constructed);
        Assert.DoesNotContain("db down", h.Logs.All, StringComparison.Ordinal);
    }

    [Fact]
    public async Task APermissionCheckThatTimesOutAnswersUnavailableAtTheAuthorizationTimeout()
    {
        await using SearchHarness h = await new SearchHarness(o =>
            o.AuthorizationTimeout = TimeSpan.FromMilliseconds(150)
        )
            .Standard()
            .StartAsync();
        TaskCompletionSource never = new();
        // Ignores its token: only the bound ends the wait.
        h.Permissions.Fault = async (_, _) =>
        {
            await never.Task;
            return true;
        };

        SearchException error = await Assert.ThrowsAsync<SearchException>(() =>
            h.SearchAsync("example")
        );

        Assert.Equal(SearchErrors.Unavailable, error.Code);
        Assert.Equal(0, h.Scripts.Of<TagA>().Constructed);
    }

    [Fact]
    public async Task EachPermissionIdIsCheckedOncePerRequest()
    {
        await using SearchHarness h = await new SearchHarness()
            .Provider<TagA>(Descriptor("a", "orders.read", "order"))
            .Provider<TagB>(Descriptor("b", "orders.read", "order2"))
            .Provider<TagC>(
                new("c", ["orders.read", "customers.read"], ["customer"])
            )
            .StartAsync();

        await h.SearchAsync("example");

        Assert.Equal(["orders.read", "customers.read"], h.Permissions.Checked);
    }

    [Fact]
    public async Task AProviderNeedsEveryPermissionItDeclares()
    {
        await using SearchHarness h = await new SearchHarness()
            .Provider<TagA>(
                new("both", ["orders.read", "customers.read"], ["order"])
            )
            .StartAsync();
        h.Permissions.Granted.Remove("customers.read");

        await h.SearchAsync("example");

        Assert.Equal(0, h.Scripts.Of<TagA>().Constructed);
    }

    [Fact]
    public async Task ANullProviderAnswerIsAnEmptyList()
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();
        h.Scripts.Of<TagA>().Run = (_, _) =>
            Task.FromResult<IReadOnlyList<SearchHit>>(null!);
        h.Scripts.Of<TagB>().Run = Returns(null!);

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Empty(answer.Results);
        Assert.Empty(answer.Incomplete);
    }

    [Fact]
    public async Task AnEmptyAccessorFailsClosedWithoutAnInitializerAndTheInitializerSetsItFromTheTrustedScope()
    {
        await using SearchHarness withoutInitializer = await new SearchHarness(
            services: services => services.AddScoped<TenantAccessor>()
        )
            .Provider<TagA>(Descriptor("orders", "orders.read", "order"))
            .StartAsync();
        withoutInitializer.Scripts.Of<TagA>().Run = TenantRows(
            withoutInitializer.Scripts.Of<TagA>()
        );

        SearchAnswer empty = await withoutInitializer.SearchAsync("example");

        Assert.Empty(empty.Results);
        Assert.Equal(["orders"], empty.Incomplete.AsEnumerable());

        await using SearchHarness withInitializer = await new SearchHarness(
            services: services =>
            {
                services.AddScoped<TenantAccessor>();
                services.AddScoped<
                    ISearchProviderScopeInitializer,
                    TenantInitializer
                >();
            }
        ).Provider<TagA>(Descriptor("orders", "orders.read", "order")).StartAsync();
        withInitializer.Scripts.Of<TagA>().Run = TenantRows(
            withInitializer.Scripts.Of<TagA>()
        );

        SearchAnswer rows = await withInitializer.SearchAsync("example");

        Assert.Equal("t-42", Assert.Single(rows.Results).Id);
        Assert.Empty(rows.Incomplete);
    }

    [Fact]
    public async Task AnInitializerThatThrowsMakesOnlyThatProviderIncomplete()
    {
        using MeterSink meters = new();
        await using SearchHarness h = await new SearchHarness(
            services: services =>
                services.AddScoped<
                    ISearchProviderScopeInitializer,
                    FailingInitializer
                >()
        )
            .Provider<TagA>(Descriptor("orders", "orders.read", "order"))
            .StartAsync();
        h.Scripts.Of<TagA>().Run = Returns(Hit("order", "1", 0.5));

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Equal(["orders"], answer.Incomplete.AsEnumerable());
        Assert.Equal(0, h.Scripts.Of<TagA>().Calls);
        Assert.Equal(
            1,
            meters.Count(
                "tasselli.search.provider.skipped",
                ("tasselli.search.skip.reason", "initializer")
            )
        );
        Assert.DoesNotContain(
            "initializer-secret",
            h.Logs.All,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ThePrecedenceOfTheProviderTimeoutIsTheOverrideThenTheDescriptorThenTheDefault()
    {
        SearchOptions options = new()
        {
            ProviderTimeout = TimeSpan.FromSeconds(1),
            Deadline = TimeSpan.FromSeconds(5),
        };
        options.ProviderTimeouts["a"] = TimeSpan.FromMilliseconds(300);
        SearchProviderEntry configured = new(
            new("a", ["orders.read"], ["order"])
            {
                Timeout = TimeSpan.FromSeconds(2),
            },
            typeof(object),
            0
        );
        SearchProviderEntry described = new(
            new("b", ["orders.read"], ["order"])
            {
                Timeout = TimeSpan.FromSeconds(2),
            },
            typeof(object),
            1
        );
        SearchProviderEntry plain = new(
            new("c", ["orders.read"], ["order"]),
            typeof(object),
            2
        );

        Assert.Equal(
            TimeSpan.FromMilliseconds(300),
            Tasselli.Infrastructure.Search.SearchService.ProviderTimeout(
                configured,
                options
            )
        );
        Assert.Equal(
            TimeSpan.FromSeconds(2),
            Tasselli.Infrastructure.Search.SearchService.ProviderTimeout(
                described,
                options
            )
        );
        Assert.Equal(
            TimeSpan.FromSeconds(1),
            Tasselli.Infrastructure.Search.SearchService.ProviderTimeout(
                plain,
                options
            )
        );
        // Cut to the deadline.
        options.Deadline = TimeSpan.FromMilliseconds(250);
        Assert.Equal(
            TimeSpan.FromMilliseconds(250),
            Tasselli.Infrastructure.Search.SearchService.ProviderTimeout(
                described,
                options
            )
        );
        await Task.CompletedTask;
    }

    private static Func<
        SearchQuery,
        CancellationToken,
        Task<IReadOnlyList<SearchHit>>
    > TenantRows(Script script) =>
        (query, _) =>
        {
            // The provider's scope: the accessor holds what the initializer
            // set, and an empty one throws instead of matching every tenant.
            TenantAccessor accessor =
                script.Services!.GetRequiredService<TenantAccessor>();
            return Task.FromResult<IReadOnlyList<SearchHit>>([
                Hit("order", accessor.Tenant, 0.5),
            ]);
        };

    private static async Task Eventually(Func<bool> condition)
    {
        for (int attempt = 0; attempt < 200 && !condition(); attempt++)
        {
            await Task.Delay(25);
        }
        Assert.True(condition());
    }
}

// Request state a provider scope does not inherit; empty fails closed.
internal sealed class TenantAccessor
{
    public string Tenant
    {
        get =>
            field
            ?? throw new InvalidOperationException("No tenant: fail closed.");
        set;
    }
}

internal sealed class TenantInitializer : ISearchProviderScopeInitializer
{
    public ValueTask InitializeAsync(
        IServiceProvider services,
        WorkScope scope,
        SearchCaller caller,
        CancellationToken cancellationToken
    )
    {
        services.GetRequiredService<TenantAccessor>().Tenant = scope.Tenant;
        return ValueTask.CompletedTask;
    }
}

internal sealed class FailingInitializer : ISearchProviderScopeInitializer
{
    public ValueTask InitializeAsync(
        IServiceProvider services,
        WorkScope scope,
        SearchCaller caller,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("initializer-secret");
}
