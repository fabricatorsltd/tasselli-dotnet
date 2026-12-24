using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Integrations.Tests;

// What reaches the IRequestRefusalObserver instances: once per session,
// endpoint, code and reason in a clock hour, whatever an observer does.
public sealed class RequestRefusalReporterTests
{
    private const string Errors = "tasselli.access.refusal_observer.errors";

    // Above the 2 seconds a request waits, with margin for a slow machine.
    private static readonly TimeSpan Bound = TimeSpan.FromSeconds(10);

    private static readonly DateTimeOffset Start = new(
        2026,
        1,
        5,
        10,
        30,
        0,
        TimeSpan.Zero
    );

    [Fact]
    public async Task ARefusalIsHeldForTheHourAndCountedInTheNextOne()
    {
        var observer = new Recorder();
        var reporter = new RequestRefusalReporter([observer]);
        RequestRefusal refusal = Refusal();

        await reporter.ReportAsync(refusal);
        Assert.Equal(refusal, Assert.Single(observer.Seen));
        Assert.Equal(1, refusal.Count);
        await At(TimeSpan.FromMinutes(1));
        await At(TimeSpan.FromMinutes(29));
        Assert.Single(observer.Seen);

        // 11:00: the one of now and the two held back.
        await At(TimeSpan.FromMinutes(30));
        await At(TimeSpan.FromMinutes(31));
        Assert.Equal([1, 3], observer.Seen.Select(item => item.Count));

        // 13:10: the one held back at 11:01 is older than the hour before.
        await At(TimeSpan.FromMinutes(160));
        Assert.Equal([1, 3, 1], observer.Seen.Select(item => item.Count));

        Task At(TimeSpan after) =>
            reporter.ReportAsync(refusal with { OccurredAt = Start + after });
    }

    [Fact]
    public async Task AClockThatMovesBackReopensNoHour()
    {
        var observer = new Recorder();
        var reporter = new RequestRefusalReporter([observer]);
        RequestRefusal refusal = Refusal();
        await reporter.ReportAsync(refusal);

        await reporter.ReportAsync(
            refusal with
            {
                OccurredAt = Start.AddHours(-3),
            }
        );
        await reporter.ReportAsync(refusal);

        Assert.Single(observer.Seen);
    }

    [Fact]
    public async Task AnotherSessionEndpointCodeOrReasonIsReportedOnItsOwn()
    {
        var observer = new Recorder();
        var reporter = new RequestRefusalReporter([observer]);
        RequestRefusal refusal = Refusal();
        RequestRefusal[] all =
        [
            refusal,
            refusal with
            {
                SessionId = Guid.NewGuid(),
            },
            refusal with
            {
                Endpoint = "HTTP: POST /orders/{id}",
            },
            refusal with
            {
                RoutePattern = "/orders",
            },
            refusal with
            {
                Endpoint = null,
                RoutePattern = null,
            },
            refusal with
            {
                Code = "Authentication.AccessPolicyUnavailable",
                Status = 503,
            },
            refusal with
            {
                Decision = Denied(AccessReason.Block),
            },
        ];

        foreach (RequestRefusal item in all.Concat(all))
        {
            await reporter.ReportAsync(item);
        }

        Assert.Equal(all, observer.Seen);
    }

    // Without the lock two of them would find the key free, or lose a count.
    [Fact]
    public async Task RefusalsThatArriveTogetherGiveOneCall()
    {
        const int together = 8;
        using var barrier = new Barrier(together);
        var observer = new Recorder();
        var reporter = new RequestRefusalReporter([observer]);
        RequestRefusal[] refusals =
        [
            .. Enumerable
                .Range(0, RequestRefusalReporter.MaximumCalls)
                .Select(_ => Refusal()),
        ];

        await Task.WhenAll(
                Enumerable
                    .Range(0, together)
                    .Select(_ =>
                        Task.Factory.StartNew(
                                ReportAll,
                                CancellationToken.None,
                                TaskCreationOptions.LongRunning,
                                TaskScheduler.Default
                            )
                            .Unwrap()
                    )
            )
            .WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(
            refusals.Select(item => item.SessionId).Order(),
            observer.Seen.Select(item => item.SessionId).Order()
        );
        foreach (RequestRefusal refusal in refusals)
        {
            await reporter.ReportAsync(
                refusal with
                {
                    OccurredAt = Start.AddHours(1),
                }
            );
        }
        Assert.All(observer.Seen.Skip(refusals.Length), item =>
            Assert.Equal(together, item.Count)
        );

        // All at the same refusal at once, one refusal after the other.
        Task ReportAll()
        {
            List<Task> reports = [];
            foreach (RequestRefusal refusal in refusals)
            {
                barrier.SignalAndWait();
                reports.Add(reporter.ReportAsync(refusal));
            }
            return Task.WhenAll(reports);
        }
    }

    // An outage of the policy refuses everybody with a 503: its keys have a
    // bound of their own and take no room from the refusals.
    [Fact]
    public async Task PastItsBoundARefusalIsCountedAndNotReported()
    {
        const int keys = 20;
        const int unavailableKeys = 5;
        using var metrics = new AccessMetrics();
        var observer = new Recorder();
        var reporter = new RequestRefusalReporter(
            [observer],
            maximumKeys: keys,
            maximumUnavailableKeys: unavailableKeys
        );
        RequestRefusal refused = Refusal();
        RequestRefusal unavailable = refused with
        {
            Decision = refused.Decision with { Unavailable = true },
            Code = "Authentication.AccessPolicyUnavailable",
            Status = 503,
        };

        await FillAsync(unavailable, unavailableKeys);
        Assert.Empty(metrics.Seen);
        await reporter.ReportAsync(unavailable);
        Assert.Equal([(Errors, "reason=keys")], metrics.Seen);
        await FillAsync(refused, keys);
        Assert.Single(metrics.Seen);
        await reporter.ReportAsync(refused);

        Assert.Equal(
            Enumerable.Repeat((Errors, "reason=keys"), 2),
            metrics.Seen
        );
        Assert.Equal(unavailableKeys + keys, observer.Seen.Count);
        Assert.DoesNotContain(observer.Seen, item =>
            item.SessionId == refused.SessionId
        );

        // The next hour has room again.
        await reporter.ReportAsync(
            unavailable with
            {
                OccurredAt = Start.AddHours(1),
            }
        );
        await reporter.ReportAsync(
            refused with
            {
                OccurredAt = Start.AddHours(1),
            }
        );
        Assert.Equal(
            [503, 403],
            observer
                .Seen.Where(item => item.SessionId == refused.SessionId)
                .Select(item => item.Status)
        );

        async Task FillAsync(RequestRefusal refusal, int count)
        {
            for (int key = 0; key < count; key++)
            {
                await reporter.ReportAsync(
                    refusal with
                    {
                        SessionId = Guid.NewGuid(),
                    }
                );
            }
        }
    }

    // On threads of the pool the blocked calls would starve it, and the waits
    // would end long after their limit.
    [Fact]
    public async Task PastTheCallsInFlightARefusalIsSkippedAndTriedAgain()
    {
        using var metrics = new AccessMetrics();
        using var release = new ManualResetEventSlim();
        int calls = 0;
        int pooled = 0;
        var healthy = new Recorder();
        var reporter = new RequestRefusalReporter([
            new Scripted(_ =>
            {
                Interlocked.Increment(ref calls);
                if (Thread.CurrentThread.IsThreadPoolThread)
                {
                    Interlocked.Increment(ref pooled);
                }
                release.Wait(CancellationToken.None);
                return Task.CompletedTask;
            }),
            healthy,
        ]);
        RequestRefusal refusal = Refusal();

        await Task.WhenAll(
                Enumerable
                    .Range(0, RequestRefusalReporter.MaximumCalls)
                    .Select(_ =>
                        reporter.ReportAsync(
                            refusal with
                            {
                                SessionId = Guid.NewGuid(),
                            }
                        )
                    )
            )
            .WaitAsync(Bound);
        Assert.Equal(0, pooled);
        Assert.Equal(
            Enumerable.Repeat(
                (Errors, "reason=timeout"),
                RequestRefusalReporter.MaximumCalls
            ),
            metrics.Seen
        );

        // The waits have ended and the calls have not: they keep their places,
        // and the other observer is told as ever.
        await reporter.ReportAsync(refusal);
        await reporter.ReportAsync(refusal);
        Assert.Equal(RequestRefusalReporter.MaximumCalls, calls);
        Assert.Equal(
            Enumerable.Repeat((Errors, "reason=busy"), 2),
            metrics.Seen.Skip(RequestRefusalReporter.MaximumCalls)
        );
        Assert.Single(healthy.Seen, item =>
            item.SessionId == refusal.SessionId
        );

        // The refusal that was skipped is not held for the hour.
        release.Set();
        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        while (Volatile.Read(ref calls) == RequestRefusalReporter.MaximumCalls)
        {
            await reporter.ReportAsync(refusal);
            await Task.Delay(10, guard.Token);
        }
        await reporter.ReportAsync(refusal);
        Assert.Equal(RequestRefusalReporter.MaximumCalls + 1, calls);
    }

    [Fact]
    public async Task AnObserverThatThrowsIsCountedOnceAndStopsNoOther()
    {
        using var metrics = new AccessMetrics();
        var errors = new ConcurrentQueue<(string, string)>();
        var observer = new Recorder();
        var reporter = new RequestRefusalReporter(
            [
                new Scripted(_ => throw new InvalidOperationException("now")),
                new Scripted(async _ =>
                {
                    await Task.Yield();
                    throw new StrongAuthenticationException("later");
                }),
                new Scripted(_ => null!),
                observer,
            ],
            (name, error) => errors.Enqueue((name, error.GetType().Name))
        );
        RequestRefusal refusal = Refusal();

        await reporter.ReportAsync(refusal);
        await reporter.ReportAsync(refusal);

        Assert.Single(observer.Seen);
        Assert.Equal(
            [
                (nameof(Scripted), nameof(InvalidOperationException)),
                (nameof(Scripted), nameof(NullReferenceException)),
                (nameof(Scripted), nameof(StrongAuthenticationException)),
            ],
            errors.Order()
        );
        Assert.Equal(
            Enumerable.Repeat((Errors, "reason=failed"), 3),
            metrics.Seen
        );
    }

    // One after the other, the first would wait for the second until its limit.
    [Fact]
    public async Task TheObserversRunSideBySide()
    {
        using var metrics = new AccessMetrics();
        var second = new TaskCompletionSource();
        var reporter = new RequestRefusalReporter([
            new Scripted(_ => second.Task),
            new Scripted(_ =>
            {
                second.SetResult();
                return Task.CompletedTask;
            }),
        ]);

        await reporter.ReportAsync(Refusal());

        Assert.Empty(metrics.Seen);
    }

    // The one that blocks its thread, the one that ignores its token and the
    // one that waits for it.
    [Fact]
    public async Task AnObserverThatHangsIsLeftBehindAfterTheLimit()
    {
        using var metrics = new AccessMetrics();
        using var release = new ManualResetEventSlim();
        var never = new TaskCompletionSource();
        var cancelled = new TaskCompletionSource();
        var observer = new Recorder();
        var reporter = new RequestRefusalReporter([
            new Scripted(_ =>
            {
                release.Wait(CancellationToken.None);
                return Task.CompletedTask;
            }),
            new Scripted(_ => never.Task),
            new Scripted(async token =>
            {
                try
                {
                    await Task.Delay(Timeout.Infinite, token);
                }
                finally
                {
                    cancelled.SetResult();
                }
            }),
            observer,
        ]);

        await reporter.ReportAsync(Refusal()).WaitAsync(Bound);

        Assert.Single(observer.Seen);
        await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(
            Enumerable.Repeat((Errors, "reason=timeout"), 3),
            metrics.Seen
        );
        release.Set();
    }

    // Its text can hold what the observer was sending, and a host can log
    // what reaches the event. The event is process wide, so by a mark.
    [Fact]
    public async Task TheLateFailureOfACallLeftBehindIsObserved()
    {
        string mark = Guid.NewGuid().ToString();
        int unobserved = 0;
        void Count(object? sender, UnobservedTaskExceptionEventArgs late)
        {
            if (
                late
                    .Exception.ToString()
                    .Contains(mark, StringComparison.Ordinal)
            )
            {
                Interlocked.Increment(ref unobserved);
            }
        }
        TaskScheduler.UnobservedTaskException += Count;
        try
        {
            // Off the context of the test, the failure ends the call before
            // LeaveBehindAsync returns.
            await Task.Run(() => LeaveBehindAsync(mark));
            for (int pass = 0; pass < 3; pass++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Count;
        }

        Assert.Equal(0, unobserved);
    }

    [Fact]
    public void ARefusalIsRedactedAsText() =>
        Assert.Equal("[request refusal]", Refusal().ToString());

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task LeaveBehindAsync(string mark)
    {
        var late = new TaskCompletionSource();
        var reporter = new RequestRefusalReporter([
            new Scripted(_ => late.Task),
        ]);
        await reporter.ReportAsync(Refusal());
        // The wait lets go of the call only after it has resumed this method,
        // and until then it would observe the failure itself.
        await Task.Delay(100);
        late.SetException(new InvalidOperationException(mark));
    }

    private static RequestRefusal Refusal() =>
        new(
            new("cloud", Guid.NewGuid()),
            Guid.NewGuid(),
            Denied(AccessReason.OutsideZone),
            "Authentication.AccessDenied",
            403,
            Start
        )
        {
            Endpoint = "HTTP: GET /orders/{id}",
            RoutePattern = "/orders/{id}",
        };

    private static AccessDecision Denied(AccessReason reason) =>
        new(AccessOutcome.Deny, null, null, reason, null);

    private sealed class Recorder : IRequestRefusalObserver
    {
        public ConcurrentQueue<RequestRefusal> Seen { get; } = new();

        public Task OnRequestRefusedAsync(
            RequestRefusal refusal,
            CancellationToken cancellationToken
        )
        {
            Seen.Enqueue(refusal);
            return Task.CompletedTask;
        }
    }

    private sealed class Scripted(Func<CancellationToken, Task> call)
        : IRequestRefusalObserver
    {
        public Task OnRequestRefusedAsync(
            RequestRefusal refusal,
            CancellationToken cancellationToken
        ) => call(cancellationToken);
    }
}
