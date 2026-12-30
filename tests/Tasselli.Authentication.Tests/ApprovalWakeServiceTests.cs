using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.Net;

namespace Tasselli.Integrations.Tests;

// The hosted service that hands the queued wake-ups to a waker, and the waker
// that calls a relay. The meter is process wide, so these tests run alone.
[Collection(AccessMetricsCollection.Name)]
public sealed class ApprovalWakeServiceTests
{
    private const string Relay = "https://relay.example.com";

    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(60);
    private static readonly string Handle = AuthenticationRules.Token();

    [Theory]
    [InlineData(WakeOutcome.Sent, "sent")]
    [InlineData(WakeOutcome.Asleep, "asleep")]
    [InlineData(WakeOutcome.Limited, "limited")]
    public async Task AWakeUpIsHandedOverOnceWithTheSecondsLeft(
        WakeOutcome outcome,
        string counted
    )
    {
        var waker = new FakeWaker((_, _) => ValueTask.FromResult(outcome));
        await using Host host = await Host.StartAsync(waker);

        host.Add(TimeSpan.FromSeconds(119.9));

        await host.CountedAsync("wakes " + counted);
        Assert.Equal([(Handle, TimeSpan.FromSeconds(119))], waker.Asked);
    }

    [Fact]
    public async Task AWakeUpWithLessThanTenSecondsLeftIsSkipped()
    {
        var waker = new FakeWaker(
            (_, _) => ValueTask.FromResult(WakeOutcome.Sent)
        );
        await using Host host = await Host.StartAsync(waker);

        host.Add(TimeSpan.FromSeconds(9.9));
        await host.CountedAsync("wakes expired");
        host.Add(TimeSpan.FromSeconds(10));
        await host.CountedAsync("wakes expired", "wakes sent");

        Assert.Equal(TimeSpan.FromSeconds(10), Assert.Single(waker.Asked).Left);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailureIsTriedOnceMoreAndNamesNoHandle(bool recovers)
    {
        int calls = 0;
        var waker = new FakeWaker(
            (handle, _) =>
                Interlocked.Increment(ref calls) == 1
                    ? throw new InvalidOperationException("for " + handle)
                    : ValueTask.FromResult(
                        recovers ? WakeOutcome.Sent : WakeOutcome.Failed
                    )
        );
        await using Host host = await Host.StartAsync(waker);

        host.Add(TimeSpan.FromMinutes(1));

        await host.CountedAsync(recovers ? "wakes sent" : "wakes failed");
        Assert.Equal(2, waker.Asked.Count);
        Assert.Contains(host.Sink.Texts, text =>
            text.Contains("System.InvalidOperationException")
        );
        Assert.DoesNotContain(host.Sink.Texts, text => text.Contains(Handle));
    }

    // More of them than are handed over at once, and none looks at its token.
    [Fact]
    public async Task AWakerThatBlocksHoldsUpNeitherTheOthersNorTheStop()
    {
        using var release = new ManualResetEventSlim();
        var cancelled = new CountdownEvent(1);
        var waker = new FakeWaker(
            (handle, token) =>
            {
                if (handle == Handle)
                {
                    return ValueTask.FromResult(WakeOutcome.Sent);
                }
                token.Register(() =>
                {
                    if (!cancelled.IsSet)
                    {
                        cancelled.Signal();
                    }
                });
                release.Wait(Guard, CancellationToken.None);
                return ValueTask.FromResult(WakeOutcome.Sent);
            }
        );
        await using Host host = await Host.StartAsync(
            waker,
            clock: new FastClock()
        );
        try
        {
            for (int blocked = 0; blocked < 4; blocked++)
            {
                host.Add(TimeSpan.FromMinutes(1), AuthenticationRules.Token());
            }
            host.Add(TimeSpan.FromMinutes(1));

            await host.CountedAsync(sent => sent.Contains("wakes sent"));
            Assert.True(cancelled.Wait(Guard, CancellationToken.None));

            host.Add(TimeSpan.FromMinutes(1), AuthenticationRules.Token());
            long started = Stopwatch.GetTimestamp();
            await host.StopAsync();
            Assert.True(Stopwatch.GetElapsedTime(started) < Guard / 2);
        }
        finally
        {
            release.Set();
            cancelled.Dispose();
        }
    }

    [Fact]
    public async Task AWakerOfTheHostHasAScopeOfItsOwnAndReplacesTheRelay()
    {
        var made = new ConcurrentQueue<ScopedWaker>();
        await using Host host = await Host.StartAsync(services =>
            services.AddScoped<IApprovalWaker>(_ =>
            {
                var waker = new ScopedWaker();
                made.Enqueue(waker);
                return waker;
            })
        );

        host.Add(TimeSpan.FromMinutes(1));
        await host.CountedAsync("wakes sent");
        host.Add(TimeSpan.FromMinutes(1));
        await host.CountedAsync("wakes sent", "wakes sent");

        Assert.Equal(2, made.Count);
        Assert.True(made.First().Disposed);
    }

    // Between the begin and the wake-up.
    [Fact]
    public async Task AHandleTakenAwayOrPausedMeanwhileIsNotWoken()
    {
        var waker = new FakeWaker(
            (_, _) => ValueTask.FromResult(WakeOutcome.Sent)
        );
        var clock = new StrongAuthenticationTests.TestClock();
        await using Host host = await Host.StartAsync(waker, clock);
        foreach (
            Func<
                AuthenticationAccount,
                AuthenticationAccount?
            > change in new Func<
                AuthenticationAccount,
                AuthenticationAccount?
            >[]
            {
                _ => null,
                account => account with { DeviceKeys = [] },
                account =>
                    account with
                    {
                        PushPausedUntil = clock.GetUtcNow().AddMinutes(1),
                    },
            }
        )
        {
            host.Add(TimeSpan.FromMinutes(1), change: change);
        }
        await host.CountedAsync(
            "wakes withdrawn",
            "wakes withdrawn",
            "wakes withdrawn"
        );

        // A pause that is over.
        host.Add(TimeSpan.FromMinutes(1), change: account =>
            account with
            {
                PushPausedUntil = clock.GetUtcNow(),
            }
        );
        await host.CountedAsync(counted => counted.Contains("wakes sent"));

        Assert.Single(waker.Asked);
    }

    // A database driver may report a cancelled call as an error of its own.
    [Fact]
    public async Task AStopIsNoFailure()
    {
        var reading = new TaskCompletionSource();
        var waker = new FakeWaker(
            (_, _) => ValueTask.FromResult(WakeOutcome.Forget)
        );
        var forgetting = new TaskCompletionSource();
        await using Host host = await Host.StartAsync(services =>
            services
                .AddSingleton<IApprovalWaker>(waker)
                .AddScoped<StrongAuthenticationService>(_ =>
                {
                    forgetting.SetResult();
                    reading.Task.Wait(Guard);
                    throw new InvalidOperationException("driver");
                })
        );
        host.Add(TimeSpan.FromMinutes(1));
        await forgetting.Task.WaitAsync(Guard);

        Task stopping = host.StopAsync();
        reading.SetResult();
        await stopping;

        Assert.True(host.Completed);
        Assert.DoesNotContain(host.Sink.Texts, text =>
            text.Contains("InvalidOperationException")
        );
    }

    [Theory]
    [InlineData(202, "{}", WakeOutcome.Sent)]
    [InlineData(404, """{"code":"Relay.UnknownHandle"}""", WakeOutcome.Forget)]
    [InlineData(409, """{"code":"Relay.Asleep"}""", WakeOutcome.Asleep)]
    [InlineData(429, "", WakeOutcome.Limited)]
    public async Task TheRelayIsAskedAndItsAnswerRead(
        int status,
        string body,
        WakeOutcome expected
    )
    {
        using var relay = new FakeRelay(status, body);
        using RelayApprovalWaker waker = relay.Waker();

        Assert.Equal(
            expected,
            await waker.WakeAsync(Handle, TimeSpan.FromSeconds(119), default)
        );

        Assert.Equal(
            [
                $$"""POST {{Relay}}/v1/wake application/json {"handle":"{{Handle}}","expiresIn":119}""",
            ],
            relay.Requests
        );
    }

    // A 404 of a wrong address must not cost the phones their handles.
    [Theory]
    [InlineData(404, "<html>not found</html>")]
    [InlineData(404, """{"code":"Other"}""")]
    [InlineData(404, """{"code":1}""")]
    [InlineData(404, "[]")]
    [InlineData(404, "")]
    [InlineData(409, "{}")]
    [InlineData(200, "{}")]
    [InlineData(302, "")]
    [InlineData(400, """{"code":"Relay.InvalidInput"}""")]
    [InlineData(503, "")]
    public async Task AnyOtherAnswerOfTheRelayIsAFailure(
        int status,
        string body
    )
    {
        using var relay = new FakeRelay(status, body);
        using RelayApprovalWaker waker = relay.Waker();

        HttpRequestException error =
            await Assert.ThrowsAsync<HttpRequestException>(async () =>
                await waker.WakeAsync(
                    Handle,
                    TimeSpan.FromSeconds(119),
                    default
                )
            );

        Assert.Equal((HttpStatusCode)status, error.StatusCode);
        Assert.DoesNotContain(Handle, error.ToString());
    }

    [Theory]
    [InlineData("https://127.0.0.1")]
    [InlineData("https://10.0.0.1")]
    [InlineData("https://169.254.169.254")]
    [InlineData("https://localhost")]
    public async Task TheRelayIsNeverAnAddressOfTheInternalNetwork(string relay)
    {
        using var waker = new RelayApprovalWaker(
            Microsoft.Extensions.Options.Options.Create(
                new ApprovalPushOptions { Relay = relay }
            )
        );

        await Assert.ThrowsAsync<GuardedDestinationException>(async () =>
            await waker.WakeAsync(Handle, TimeSpan.FromMinutes(1), default)
        );
    }

    [Fact]
    public async Task TheCallOfTheRelayIsGuardedAndCarriesNoTrace()
    {
        using var relay = new FakeRelay(202, "{}");
        using RelayApprovalWaker waker = relay.Waker(Relay + ":9443");

        await waker.WakeAsync(Handle, TimeSpan.FromMinutes(1), default);

        GuardedHttpOptions guard = relay.Guard!;
        Assert.True(guard.RequireHttps);
        Assert.Equal(9443, Assert.Single(guard.AllowedPorts));
        Assert.Equal(GuardedPrivateNetwork.Refuse, guard.PrivateNetwork);
        Assert.True(guard.SuppressActivityHeaders);
        Assert.Equal(TimeSpan.FromSeconds(3), guard.Timeout);
    }

    // The registration of a host, less the identity it wakes for.
    private sealed class Host : IAsyncDisposable
    {
        private readonly ServiceProvider _provider;
        private readonly ApprovalWakeService _service;
        private readonly TimeProvider _clock;

        public TelemetrySink Sink { get; } = new();
        public WakeStore Store { get; } = new();

        private Host(Action<IServiceCollection> waker, TimeProvider clock)
        {
            _clock = clock;
            var services = new ServiceCollection();
            services.AddSingleton(clock);
            services.AddLogging(logging =>
                logging.SetMinimumLevel(LogLevel.Trace).AddProvider(Sink)
            );
            services.AddSingleton<IStrongAuthenticationStore>(Store);
            services.AddTasselliApprovalPush(options => options.Relay = Relay);
            waker(services);
            _provider = services.BuildServiceProvider();
            _service = _provider
                .GetServices<IHostedService>()
                .OfType<ApprovalWakeService>()
                .Single();
        }

        public static Task<Host> StartAsync(
            FakeWaker waker,
            TimeProvider? clock = null
        ) =>
            StartAsync(
                services => services.AddSingleton<IApprovalWaker>(waker),
                clock
            );

        public static async Task<Host> StartAsync(
            Action<IServiceCollection> waker,
            TimeProvider? clock = null
        )
        {
            var host = new Host(
                waker,
                clock ?? new StrongAuthenticationTests.TestClock()
            );
            await host._service.StartAsync(default);
            return host;
        }

        // Queued for a person whose phone has the handle, or changed so.
        public void Add(
            TimeSpan left,
            string? handle = null,
            Func<AuthenticationAccount, AuthenticationAccount?>? change = null
        )
        {
            var subject = new AuthenticationSubject("cloud", Guid.NewGuid());
            AuthenticationAccount account = AuthenticationRules.Empty(
                subject
            ) with
            {
                DeviceKeys =
                [
                    new("id", "n", "k", "a", "ios", default)
                    {
                        PushHandle = handle ?? Handle,
                    },
                ],
            };
            Store.Accounts[subject] = change is null
                ? account
                : change(account);
            Assert.True(
                _provider
                    .GetRequiredService<ApprovalWakeQueue>()
                    .TryAdd(
                        new(
                            subject,
                            handle ?? Handle,
                            _clock.GetUtcNow() + left
                        )
                    )
            );
        }

        public Task CountedAsync(params string[] expected) =>
            CountedAsync(counted => counted.SequenceEqual(expected));

        public async Task CountedAsync(Func<string[], bool> expected)
        {
            long started = Stopwatch.GetTimestamp();
            while (!expected([.. Sink.Counted]))
            {
                Assert.True(
                    Stopwatch.GetElapsedTime(started) < Guard,
                    string.Join(", ", Sink.Counted)
                );
                await Task.Delay(10);
            }
        }

        public bool Completed => _service.ExecuteTask!.IsCompletedSuccessfully;

        public Task StopAsync() => _service.StopAsync(default);

        public async ValueTask DisposeAsync()
        {
            await StopAsync();
            await _provider.DisposeAsync();
            Sink.Dispose();
        }
    }

    // Reads of the account and nothing else.
    private sealed class WakeStore : IStrongAuthenticationStore
    {
        public ConcurrentDictionary<
            AuthenticationSubject,
            AuthenticationAccount?
        > Accounts { get; } = new();

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult(Accounts[subject]);

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class FakeWaker(
        Func<string, CancellationToken, ValueTask<WakeOutcome>> answer
    ) : IApprovalWaker
    {
        public ConcurrentQueue<(string Handle, TimeSpan Left)> Asked { get; } =
            new();

        public ValueTask<WakeOutcome> WakeAsync(
            string handle,
            TimeSpan expiresIn,
            CancellationToken cancellationToken
        )
        {
            Asked.Enqueue((handle, expiresIn));
            return answer(handle, cancellationToken);
        }
    }

    private sealed class ScopedWaker : IApprovalWaker, IDisposable
    {
        public bool Disposed { get; private set; }

        public ValueTask<WakeOutcome> WakeAsync(
            string handle,
            TimeSpan expiresIn,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(WakeOutcome.Sent);

        public void Dispose() => Disposed = true;
    }

    private sealed class FakeRelay(int status, string body) : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        public GuardedHttpOptions? Guard { get; private set; }

        public RelayApprovalWaker Waker(string relay = Relay) =>
            new(
                Microsoft.Extensions.Options.Options.Create(
                    new ApprovalPushOptions { Relay = relay }
                ),
                guard =>
                {
                    Guard = guard;
                    return new HttpClient(this);
                }
            );

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            Requests.Add(
                request.Method
                    + " "
                    + request.RequestUri
                    + " "
                    + request.Content!.Headers.ContentType!.MediaType
                    + " "
                    + await request.Content.ReadAsStringAsync(cancellationToken)
            );
            return new((HttpStatusCode)status)
            {
                Content = new StringContent(body),
            };
        }
    }

    // Its timers end fifty times sooner.
    private sealed class FastClock : TimeProvider
    {
        public override ITimer CreateTimer(
            TimerCallback callback,
            object? state,
            TimeSpan dueTime,
            TimeSpan period
        ) =>
            base.CreateTimer(
                callback,
                state,
                dueTime > TimeSpan.Zero ? dueTime / 50 : dueTime,
                period
            );
    }
}
