using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Testing;

namespace Tasselli.Calendars.Tests;

// The source of the access tokens, over a store and a renewal that a test
// plays.
public sealed class CalendarTokenTests
{
    private const string Account = "account-canary";
    private const CalendarCapability All =
        CalendarCapability.Read | CalendarCapability.ListCalendars;

    [Fact]
    public async Task A_token_serves_one_connection_until_it_is_due()
    {
        var played = new Played();
        CalendarAccessToken first = await played.GetAsync();
        Assert.Equal("token-1", first.Reveal());
        Assert.Equal(
            (Sample.Connection, null, 7L, CalendarProvider.Google, All),
            (
                first.ConnectionId,
                first.DatabaseIndex,
                first.Revision,
                first.Provider,
                first.Covers
            )
        );
        Assert.Same(first, await played.GetAsync());

        // Another database has another connection of the same id.
        CalendarAccessToken other = await played.GetAsync(
            Played.Connection with
            {
                DatabaseIndex = 3,
            }
        );
        Assert.Equal("token-2", other.Reveal());
        Assert.Equal((short)3, other.DatabaseIndex);

        played.Clock.Now += TimeSpan.FromMinutes(59.5);
        Assert.Equal("token-3", (await played.GetAsync()).Reveal());
    }

    // The new token is asked for early, and the old one serves meanwhile.
    [Fact]
    public async Task A_token_is_refreshed_before_it_expires()
    {
        var played = new Played();
        await played.GetAsync();
        played.Clock.Now += TimeSpan.FromMinutes(56);
        Assert.Equal("token-1", (await played.GetAsync()).Reveal());
        await played.UntilAsync(async () =>
            (await played.GetAsync()).Reveal() == "token-2"
        );
        Assert.Equal(2, played.Renewals);
    }

    [Fact]
    public async Task Callers_share_one_request_and_leave_it_alone()
    {
        var played = new Played();
        var answer = new TaskCompletionSource();
        played.During = () => answer.Task;
        using var gone = new CancellationTokenSource();
        Task<CalendarAccessToken> leaves = played.GetAsync(token: gone.Token);
        Task<CalendarAccessToken>[] stay =
        [
            .. Enumerable.Range(0, 5).Select(_ => played.GetAsync()),
        ];
        await gone.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => leaves);
        answer.SetResult();
        Assert.All(await Task.WhenAll(stay), token =>
            Assert.Equal("token-1", token.Reveal())
        );
        Assert.Equal(1, played.Renewals);
    }

    // The ambient user or tenant of the first caller is not that of the others.
    [Fact]
    public async Task The_request_does_not_see_the_context_of_its_caller()
    {
        var played = new Played();
        var ambient = new AsyncLocal<string?> { Value = "tenant" };
        string? seen = "never asked";
        played.During = () =>
        {
            seen = ambient.Value;
            return Task.CompletedTask;
        };
        await played.GetAsync();
        Assert.Null(seen);
    }

    [Fact]
    public async Task A_new_revision_never_gets_the_old_token()
    {
        var played = new Played();
        await played.GetAsync();
        CalendarConnection next = Played.Connection with { Revision = 8 };
        Assert.Equal("token-2", (await played.GetAsync(next)).Reveal());
        Assert.Equal(8, (await played.GetAsync(next)).Revision);

        // The snapshot of before the change.
        await FailsAsync(played, CalendarFailure.Unavailable);
        Assert.Equal(2, played.Renewals);
    }

    [Fact]
    public async Task A_request_of_the_old_revision_answers_nobody()
    {
        var played = new Played();
        var asked = new TaskCompletionSource();
        var answer = new TaskCompletionSource();
        played.During = () =>
        {
            asked.SetResult();
            return answer.Task;
        };
        Task<CalendarAccessToken> old = played.GetAsync();
        await asked.Task;
        played.During = null;
        CalendarConnection next = Played.Connection with { Revision = 8 };
        CalendarAccessToken token = await played.GetAsync(next);
        answer.SetResult();
        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                old
        );
        Assert.Equal(CalendarFailure.Unavailable, error.Failure);
        Assert.Same(token, await played.GetAsync(next));
    }

    // Also when the host forgot to raise the revision.
    [Fact]
    public async Task A_connection_of_another_account_or_provider_gets_no_token()
    {
        var played = new Played();
        await played.GetAsync();
        foreach (
            CalendarConnection wrong in new[]
            {
                Played.Connection with
                {
                    AccountId = "another",
                },
                Played.Connection with
                {
                    AccountId = null,
                },
                Played.Connection with
                {
                    AccountId = "",
                },
                Played.Connection with
                {
                    Provider = CalendarProvider.MicrosoftGraph,
                },
            }
        )
        {
            await FailsAsync(
                played,
                CalendarFailure.InvalidConfiguration,
                wrong
            );
        }
        Assert.Equal("token-4", (await played.GetAsync()).Reveal());
    }

    [Fact]
    public async Task A_refused_token_is_dropped_and_no_other()
    {
        var played = new Played();
        CalendarAccessToken first = await played.GetAsync();
        played.Source.Invalidate(first);
        CalendarAccessToken second = await played.GetAsync();
        Assert.Equal("token-2", second.Reveal());
        played.Source.Invalidate(first);
        Assert.Same(second, await played.GetAsync());
    }

    // A token of Microsoft can do more than the consent that is stored.
    [Theory]
    [InlineData(All, false)]
    [InlineData(CalendarCapability.Publish, true)]
    [InlineData(All | CalendarCapability.Publish, true)]
    public async Task Only_a_consent_to_publish_gives_a_token_for_it(
        CalendarCapability consented,
        bool publishes
    )
    {
        var played = new Played
        {
            Find = _ => Played.Grant with { Capabilities = consented },
        };
        CalendarAccessToken token = await played.GetAsync();
        Assert.Equal(consented, token.Covers);
        AssertCovers(CalendarCapability.Publish, publishes);
        AssertCovers(
            CalendarCapability.Read,
            consented.HasFlag(CalendarCapability.Read)
        );
        CalendarException other = Assert.Throws<CalendarException>(() =>
            token.RequireFor(
                Played.Connection with
                {
                    Revision = 8,
                },
                CalendarCapability.Publish
            )
        );
        Assert.Equal(CalendarFailure.InvalidConfiguration, other.Failure);

        void AssertCovers(CalendarCapability capability, bool covered)
        {
            if (covered)
            {
                token.RequireFor(Played.Connection, capability);
                return;
            }
            CalendarException error = Assert.Throws<CalendarException>(() =>
                token.RequireFor(Played.Connection, capability)
            );
            Assert.Equal(CalendarFailure.AuthenticationRequired, error.Failure);
        }
    }

    [Theory]
    [InlineData("none")]
    [InlineData("ended")]
    public async Task Without_a_consent_the_person_has_to_connect(
        string consent
    )
    {
        var played = new Played();
        played.Find = _ =>
            consent == "none"
                ? null
                : Played.Grant with
                {
                    EndedAt = played.Clock.Now,
                };
        await FailsAsync(played, CalendarFailure.AuthenticationRequired);
        Assert.Equal(0, played.Renewals);
    }

    [Theory]
    [InlineData(true, CalendarFailure.AuthenticationRequired)]
    [InlineData(false, CalendarFailure.Unavailable)]
    public async Task An_end_is_told_from_a_consent_that_came_in_between(
        bool ended,
        CalendarFailure expected
    )
    {
        var played = new Played
        {
            Failure = new(CalendarFailure.AuthenticationRequired),
        };
        played.Find = read =>
            read > 1 && ended
                ? Played.Grant with
                {
                    EndedAt = played.Clock.Now,
                }
                : Played.Grant;
        await FailsAsync(played, expected);
    }

    // The refresh that comes early finds the end: the token it was to replace
    // has not expired, and is not used either.
    [Fact]
    public async Task A_consent_found_ended_takes_its_token_along()
    {
        var played = new Played();
        await played.GetAsync();
        played.Clock.Now += TimeSpan.FromMinutes(56);
        played.Failure = new(CalendarFailure.AuthenticationRequired);
        played.Find = read =>
            read == 2
                ? Played.Grant
                : Played.Grant with
                {
                    EndedAt = played.Clock.Now,
                };
        await played.UntilAsync(async () =>
        {
            try
            {
                await played.GetAsync();
                return false;
            }
            catch (CalendarException error)
            {
                Assert.Equal(
                    CalendarFailure.AuthenticationRequired,
                    error.Failure
                );
                return true;
            }
        });
    }

    [Fact]
    public async Task A_grant_of_another_row_or_a_store_that_fails_is_not_used()
    {
        var played = new Played();
        foreach (
            Func<int, CalendarGrant?> find in new Func<int, CalendarGrant?>[]
            {
                _ => Played.Grant with { ConnectionId = "CONNECTION" },
                _ => Played.Grant with { DatabaseIndex = 1 },
                _ =>
                    Played.Grant with
                    {
                        Capabilities = CalendarCapability.Read,
                    },
                _ => Played.Grant with { ProtectedPayload = null },
                _ => throw new IOException("canary"),
                _ =>
                    throw new CalendarException(
                        CalendarFailure.AuthenticationRequired
                    ),
            }
        )
        {
            played.Find = find;
            await FailsAsync(played, CalendarFailure.Unavailable);
        }
        Assert.Equal(0, played.Renewals);
    }

    [Fact]
    public async Task A_provider_that_asks_to_wait_is_not_asked_before()
    {
        var played = new Played
        {
            Failure = new(
                CalendarFailure.Throttled,
                TimeSpan.FromSeconds(90),
                429
            ),
        };
        await FailsAsync(played, CalendarFailure.Throttled);
        played.Clock.Now += TimeSpan.FromSeconds(30);
        CalendarException error = await FailsAsync(
            played,
            CalendarFailure.Throttled
        );
        Assert.Equal(TimeSpan.FromSeconds(60), error.RetryAfter);
        Assert.Equal(429, error.StatusCode);
        Assert.Equal(1, played.Renewals);

        played.Failure = null;
        played.Clock.Now += TimeSpan.FromSeconds(60);
        Assert.Equal("token-2", (await played.GetAsync()).Reveal());
    }

    [Fact]
    public async Task The_least_recently_used_connection_leaves_first()
    {
        var played = new Played(options => options.MaximumConnections = 2);
        static CalendarConnection One(string id) =>
            Played.Connection with
            {
                Id = id,
            };
        CalendarAccessToken a = await played.GetAsync(One("a"));
        await played.GetAsync(One("b"));
        Assert.Same(a, await played.GetAsync(One("a")));
        await played.GetAsync(One("c"));
        Assert.Same(a, await played.GetAsync(One("a")));
        Assert.Equal("token-4", (await played.GetAsync(One("b"))).Reveal());
    }

    [Fact]
    public async Task Nothing_private_is_printed()
    {
        var played = new Played();
        CalendarAccessToken token = await played.GetAsync();
        object[] printed =
        [
            token,
            played.Source,
            Played.Connection,
            Played.Grant,
            new CalendarRenewal(
                CalendarProvider.Google,
                Account,
                All,
                "token-canary",
                default
            ),
        ];
        Assert.All(printed, item =>
        {
            Assert.DoesNotContain("canary", item.ToString());
            Assert.DoesNotContain(" = ", item.ToString());
            Assert.DoesNotContain("token-1", item.ToString());
        });
    }

    [Fact]
    public async Task The_start_needs_every_part()
    {
        await RunAsync(_ => { });
        foreach (
            Type part in new[]
            {
                typeof(ICalendarGrantRenewal),
                typeof(ICalendarGrantStore),
                typeof(ISecretProtector),
                typeof(IOidcClientSecretSource),
            }
        )
        {
            OptionsValidationException error =
                await Assert.ThrowsAsync<OptionsValidationException>(() =>
                    RunAsync(services => services.RemoveAll(part))
                );
            Assert.Contains(
                "needs AddTasselliCalendarProviders",
                error.Message
            );
        }
        foreach (
            Action<CalendarTokenOptions> change in new Action<CalendarTokenOptions>[]
            {
                options => options.MaximumConnections = 0,
                options => options.MaximumConnections = 100_001,
                options => options.TimeoutMilliseconds = 999,
                options => options.TimeoutMilliseconds = 60_001,
                options => options.RefreshBeforeExpiry = TimeSpan.Zero,
                options => options.RefreshBeforeExpiry = TimeSpan.FromHours(1),
            }
        )
        {
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                RunAsync(services => services.Configure(change))
            );
        }
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection()
                .AddTasselliCalendarTokens()
                .AddTasselliCalendarTokens()
        );

        static async Task RunAsync(Action<IServiceCollection> change)
        {
            var played = new Played();
            HostApplicationBuilder builder =
                Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(
                    new()
                );
            played.Register(builder.Services);
            change(builder.Services);
            using IHost host = builder.Build();
            await host.StartAsync();
            await host.StopAsync();
        }
    }

    private static async Task<CalendarException> FailsAsync(
        Played played,
        CalendarFailure expected,
        CalendarConnection? connection = null
    )
    {
        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                played.GetAsync(connection)
        );
        Assert.Equal(expected, error.Failure);
        Assert.DoesNotContain("canary", error.ToString());
        return error;
    }

    private sealed class Played
        : ICalendarGrantStore,
            ICalendarGrantRenewal,
            ISecretProtector,
            IOidcClientSecretSource
    {
        private int _reads;
        private int _renewals;

        public static CalendarConnection Connection { get; } =
            new(Sample.Connection, 7, CalendarProvider.Google, All)
            {
                AccountId = Account,
            };

        public static CalendarGrant Grant { get; } =
            new(
                Sample.Connection,
                null,
                1,
                "google-calendar",
                new('a', 64),
                All,
                Sample.From,
                null,
                "payload-canary"
            );

        public ManualClock Clock { get; } = new(Sample.From);
        public ICalendarTokenSource Source { get; }
        public int Renewals => _renewals;

        // The grant of each read, counted from 1.
        public Func<int, CalendarGrant?>? Find { get; set; }
        public Func<Task>? During { get; set; }
        public CalendarException? Failure { get; set; }

        public Played(Action<CalendarTokenOptions>? configure = null)
        {
            var services = new ServiceCollection();
            Register(services, configure);
            Source = services
                .BuildServiceProvider(validateScopes: true)
                .GetRequiredService<ICalendarTokenSource>();
        }

        public void Register(
            IServiceCollection services,
            Action<CalendarTokenOptions>? configure = null
        ) =>
            services
                .AddSingleton<TimeProvider>(Clock)
                .AddScoped<ICalendarGrantStore>(_ => this)
                .AddScoped<ICalendarGrantRenewal>(_ => this)
                .AddScoped<ISecretProtector>(_ => this)
                .AddScoped<IOidcClientSecretSource>(_ => this)
                .AddTasselliCalendarTokens(configure);

        public Task<CalendarAccessToken> GetAsync(
            CalendarConnection? connection = null,
            CancellationToken token = default
        ) => Source.GetAsync(connection ?? Connection, token);

        public async Task UntilAsync(Func<Task<bool>> done)
        {
            using var guard = new CancellationTokenSource(
                TimeSpan.FromMinutes(1)
            );
            while (!await done())
            {
                await Task.Delay(5, guard.Token);
            }
        }

        public Task<CalendarGrant?> FindAsync(
            string connectionId,
            short? databaseIndex,
            CancellationToken cancellationToken
        )
        {
            int read = Interlocked.Increment(ref _reads);
            return Task.FromResult(
                Find is { } find
                    ? find(read)
                    : Grant with
                    {
                        ConnectionId = connectionId,
                        DatabaseIndex = databaseIndex,
                    }
            );
        }

        public async Task<CalendarRenewal> RenewAsync(
            CalendarGrant grant,
            CancellationToken cancellationToken
        )
        {
            int count = Interlocked.Increment(ref _renewals);
            if (During is { } during)
            {
                await during();
            }
            return Failure is null
                ? new(
                    CalendarProvider.Google,
                    Account,
                    grant.Capabilities,
                    "token-" + count,
                    Clock.Now.AddHours(1)
                )
                : throw Failure;
        }

        public Task<bool> TryRenewAsync(
            CalendarGrant grant,
            string protectedPayload,
            DateTimeOffset renewedAt,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryEndAsync(
            CalendarGrant grant,
            DateTimeOffset endedAt,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public string Protect(SecretProtectionScope scope, string plaintext) =>
            throw new NotSupportedException();

        public string Unprotect(
            SecretProtectionScope scope,
            string ciphertext
        ) => throw new NotSupportedException();

        public Task<string> GetAsync(
            string providerId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
