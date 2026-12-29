using System.Data.Common;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Calendars;
using Tasselli.Application.Notifications;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Infrastructure.Calendars;
using Tasselli.Infrastructure.Consents;

namespace Tasselli.Integrations.Tests;

// The record of the calendar that Tasselli created for a connection: who may
// create it, whose it is, and what takes it away.
public sealed class CalendarPublicationStoreTests
{
    private const string Id = "Canary-connection";
    private const string Account = "canary-account";
    private const string Other = "canary-other";
    private static readonly AuthenticationSubject Ada = MailboxGrantFixture.Ada;
    private static readonly AuthenticationSubject Bob = MailboxGrantFixture.Bob;
    private static readonly TimeSpan Tick = TimeSpan.FromTicks(1);

    [Fact]
    public Task A_calendar_is_reserved_completed_and_replaced() =>
        ReserveAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_calendar_is_reserved_completed_and_replaced_on_the_server() =>
        ReserveAsync(server: true);

    [Fact]
    public Task Of_many_callers_one_creates_the_calendar() =>
        RaceAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Of_many_callers_one_creates_the_calendar_on_the_server() =>
        RaceAsync(server: true);

    [Fact]
    public Task A_reservation_expires_and_may_then_lose_its_place() =>
        ExpireAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_reservation_expires_and_may_then_lose_its_place_on_the_server() =>
        ExpireAsync(server: true);

    [Fact]
    public Task A_calendar_belongs_to_the_account_of_its_consent() =>
        AccountAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_calendar_belongs_to_the_account_of_its_consent_on_the_server() =>
        AccountAsync(server: true);

    [Fact]
    public Task An_erasure_removes_the_calendar_with_and_without_a_consent() =>
        EraseAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task An_erasure_removes_the_calendar_with_and_without_a_consent_on_the_server() =>
        EraseAsync(server: true);

    [Fact]
    public Task Nobody_misses_a_reservation_in_progress() =>
        InProgressAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Nobody_misses_a_reservation_in_progress_on_the_server() =>
        InProgressAsync(server: true);

    [Fact]
    public Task The_calendar_follows_the_person_who_connects_the_account() =>
        FollowAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task The_calendar_follows_the_person_who_connects_the_account_on_the_server() =>
        FollowAsync(server: true);

    [Fact]
    public Task A_recovery_keeps_the_calendar_and_a_copy_loses_it() =>
        RecoverAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_recovery_keeps_the_calendar_and_a_copy_loses_it_on_the_server() =>
        RecoverAsync(server: true);

    [Fact]
    public Task A_new_key_takes_away_what_no_consent_can_match() =>
        LoseKeyAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_new_key_takes_away_what_no_consent_can_match_on_the_server() =>
        LoseKeyAsync(server: true);

    // The commit lands and its answer does not: each write finds its own work.
    [Fact]
    public async Task A_lost_answer_of_a_commit_changes_no_answer()
    {
        await using Host host = await Host.CreateAsync(server: false);
        await host.ConnectAsync(Account, Ada);
        host.Lost.Fire = true;
        CalendarPublication reserved = (await host.ReserveAsync())!;
        Assert.False(host.Lost.Fire);
        host.Lost.Fire = true;
        Assert.True(
            await host.Store.TryCompleteAsync(reserved, "first", default)
        );
        Assert.False(host.Lost.Fire);
        CalendarPublication calendar = (await host.FindAsync())!;
        Assert.Equal("first", calendar.CalendarId);
        host.Lost.Fire = true;
        CalendarPublication again = (
            await host.ReserveAsync(replaces: calendar.Version)
        )!;
        Assert.False(host.Lost.Fire);
        host.Lost.Fire = true;
        Assert.True(await host.Store.TryRemoveAsync(again, default));
        Assert.False(host.Lost.Fire);
        Assert.Equal(0, await host.CountAsync());
    }

    [Fact]
    public async Task A_wrong_call_is_refused_and_says_nothing()
    {
        await using Host host = await Host.CreateAsync(server: false);
        await host.ConnectAsync(Account, Ada);
        CalendarPublication reserved = (await host.ReserveAsync())!;
        var errors = new List<Exception>();
        foreach (
            string wrong in new[]
            {
                "",
                " ",
                "canary\n",
                "canary" + new string('x', 1024),
            }
        )
        {
            errors.Add(
                await Assert.ThrowsAsync<ArgumentException>(() =>
                    host.Store.TryCompleteAsync(reserved, wrong, default)
                )
            );
        }
        // A host without tenant databases has no index.
        errors.Add(
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Store.FindAsync(Id, 3, Account, default)
            )
        );
        host.Protector.Fail(typeof(TimeoutException));
        errors.Add(await Assert.ThrowsAnyAsync<Exception>(host.FindAsync));
        errors.Add(
            await Assert.ThrowsAnyAsync<Exception>(() => host.ReserveAsync())
        );
        host.Protector.OnRead = null;

        // The longest id has its place, and the case of an id counts.
        string longest = "C" + new string('x', 1023);
        Assert.True(
            await host.Store.TryCompleteAsync(reserved, longest, default)
        );
        Assert.Equal(longest, (await host.FindAsync())!.CalendarId);
        await using DbContext context = host.CreateDbContext();
        CalendarPublicationRecord row = await context
            .Set<CalendarPublicationRecord>()
            .SingleAsync();
        Assert.DoesNotContain(Account, row.AccountHash);
        Assert.All(
            errors
                .Select(error => error.ToString())
                .Concat(host.Log.Warnings)
                .Append(reserved.ToString())
                .Append(row.ToString())
                .Append(host.Store.ToString()!),
            text =>
                Assert.DoesNotContain(
                    "canary",
                    text,
                    StringComparison.OrdinalIgnoreCase
                )
        );
    }

    private static async Task ReserveAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        // Without a consent there is nothing to reserve for.
        await host.RefusesAsync();
        Assert.Null(await host.ReserveAsync());
        await host.ConnectAsync(Account, Ada);
        Assert.Null(await host.FindAsync());

        CalendarPublication reserved = (await host.ReserveAsync())!;
        Assert.Equal(
            (Id, null, null),
            (reserved.ConnectionId, reserved.DatabaseIndex, reserved.CalendarId)
        );
        Assert.Equal(reserved, await host.FindAsync());
        Assert.Null(await host.ReserveAsync());
        // Its version is no way around the wait.
        Assert.Null(await host.ReserveAsync(replaces: reserved.Version));
        Assert.True(
            await host.Store.TryCompleteAsync(reserved, "First", default)
        );
        Assert.False(
            await host.Store.TryCompleteAsync(reserved, "second", default)
        );
        CalendarPublication first = (await host.FindAsync())!;
        Assert.Equal("First", first.CalendarId);
        Assert.NotEqual(reserved.Version, first.Version);

        // Another connection, told apart by case on every server.
        await Assert.ThrowsAsync<CalendarException>(() =>
            host.Store.FindAsync(Id.ToUpperInvariant(), null, Account, default)
        );

        // However old it is, only its version replaces a calendar.
        host.Clock.Advance(TimeSpan.FromDays(1));
        Assert.Null(await host.ReserveAsync());
        Assert.Null(await host.ReserveAsync(replaces: reserved.Version));
        CalendarPublication second = (
            await host.ReserveAsync(replaces: first.Version)
        )!;
        Assert.Null((await host.FindAsync())!.CalendarId);
        Assert.False(await host.Store.TryRemoveAsync(first, default));

        // The provider refused: the next call need not wait.
        Assert.True(await host.Store.TryRemoveAsync(second, default));
        Assert.Null(await host.FindAsync());
        CalendarPublication third = (await host.ReserveAsync())!;
        Assert.False(
            await host.Store.TryCompleteAsync(second, "second", default)
        );
        Assert.True(await host.Store.TryCompleteAsync(third, "third", default));
        Assert.True(
            await host.Store.TryRemoveAsync((await host.FindAsync())!, default)
        );
        Assert.Equal(0, await host.CountAsync());
    }

    private static async Task RaceAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectAsync(Account, Ada);
        CalendarPublication first = await OneAsync(null);
        host.Clock.Advance(CalendarPublication.ReservedFor);
        CalendarPublication second = await OneAsync(null);
        Assert.False(await host.Store.TryCompleteAsync(first, "1", default));
        Assert.True(await host.Store.TryCompleteAsync(second, "2", default));
        CalendarPublication third = await OneAsync(
            (await host.FindAsync())!.Version
        );

        // A completion that is late against the one that takes its place: one
        // of them wins, and the row is that of the winner.
        host.Clock.Advance(CalendarPublication.ReservedFor);
        Task<bool> late = Task.Run(() =>
            host.Store.TryCompleteAsync(third, "3", default)
        );
        Task<CalendarPublication?> taken = Task.Run(() => host.ReserveAsync());
        await Task.WhenAll(late, taken);
        Assert.NotEqual(await late, await taken is not null);
        Assert.Equal(
            await late ? "3" : null,
            (await host.FindAsync())!.CalendarId
        );

        async Task<CalendarPublication> OneAsync(Guid? replaces)
        {
            using var start = new Barrier(6);
            CalendarPublication?[] answers = await Task.WhenAll(
                Enumerable
                    .Range(0, 6)
                    .Select(_ =>
                        Task.Factory.StartNew(
                                () =>
                                {
                                    start.SignalAndWait();
                                    return host.ReserveAsync(
                                        replaces: replaces
                                    );
                                },
                                CancellationToken.None,
                                TaskCreationOptions.LongRunning,
                                TaskScheduler.Default
                            )
                            .Unwrap()
                    )
            );
            CalendarPublication winner = Assert.Single(answers, answer =>
                answer is not null
            )!;
            Assert.Equal(winner, await host.FindAsync());
            return winner;
        }
    }

    private static async Task ExpireAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectAsync(Account, Ada);
        CalendarPublication dead = (await host.ReserveAsync())!;
        host.Clock.Advance(CalendarPublication.ReservedFor - Tick);
        Assert.Null(await host.ReserveAsync());
        host.Clock.Advance(Tick);
        CalendarPublication next = (await host.ReserveAsync())!;
        Assert.False(await host.Store.TryCompleteAsync(dead, "dead", default));
        Assert.False(await host.Store.TryRemoveAsync(dead, default));

        // Nobody took the place of this one, so its calendar counts.
        host.Clock.Advance(TimeSpan.FromHours(1));
        Assert.True(await host.Store.TryCompleteAsync(next, "slow", default));
        Assert.Equal("slow", (await host.FindAsync())!.CalendarId);
    }

    private static async Task AccountAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectAsync(Account, Ada);
        await host.CreateAsync("mine");
        // A token of another account than the consent reaches nothing.
        await host.RefusesAsync(Other);
        Assert.Null(await host.ReserveAsync(Other));

        // The same account finds it again, but not without a consent.
        await host.DisconnectAsync();
        Assert.Equal(1, await host.CountAsync());
        await host.RefusesAsync();
        Assert.Null(await host.ReserveAsync());
        await host.ConnectAsync(Account, Ada);
        CalendarPublication mine = (await host.FindAsync())!;
        Assert.Equal("mine", mine.CalendarId);

        await host.EndAsync();
        await host.RefusesAsync();
        Assert.Null(await host.ReserveAsync(replaces: mine.Version));
        await host.ConnectAsync(Account, Ada);
        CalendarPublication pending = (
            await host.ReserveAsync(replaces: mine.Version)
        )!;

        // Another account neither uses it nor waits for it.
        await host.DisconnectAsync();
        await host.ConnectAsync(Other, Ada);
        Assert.Null(await host.FindAsync(Other));
        await host.RefusesAsync();
        CalendarPublication other = (await host.ReserveAsync(Other))!;
        Assert.False(
            await host.Store.TryCompleteAsync(pending, "late", default)
        );
        Assert.True(
            await host.Store.TryCompleteAsync(other, "theirs", default)
        );
        Assert.Equal("theirs", (await host.FindAsync(Other))!.CalendarId);
        Assert.Equal(1, await host.CountAsync());
    }

    private static async Task EraseAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectAsync(Account, Ada);
        await host.CreateAsync("mine");
        Assert.Equal(0, (await host.EraseAsync(Bob)).Deleted);
        Assert.NotNull(await host.FindAsync());

        SubjectErasureStoreReport report = await host.EraseAsync(Ada);
        Assert.Equal(
            (SubjectErasureOutcome.Done, 1, 1, 0),
            (
                report.Outcome,
                report.Deleted,
                report.MatchedBySubjectKey,
                report.Pending
            )
        );
        Assert.Equal(0, await host.CountAsync());
        Assert.Null(await host.ReserveAsync());
        Assert.Equal(0, (await host.EraseAsync(Ada)).Deleted);

        // Disconnected before, and with a calendar on its way.
        await host.RevokeAsync();
        await host.ConnectAsync(Account, Ada);
        CalendarPublication reserved = (await host.ReserveAsync())!;
        await host.DisconnectAsync();
        Assert.Equal(1, (await host.EraseAsync(Ada)).Deleted);
        Assert.False(
            await host.Store.TryCompleteAsync(reserved, "late", default)
        );
        Assert.Equal(0, await host.CountAsync());
    }

    // The reservation stops just before it writes. Whoever comes then has to
    // wait for it, or would not see its row.
    private static async Task InProgressAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectAsync(Account, Ada);
        (CalendarPublication? first, CalendarPublication? second) =
            await DuringAsync(() => host.ReserveAsync());
        Assert.NotNull(first);
        Assert.Null(second);

        Assert.True(await host.Store.TryRemoveAsync(first, default));
        (_, SubjectErasureStoreReport report) = await DuringAsync(() =>
            host.EraseAsync(Ada)
        );
        Assert.Equal(1, report.Deleted);
        Assert.Equal(0, await host.CountAsync());

        async Task<(CalendarPublication?, T)> DuringAsync<T>(
            Func<Task<T>> other
        )
        {
            var reached = new TaskCompletionSource();
            var go = new TaskCompletionSource();
            host.Writes.Before = () =>
            {
                reached.SetResult();
                return go.Task;
            };
            Task<CalendarPublication?> reserving = Task.Run(() =>
                host.ReserveAsync()
            );
            await reached.Task.WaitAsync(TimeSpan.FromMinutes(1));
            Task<T> late = Task.Run(other);
            // One that does not wait is done long before.
            await Task.WhenAny(late, Task.Delay(TimeSpan.FromSeconds(1)));
            Assert.False(late.IsCompleted);
            go.SetResult();
            return (await reserving, await late);
        }
    }

    private static async Task FollowAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectAsync(Account, Ada);
        CalendarPublication reserved = (await host.ReserveAsync())!;
        await host.DisconnectAsync();
        await host.ConnectAsync(Account, Bob);
        // It is not in the way of a creation.
        Assert.True(
            await host.Store.TryCompleteAsync(reserved, "shared", default)
        );
        Assert.Equal(0, (await host.EraseAsync(Ada)).Deleted);
        Assert.Equal("shared", (await host.FindAsync())!.CalendarId);
        await host.DisconnectAsync();
        Assert.Equal(1, (await host.EraseAsync(Bob)).Deleted);

        // Also when the reservation was not there yet for the new consent.
        await host.RevokeAsync();
        await host.ConnectAsync(Account, Ada);
        CalendarPublication unseen = (await host.ReserveAsync())!;
        string ada = await host.PersonAsync();
        await host.DisconnectAsync();
        await host.ConnectAsync(Account, Bob);
        await using (DbContext context = host.CreateDbContext())
        {
            await context
                .Set<CalendarPublicationRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.SubjectKey, ada)
                );
        }
        Assert.True(
            await host.Store.TryCompleteAsync(unseen, "unseen", default)
        );
        Assert.Equal(0, (await host.EraseAsync(Ada)).Deleted);
        await host.DisconnectAsync();
        Assert.Equal(1, (await host.EraseAsync(Bob)).Deleted);
        await host.RevokeAsync();

        // That of another account stays with its own person.
        await host.ConnectAsync(Account, Ada);
        await host.CreateAsync("mine");
        await host.DisconnectAsync();
        await host.ConnectAsync(Other, Bob);
        Assert.Equal(0, (await host.EraseAsync(Bob)).Deleted);
        Assert.Equal(1, (await host.EraseAsync(Ada)).Deleted);
    }

    private static async Task RecoverAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectAsync(Account, Ada);
        await host.CreateAsync("mine");
        // As a disconnect: the row alone does nothing.
        await host.RecoverAsync(
            new() { Apply = true, History = [new CalendarDisconnected(Id)] }
        );
        Assert.Equal(1, await host.CountAsync());
        await host.RefusesAsync();
        await host.RevokeAsync();
        await host.ConnectAsync(Account, Ada);
        Assert.Equal("mine", (await host.FindAsync())!.CalendarId);

        foreach (bool apply in new[] { false, true })
        {
            RecoveryStepResult copy = await host.RecoverAsync(
                new() { Apply = apply, Purpose = RecoveryPurpose.Copy }
            );
            Assert.Equal(1, copy.Counts["deleted calendar_publications"]);
            Assert.Equal(apply ? 0 : 1, await host.CountAsync());
        }
    }

    private static async Task LoseKeyAsync(bool server)
    {
        await using Host host = await Host.CreateAsync(server);
        await host.ConnectAsync(Account, Ada);
        await host.CreateAsync("mine");
        // The key alone is gone: the consent still knows its calendar.
        await using (DbContext context = host.CreateDbContext())
        {
            await context
                .Set<CalendarGrantRecord>()
                .Where(row => row.KeyHash == ConsentKeys.RowKey)
                .ExecuteDeleteAsync();
        }
        host.Restart();
        await host.PassAsync();
        Assert.Equal("mine", (await host.FindAsync())!.CalendarId);

        // The two tables emptied, as the guide says for lost keys.
        await using (DbContext context = host.CreateDbContext())
        {
            await context.Set<CalendarRevocationRecord>().ExecuteDeleteAsync();
            await context.Set<CalendarGrantRecord>().ExecuteDeleteAsync();
        }
        host.Restart();
        await host.PassAsync();
        Assert.Equal(0, await host.CountAsync());

        // Later starts leave the new ones alone.
        await host.ConnectAsync(Account, Ada);
        await host.CreateAsync("new");
        host.Restart();
        await host.PassAsync();
        Assert.Equal("new", (await host.FindAsync())!.CalendarId);
    }

    private sealed class Host
        : IDbContextFactory<Publications>,
            IAsyncDisposable
    {
        private readonly DbContextOptionsBuilder<Publications> _builder = new();
        private readonly string? _path;
        private ServiceProvider _services;

        public TestClock Clock { get; } = new();
        public PlayedProtector Protector { get; } = new();
        public PlayedLog Log { get; } = new();
        public LostCommit Lost { get; } = new();
        public PausedWrite Writes { get; } = new();
        public ICalendarPublicationStore Store =>
            _services.GetRequiredService<ICalendarPublicationStore>();

        private Host(bool server)
        {
            if (server)
            {
                TestServer.Use(_builder, "calendar_publications");
            }
            else
            {
                _path = Path.Combine(
                    Path.GetTempPath(),
                    "tasselli-publications-"
                        + Guid.NewGuid().ToString("N")
                        + ".db"
                );
                _builder
                    .UseSqlite($"Data Source={_path};Pooling=False", sqlite =>
                        sqlite.ExecutionStrategy(dependencies => new Retrying(
                            dependencies
                        ))
                    )
                    .AddInterceptors(Lost);
            }
            _builder.AddInterceptors(Writes);
            _services = Build();
        }

        public static async Task<Host> CreateAsync(bool server)
        {
            var host = new Host(server);
            await using Publications context = host.CreateDbContext();
            await context.Database.EnsureCreatedAsync();
            await host.PassAsync();
            return host;
        }

        // Another process on the same database, without the key in memory.
        public void Restart()
        {
            _services.Dispose();
            _services = Build();
        }

        public Publications CreateDbContext() => new(_builder.Options);

        public Task<CalendarPublication?> FindAsync() => FindAsync(Account);

        public Task<CalendarPublication?> FindAsync(string account) =>
            Store.FindAsync(Id, null, account, default);

        // No live consent of this account.
        public async Task RefusesAsync(string account = Account) =>
            Assert.Equal(
                CalendarFailure.AuthenticationRequired,
                (
                    await Assert.ThrowsAsync<CalendarException>(() =>
                        FindAsync(account)
                    )
                ).Failure
            );

        public async Task<string> PersonAsync()
        {
            await using Publications context = CreateDbContext();
            return await context
                .Set<CalendarPublicationRecord>()
                .Select(row => row.SubjectKey)
                .SingleAsync();
        }

        public Task<CalendarPublication?> ReserveAsync(
            string account = Account,
            Guid? replaces = null
        ) => Store.TryReserveAsync(Id, null, account, replaces, default);

        public async Task CreateAsync(string calendar) =>
            Assert.True(
                await Store.TryCompleteAsync(
                    (await ReserveAsync())!,
                    calendar,
                    default
                )
            );

        public async Task ConnectAsync(
            string accountId,
            AuthenticationSubject person
        )
        {
            var account = new ProviderAccountKey(
                "google-calendar",
                "https://accounts.google.com",
                accountId
            );
            await using Publications context = CreateDbContext();
            await _services
                .GetRequiredService<ICalendarGrantWriter>()
                .SaveAsync(
                    new(
                        Id,
                        null,
                        1,
                        person,
                        account,
                        CalendarProvider.Google,
                        "ada@example.test",
                        CalendarCapability.Publish,
                        Clock.Now,
                        new(
                            Id,
                            null,
                            Clock.Now.UtcTicks,
                            account.ProviderId,
                            InboxRealtimeGroups.SubjectKey(person),
                            CalendarCapability.Publish,
                            Clock.Now,
                            null,
                            CalendarGrantSeal.Consents.Protect(
                                Protector,
                                CalendarGrantSeal.Consents.Grant(Id, null),
                                new CalendarGrantSecret(
                                    account,
                                    "client",
                                    ["calendars"],
                                    "canary-token"
                                )
                            )
                        )
                    ),
                    context
                );
            await context.SaveChangesAsync();
        }

        public async Task DisconnectAsync()
        {
            await using Publications context = CreateDbContext();
            Assert.True(
                await _services
                    .GetRequiredService<ICalendarGrantWriter>()
                    .DisconnectAsync(Id, context)
            );
            await context.SaveChangesAsync();
        }

        public async Task EndAsync()
        {
            ICalendarGrantStore grants =
                _services.GetRequiredService<ICalendarGrantStore>();
            Assert.True(
                await grants.TryEndAsync(
                    (await grants.FindAsync(Id, null, default))!,
                    Clock.Now,
                    default
                )
            );
        }

        public async Task<SubjectErasureStoreReport> EraseAsync(
            AuthenticationSubject person
        ) =>
            Assert.Single(
                await _services
                    .GetServices<ISubjectErasureParticipant>()
                    .Single()
                    .EraseAsync(
                        new(new(person, "operator"), Clock.Now),
                        default
                    ),
                store => store.Store == "calendar_publications"
            );

        public async Task<RecoveryStepResult> RecoverAsync(
            FakeRecoveryContext recovery
        )
        {
            await using AsyncServiceScope scope = _services.CreateAsyncScope();
            return await scope
                .ServiceProvider.GetServices<IRecoveryStep>()
                .Single(step => step.Name == "tasselli.calendar-grants")
                .RunAsync(recovery, default);
        }

        // Ends what a disconnect or an erasure left. A consent begun after it
        // is not in its way.
        public async Task RevokeAsync()
        {
            Clock.Advance(ConsentRevocations.Wait);
            await PassAsync();
            Clock.Advance(Tick);
        }

        public Task PassAsync() =>
            _services
                .GetRequiredService<
                    ConsentPass<CalendarGrantRecord, CalendarRevocationRecord>
                >()
                .RunAsync(
                    _services
                        .GetRequiredService<
                            ConsentDatabases<
                                CalendarGrantRecord,
                                CalendarRevocationRecord
                            >
                        >()
                        .Single,
                    default
                );

        public async Task<int> CountAsync()
        {
            await using Publications context = CreateDbContext();
            return await context.Set<CalendarPublicationRecord>().CountAsync();
        }

        public async ValueTask DisposeAsync()
        {
            await _services.DisposeAsync();
            await using (Publications context = CreateDbContext())
            {
                await context.Database.EnsureDeletedAsync();
            }
            if (_path is not null)
            {
                File.Delete(_path);
            }
        }

        private ServiceProvider Build() =>
            new ServiceCollection()
                .AddLogging(logging => logging.AddProvider(Log))
                .AddSingleton<TimeProvider>(Clock)
                .AddSingleton<ISecretProtector>(Protector)
                .AddScoped<IProviderTokenRevocation>(
                    _ => new PlayedRevocation()
                )
                .AddScoped<ICalendarGrantRenewal>(_ =>
                    throw new NotSupportedException()
                )
                .AddSingleton<IDbContextFactory<Publications>>(this)
                .AddTasselliCalendarGrants<Publications>(options =>
                    options.RenewIdleAfter = null
                )
                .BuildServiceProvider(validateScopes: true);
    }

    private sealed class Publications(DbContextOptions<Publications> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliCalendarGrants();
    }

    private sealed class Retrying(ExecutionStrategyDependencies dependencies)
        : ExecutionStrategy(dependencies, 3, TimeSpan.Zero)
    {
        protected override bool ShouldRetryOn(Exception exception) =>
            exception is SqliteException { SqliteErrorCode: 5 };
    }

    private sealed class LostCommit : DbTransactionInterceptor
    {
        public bool Fire { get; set; }

        public override Task TransactionCommittedAsync(
            DbTransaction transaction,
            TransactionEndEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            if (!Fire)
            {
                return Task.CompletedTask;
            }
            Fire = false;
            throw new SqliteException("Injected lost commit answer.", 5);
        }
    }

    // Stops the next save once.
    private sealed class PausedWrite : SaveChangesInterceptor
    {
        private Func<Task>? _before;

        public Func<Task> Before
        {
            set => _before = value;
        }

        public override async ValueTask<
            InterceptionResult<int>
        > SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            if (Interlocked.Exchange(ref _before, null) is { } before)
            {
                await before();
            }
            return result;
        }
    }
}
