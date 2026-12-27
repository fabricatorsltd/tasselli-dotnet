using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Presence;
using Tasselli.Infrastructure.Presence;
using Tasselli.Integrations.Tests;
using static Tasselli.Presence.Tests.PresenceHarness;

namespace Tasselli.Presence.Tests;

// The store contract on the memory store, on SQLite and, tagged Postgres, on
// the disposable PostgreSQL or SQL Server test server.
public sealed class PresenceStoreTests
{
    private static readonly DateTimeOffset Now = new(
        2026,
        12,
        14,
        9,
        0,
        0,
        TimeSpan.Zero
    );
    private static readonly string KeyA = Key(Resource("a"));
    private static readonly string KeyB = Key(Resource("b"));
    private static readonly ImmutableHashSet<string> Shared = ["shared"];

    [Fact]
    public Task TheContractHoldsInMemory() =>
        ContractAsync(new MemoryPresenceStore());

    [Fact]
    public Task TheContractHoldsOnSqlite() =>
        OnDatabaseAsync(false, ContractAsync);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheContractHoldsOnTheTestServer() =>
        OnDatabaseAsync(true, ContractAsync);

    [Fact]
    public Task OnePersonWithManySessionsHidesNobodyInMemory() =>
        CrowdAsync(new MemoryPresenceStore());

    [Fact]
    public Task OnePersonWithManySessionsHidesNobodyOnSqlite() =>
        OnDatabaseAsync(false, CrowdAsync);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task OnePersonWithManySessionsHidesNobodyOnTheTestServer() =>
        OnDatabaseAsync(true, CrowdAsync);

    [Fact]
    public async Task AFirstJoinReadsTheSessionOnceAndDeletesNothing()
    {
        await using PresenceDatabase database =
            await PresenceDatabase.CreateAsync(false);
        EfPresenceStore<PresenceDatabase.PresenceContext> store =
            database.Store();
        database.Faults.Recording = true;

        Assert.Equal(
            PresenceJoinResult.Joined,
            await store.JoinAsync(KeyA, Entry(1, 1, 0), 20, Now)
        );

        Assert.Equal(
            2,
            database.Faults.Executed.Count(text =>
                !text.StartsWith("PRAGMA", StringComparison.Ordinal)
            )
        );
        Assert.DoesNotContain(database.Faults.Executed, text =>
            text.StartsWith("DELETE", StringComparison.Ordinal)
        );
        Assert.Equal(
            PresenceJoinResult.Coalesced,
            await store.JoinAsync(KeyA, Entry(1, 1, 0), 20, Now)
        );
        Assert.Equal(
            PresenceJoinResult.LimitReached,
            await store.JoinAsync(KeyA, Entry(1, 1, 1), 1, Now)
        );
        // An expired row of the same client is replaced, not a duplicate.
        Assert.Equal(
            PresenceJoinResult.Joined,
            await store.JoinAsync(
                KeyA,
                Entry(1, 1, 0),
                1,
                Now + TimeSpan.FromMinutes(5)
            )
        );
        Assert.Contains(database.Faults.Executed, text =>
            text.StartsWith("DELETE", StringComparison.Ordinal)
        );
    }

    [Fact]
    public Task TheSessionEndsHoldInMemory() =>
        SessionEndsAsync(new MemoryPresenceStore());

    [Fact]
    public Task TheSessionEndsHoldOnSqlite() =>
        OnDatabaseAsync(false, SessionEndsAsync);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheSessionEndsHoldOnTheTestServer() =>
        OnDatabaseAsync(true, SessionEndsAsync);

    [Fact]
    public Task ABusyDatabaseAnswersUnavailableOnSqlite() => BusyAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ABusyDatabaseAnswersUnavailableOnTheTestServer() =>
        BusyAsync(true);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ConcurrentBeatsOfOneClientFromTwoStoresWriteOneRow()
    {
        await using PresenceDatabase database =
            await PresenceDatabase.CreateAsync(true);
        EfPresenceStore<PresenceDatabase.PresenceContext> first =
            database.Store();
        EfPresenceStore<PresenceDatabase.PresenceContext> second =
            database.Store();
        for (int round = 0; round < 20; round++)
        {
            PresenceEntry entry = Entry(1, 1, round);
            PresenceJoinResult[] results = await Task.WhenAll(
                Task.Run(() => first.JoinAsync(KeyA, entry, 100, Now)),
                Task.Run(() => second.JoinAsync(KeyA, entry, 100, Now))
            );
            Assert.Equal(
                [PresenceJoinResult.Joined, PresenceJoinResult.Coalesced],
                results.Order()
            );
        }
        await using PresenceDatabase.PresenceContext context = database.Open();
        Assert.Equal(20, await context.Set<PresenceEntryRecord>().CountAsync());
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ConcurrentJoinsAtTheCapPassItByTheRacersAtMost()
    {
        await using PresenceDatabase database =
            await PresenceDatabase.CreateAsync(true);
        EfPresenceStore<PresenceDatabase.PresenceContext>[] stores =
        [
            database.Store(),
            database.Store(),
            database.Store(),
            database.Store(),
        ];
        for (int index = 0; index < 19; index++)
        {
            await stores[0]
                .JoinAsync(Key(Resource("r" + index)), Entry(1, 1, 0), 20, Now);
        }
        PresenceJoinResult[] results = await Task.WhenAll(
            stores.Select(
                (store, index) =>
                    Task.Run(() =>
                        store.JoinAsync(
                            Key(Resource("x" + index)),
                            Entry(1, 1, 0),
                            20,
                            Now
                        )
                    )
            )
        );
        int joined = results.Count(result =>
            result == PresenceJoinResult.Joined
        );
        Assert.InRange(joined, 1, 4);
        Assert.Equal(
            4 - joined,
            results.Count(result => result == PresenceJoinResult.LimitReached)
        );
        Assert.Equal(
            PresenceJoinResult.LimitReached,
            await stores[0].JoinAsync(KeyB, Entry(1, 1, 0), 20, Now)
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task TwoSweepsDeleteEachRowOnce()
    {
        await using PresenceDatabase database =
            await PresenceDatabase.CreateAsync(true);
        EfPresenceStore<PresenceDatabase.PresenceContext> first =
            database.Store();
        EfPresenceStore<PresenceDatabase.PresenceContext> second =
            database.Store();
        for (int index = 0; index < 30; index++)
        {
            await first.JoinAsync(
                Key(Resource("r" + index)),
                Entry(index + 1, 1, 0),
                20,
                Now
            );
        }
        DateTimeOffset later = Now.AddMinutes(2);
        IReadOnlyList<PresenceGroupKey>[] swept = await Task.WhenAll(
            Task.Run(() => first.SweepAsync(later, 256)),
            Task.Run(() => second.SweepAsync(later, 256))
        );
        Assert.Equal(30, swept[0].Count + swept[1].Count);
        Assert.Equal(30, swept[0].Concat(swept[1]).Distinct().Count());
    }

    private static async Task OnDatabaseAsync(
        bool server,
        Func<IPresenceStore, Task> test
    )
    {
        await using PresenceDatabase database =
            await PresenceDatabase.CreateAsync(server);
        await test(database.Store());
    }

    private static PresenceEntry Entry(
        int user,
        int session,
        int client,
        PresenceState state = PresenceState.Viewing,
        string group = "shared",
        TimeSpan? lifetime = null
    ) =>
        new(
            Subject(user),
            Id(user * 1000 + session),
            Client(client),
            state,
            group,
            Now,
            Now,
            Now + (lifetime ?? TimeSpan.FromSeconds(60))
        );

    // Subject 1 has six sessions, the last one Editing; the others have one.
    private static async Task CrowdAsync(IPresenceStore store)
    {
        for (int session = 1; session <= 6; session++)
        {
            await store.JoinAsync(
                KeyA,
                Entry(1, session, session) with
                {
                    State =
                        session == 6
                            ? PresenceState.Editing
                            : PresenceState.Viewing,
                },
                20,
                Now
            );
        }
        await store.JoinAsync(KeyA, Entry(2, 11, 11), 20, Now);
        await store.JoinAsync(KeyA, Entry(3, 12, 12), 20, Now);

        IReadOnlyList<PresenceEntry> read = await store.ReadAsync(
            KeyA,
            Shared,
            Subject(1),
            Now,
            4
        );

        Assert.Equal(
            [Subject(1), Subject(1), Subject(2), Subject(3)],
            read.Select(entry => entry.Subject)
        );
        Assert.Contains(read, entry =>
            entry.Subject == Subject(1) && entry.State == PresenceState.Editing
        );
    }

    private static async Task ContractAsync(IPresenceStore store)
    {
        PresenceEntry anna = Entry(1, 1, 1);
        Assert.Equal(
            PresenceJoinResult.Joined,
            await store.JoinAsync(KeyA, anna, 2, Now)
        );
        Assert.Equal(
            PresenceJoinResult.Coalesced,
            await store.JoinAsync(KeyA, anna, 2, Now)
        );
        Assert.Equal(
            PresenceJoinResult.Joined,
            await store.JoinAsync(KeyB, anna, 2, Now)
        );
        Assert.Equal(
            PresenceJoinResult.LimitReached,
            await store.JoinAsync(Key(Resource("c")), anna, 2, Now)
        );

        DateTimeOffset at = Now.AddSeconds(5);
        // Seen after the threshold: nothing written.
        Assert.Equal(
            PresenceUpdateResult.None,
            await store.UpdateAsync(
                KeyA,
                anna.SessionId,
                anna.ClientId,
                "shared",
                PresenceState.Viewing,
                at,
                at.AddSeconds(60),
                Now.AddTicks(-1)
            )
        );
        // Another group: nothing written.
        Assert.Equal(
            PresenceUpdateResult.None,
            await store.UpdateAsync(
                KeyA,
                anna.SessionId,
                anna.ClientId,
                "agent",
                PresenceState.Viewing,
                at,
                at.AddSeconds(60),
                Now
            )
        );
        Assert.Equal(
            PresenceUpdateResult.Refreshed,
            await store.UpdateAsync(
                KeyA,
                anna.SessionId,
                anna.ClientId,
                "shared",
                PresenceState.Viewing,
                at,
                at.AddSeconds(60),
                Now
            )
        );
        Assert.Equal(
            PresenceUpdateResult.Changed,
            await store.UpdateAsync(
                KeyA,
                anna.SessionId,
                anna.ClientId,
                "shared",
                PresenceState.Editing,
                at,
                at.AddMinutes(3),
                at
            )
        );
        PresenceEntry stored = Assert.Single(
            await store.ReadSubjectAsync(KeyA, anna.Subject, at)
        );
        Assert.Equal(PresenceState.Editing, stored.State);
        Assert.Equal(at, stored.SeenAt);
        Assert.Equal(at.AddMinutes(3), stored.ExpiresAt);
        Assert.Equal(Now, stored.JoinedAt);
        Assert.Equal(anna.Subject, stored.Subject);

        // Marco in agent, a customer, and a second tab of Anna.
        await store.JoinAsync(KeyA, Entry(2, 1, 2, group: "agent"), 20, at);
        await store.JoinAsync(KeyA, Entry(3, 1, 3, group: "customer"), 20, at);
        PresenceEntry tab = Entry(1, 1, 4);
        await store.JoinAsync(KeyA, tab, 20, at);

        IReadOnlyList<PresenceEntry> shared = await store.ReadAsync(
            KeyA,
            Shared,
            null,
            at,
            10
        );
        Assert.Equal(
            [Client(1), Client(4)],
            shared.Select(entry => entry.ClientId)
        );
        IReadOnlyList<PresenceEntry> customer = await store.ReadAsync(
            KeyA,
            ImmutableHashSet<string>.Empty,
            Subject(3),
            at,
            10
        );
        Assert.Equal(Subject(3), Assert.Single(customer).Subject);
        IReadOnlyList<PresenceEntry> agent = await store.ReadAsync(
            KeyA,
            ImmutableHashSet.Create("agent", "customer"),
            Subject(1),
            at,
            3
        );
        Assert.Equal(3, agent.Count);
        Assert.Empty(
            await store.ReadAsync(KeyA, Shared, null, Now.AddMinutes(10), 10)
        );

        Assert.Equal(
            2,
            await store.RegroupAsync(KeyA, anna.Subject, "agent", at)
        );
        Assert.Equal(
            0,
            await store.RegroupAsync(KeyA, anna.Subject, "agent", at)
        );
        Assert.All(
            await store.ReadSubjectAsync(KeyA, anna.Subject, at),
            entry => Assert.Equal("agent", entry.Group)
        );

        Assert.Equal(
            "agent",
            await store.RemoveAsync(KeyA, tab.SessionId, tab.ClientId)
        );
        Assert.Null(await store.RemoveAsync(KeyA, tab.SessionId, tab.ClientId));
        Assert.Null(await store.RemoveAsync(KeyA, Id(9999), anna.ClientId));

        // Expired rows: not counted at the cap, replaced on join, swept per
        // pair once.
        DateTimeOffset later = Now.AddMinutes(4);
        Assert.Equal(
            PresenceJoinResult.Joined,
            await store.JoinAsync(
                KeyA,
                anna with
                {
                    JoinedAt = later,
                    SeenAt = later,
                    ExpiresAt = later.AddSeconds(60),
                },
                2,
                later
            )
        );
        IReadOnlyList<PresenceGroupKey> swept = await store.SweepAsync(
            later,
            1
        );
        Assert.Single(swept);
        IReadOnlyList<PresenceGroupKey> rest = await store.SweepAsync(
            later,
            256
        );
        PresenceGroupKey[] expected =
        [
            new(KeyA, "agent"),
            new(KeyA, "customer"),
            new(KeyB, "shared"),
        ];
        Assert.Equal(
            expected.OrderBy(Sort, StringComparer.Ordinal),
            swept.Concat(rest).OrderBy(Sort, StringComparer.Ordinal)
        );
        Assert.Empty(await store.SweepAsync(later, 256));
        Assert.Single(
            await store.ReadAsync(
                KeyA,
                ImmutableHashSet.Create("agent", "shared"),
                null,
                later,
                10
            )
        );
    }

    private static string Sort(PresenceGroupKey pair) =>
        (pair.ResourceKey == KeyA ? "0" : "1") + pair.Group;

    private static async Task SessionEndsAsync(IPresenceStore store)
    {
        await store.JoinAsync(KeyA, Entry(1, 1, 1), 20, Now);
        await store.JoinAsync(KeyB, Entry(1, 1, 1, group: "agent"), 20, Now);
        await store.JoinAsync(KeyA, Entry(1, 2, 2), 20, Now);
        await store.JoinAsync(KeyA, Entry(1, 3, 3), 20, Now);
        await store.JoinAsync(KeyA, Entry(2, 1, 4), 20, Now);

        IReadOnlyList<PresenceGroupKey> one = await store.RemoveSessionAsync(
            Subject(1),
            Id(1001),
            null
        );
        Assert.Equal(2, one.Count);
        Assert.Contains(new PresenceGroupKey(KeyB, "agent"), one);
        Assert.Equal(
            2,
            (await store.ReadSubjectAsync(KeyA, Subject(1), Now)).Count
        );

        // Another subject's session id removes nothing of this subject.
        Assert.Empty(
            await store.RemoveSessionAsync(Subject(2), Id(1002), null)
        );

        Assert.Single(
            await store.RemoveSessionAsync(Subject(1), null, Id(1003))
        );
        Assert.Equal(
            Id(1003),
            Assert
                .Single(await store.ReadSubjectAsync(KeyA, Subject(1), Now))
                .SessionId
        );

        Assert.Single(await store.RemoveSessionAsync(Subject(1), null, null));
        Assert.Empty(await store.ReadSubjectAsync(KeyA, Subject(1), Now));
        Assert.Single(await store.ReadSubjectAsync(KeyA, Subject(2), Now));
        Assert.Empty(await store.RemoveSessionAsync(Subject(1), null, null));
    }

    private static async Task BusyAsync(bool server)
    {
        await using PresenceDatabase database =
            await PresenceDatabase.CreateAsync(server);
        await using PresenceHarness presence = new(services: services =>
        {
            services.RemoveAll<IPresenceStore>();
            services.AddScoped<IPresenceStore>(_ => database.Store());
        });
        await presence.BeatAsync(Caller(1), Resource(), Client(1));
        database.Faults.On = true;
        foreach (
            Func<Task> call in (Func<Task>[])
                [
                    () => presence.BeatAsync(Caller(1), Resource(), Client(1)),
                    () => presence.BeatAsync(Caller(2), Resource(), Client(2)),
                    () => presence.ReadAsync(Caller(2), Resource()),
                    () => presence.LeaveAsync(Caller(1), Resource(), Client(1)),
                ]
        )
        {
            PresenceException failed =
                await Assert.ThrowsAsync<PresenceException>(call);
            Assert.Equal(PresenceErrors.Unavailable, failed.Code);
        }
        database.Faults.On = false;
        // The failed beat wrote nothing and the failed leave removed nothing.
        Assert.Equal(
            Subject(1),
            Assert
                .Single(
                    (await presence.ReadAsync(Caller(3), Resource())).Viewers
                )
                .Subject
        );
    }
}
