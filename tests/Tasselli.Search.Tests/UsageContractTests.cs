using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;
using Tasselli.Application.Usage;
using Tasselli.Infrastructure.Usage;
using Tasselli.Integrations.Tests;
using static Tasselli.Search.Tests.UsageHarness;

namespace Tasselli.Search.Tests;

// The usage contract over the memory store, SQLite and, tagged Postgres, the
// disposable PostgreSQL or SQL Server test server: every scenario below runs
// on each.
public sealed class UsageContractTests
{
    private static readonly Dictionary<
        string,
        Func<StoreKind, Task>
    > Scenarios = new()
    {
        [nameof(RecordCountsAndCoalesces)] = RecordCountsAndCoalesces,
        [nameof(RankOrderEqualsTheDirectScoreAtSeveralInstants)] =
            RankOrderEqualsTheDirectScoreAtSeveralInstants,
        [nameof(AReplayedBatchWithinTheWindowChangesNoScore)] =
            AReplayedBatchWithinTheWindowChangesNoScore,
        [nameof(ImpersonationWritesNothingAndReadsEmpty)] =
            ImpersonationWritesNothingAndReadsEmpty,
        [nameof(OptOutDeletesEveryScopeAndBlocksWritesAndOptInStartsEmpty)] =
            OptOutDeletesEveryScopeAndBlocksWritesAndOptInStartsEmpty,
        [nameof(ReadsAreScopedToTheSubjectAndTheScope)] =
            ReadsAreScopedToTheSubjectAndTheScope,
        [nameof(TheResolverDecidesAndFailsClosed)] =
            TheResolverDecidesAndFailsClosed,
        [
            nameof(
                HiddenItemsCrowdingTheCandidatesAreSteppedPastAtMostThreeTimes
            )
        ] = HiddenItemsCrowdingTheCandidatesAreSteppedPastAtMostThreeTimes,
        [nameof(ForgetDeletesOnlyRequestedKeysAndOmittedKeysStay)] =
            ForgetDeletesOnlyRequestedKeysAndOmittedKeysStay,
        [nameof(ForgetAndForgetScopeTouchOnlyTheCallersRowsInTheScope)] =
            ForgetAndForgetScopeTouchOnlyTheCallersRowsInTheScope,
        [nameof(RemoveItemClearsEveryScopeOfTheTenantAndLeavesOtherTenants)] =
            RemoveItemClearsEveryScopeOfTheTenantAndLeavesOtherTenants,
        [nameof(RemoveTenantClearsEverySubjectOfTheTenantOnly)] =
            RemoveTenantClearsEverySubjectOfTheTenantOnly,
        [nameof(TheCapEvictsTheLowestRank)] = TheCapEvictsTheLowestRank,
        [nameof(TheSweepDeletesAtRetentionAndOfOptedOutSubjects)] =
            TheSweepDeletesAtRetentionAndOfOptedOutSubjects,
        [nameof(ARankRebuildFollowsAHalfLifeChange)] =
            ARankRebuildFollowsAHalfLifeChange,
        [nameof(RecentOrdersByLastUseAndAKindFilterApplies)] =
            RecentOrdersByLastUseAndAKindFilterApplies,
        [nameof(InvalidInputIsRefused)] = InvalidInputIsRefused,
        [nameof(IdsThatDifferInCaseAreTwoItemsAndTiesOrderAlike)] =
            IdsThatDifferInCaseAreTwoItemsAndTiesOrderAlike,
    };

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(2);

    public static TheoryData<string, StoreKind> Local()
    {
        TheoryData<string, StoreKind> data = [];
        foreach (string name in Scenarios.Keys)
        {
            data.Add(name, StoreKind.Memory);
            data.Add(name, StoreKind.Sqlite);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(Local))]
    public Task TheScenarioHoldsLocally(string name, StoreKind kind) =>
        Scenarios[name](kind);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task EveryScenarioHoldsOnTheTestServer()
    {
        foreach ((string name, Func<StoreKind, Task> scenario) in Scenarios)
        {
            try
            {
                await scenario(StoreKind.Server);
            }
            catch (Exception error)
            {
                throw new InvalidOperationException(
                    "Scenario " + name + " failed on the test server.",
                    error
                );
            }
        }
    }

    private static double Direct(
        IEnumerable<DateTimeOffset> uses,
        DateTimeOffset now,
        double weight = 1
    ) => uses.Sum(use => weight * Math.Pow(2, -(now - use).TotalDays / 14.0));

    private static async Task RecordCountsAndCoalesces(StoreKind kind)
    {
        await using UsageHarness h = await CreateAsync(kind);
        DateTimeOffset start = h.Clock.GetUtcNow();
        WorkScope scope = Scope();

        await h.RecordAsync(Caller(), scope, Page("orders.list"));
        UsageRow first = Assert.Single(await h.RowsAsync(1, scope));
        Assert.Equal(1.0, first.Score);
        Assert.Equal(start.UtcTicks, first.CountedUtcTicks);

        // Inside the window the use is not counted, only the last use moves.
        h.Clock.Advance(TimeSpan.FromSeconds(30));
        await h.RecordAsync(Caller(), scope, Page("orders.list"));
        UsageRow coalesced = Assert.Single(await h.RowsAsync(1, scope));
        Assert.Equal(first.Score, coalesced.Score);
        Assert.Equal(first.Rank, coalesced.Rank);
        Assert.Equal(first.CountedUtcTicks, coalesced.CountedUtcTicks);
        Assert.Equal(h.Clock.GetUtcNow().UtcTicks, coalesced.LastUsedUtcTicks);

        // After the window it counts: the old use decayed plus the new one.
        h.Clock.Advance(Window);
        await h.RecordAsync(Caller(), scope, Page("orders.list"));
        UsageRow counted = Assert.Single(await h.RowsAsync(1, scope));
        DateTimeOffset now = h.Clock.GetUtcNow();
        Assert.Equal(Direct([start, now], now), counted.Score, 9);
        Assert.Equal(now.UtcTicks, counted.CountedUtcTicks);
        Assert.Equal(
            Math.Log2(counted.Score) + UsageFrecency.Days(now.UtcTicks) / 14.0,
            counted.Rank,
            6
        );
        Assert.Equal(1_209_600, counted.RankHalfLifeSeconds);
    }

    private static async Task RankOrderEqualsTheDirectScoreAtSeveralInstants(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        DateTimeOffset origin = h.Clock.GetUtcNow();
        Dictionary<string, List<DateTimeOffset>> uses = [];

        async Task Use(string id, TimeSpan after)
        {
            h.Clock.Advance(after);
            await h.RecordAsync(Caller(), scope, Record(id));
            if (!uses.TryGetValue(id, out List<DateTimeOffset>? list))
            {
                uses[id] = list = [];
            }
            list.Add(h.Clock.GetUtcNow());
        }

        // A: ten uses on day 0; B: one use a month later; C: three uses
        // 20 days later; D: a single use at the start.
        for (int index = 0; index < 10; index++)
        {
            await Use("a", index == 0 ? TimeSpan.Zero : Window);
        }
        await Use("d", Window);
        h.Clock.Advance(TimeSpan.FromDays(20) - 11 * Window);
        await Use("c", TimeSpan.Zero);
        await Use("c", Window);
        await Use("c", Window);
        h.Clock.Advance(TimeSpan.FromDays(10));
        await Use("b", TimeSpan.Zero);

        IReadOnlyList<UsageRow> rows = await h.RowsAsync(1, scope);
        foreach (
            TimeSpan read in new[]
            {
                TimeSpan.Zero,
                TimeSpan.FromDays(5),
                TimeSpan.FromDays(40),
                TimeSpan.FromDays(200),
            }
        )
        {
            DateTimeOffset now = h.Clock.GetUtcNow() + read;
            string[] byRank = [.. rows.Select(row => row.ItemId)];
            string[] byScore =
            [
                .. uses.OrderByDescending(pair => Direct(pair.Value, now))
                    .Select(pair => pair.Key),
            ];
            Assert.Equal(byScore, byRank);
            foreach (UsageRow row in rows)
            {
                Assert.Equal(
                    Direct(uses[row.ItemId], now),
                    UsageFrecency.ScoreAt(row, now.UtcTicks),
                    9
                );
            }
        }
        Assert.True(origin < h.Clock.GetUtcNow());
    }

    private static async Task AReplayedBatchWithinTheWindowChangesNoScore(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        UsageKey[] batch = [Page("a"), Action("b"), Record("order:1")];

        await h.RecordAsync(Caller(), scope, batch);
        IReadOnlyList<UsageRow> once = await h.RowsAsync(1, scope);
        h.Clock.Advance(TimeSpan.FromSeconds(25));
        await h.RecordAsync(Caller(), scope, batch);
        IReadOnlyList<UsageRow> twice = await h.RowsAsync(1, scope);

        Assert.Equal(
            once.Select(row => (row.ItemId, row.Score, row.Rank)).Order(),
            twice.Select(row => (row.ItemId, row.Score, row.Rank)).Order()
        );
    }

    private static async Task ImpersonationWritesNothingAndReadsEmpty(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        h.Resolver.Show(Page("a"));
        await h.RecordAsync(Caller(), scope, Page("a"));

        await h.RecordAsync(Caller(impersonated: true), scope, Page("b"));
        UsageList staff = await h.FrequentAsync(
            Caller(impersonated: true),
            scope
        );

        Assert.Equal(
            ["a"],
            (await h.RowsAsync(1, scope)).Select(row => row.ItemId)
        );
        Assert.Empty(staff.Items);
        Assert.False(staff.OptedOut);
        Assert.Empty(h.Resolver.Asked);
        // Staff cannot forget either.
        await h.With(memory =>
            memory.ForgetScopeAsync(Caller(impersonated: true), scope)
        );
        Assert.Single(await h.RowsAsync(1, scope));
        // And a settings change is refused with the existing 409 error.
        UsageException refused = await Assert.ThrowsAsync<UsageException>(() =>
            h.With(memory =>
                memory.SetEnabledAsync(Caller(impersonated: true), false)
            )
        );
        Assert.Equal("Impersonation.ActorRefused", refused.Code);
        Assert.Equal(
            "usage.settings",
            Assert
                .IsType<Tasselli.Kernel.Common.ImpersonationRefusedError>(
                    refused.ClientError
                )
                .Action
        );
        Assert.True(await h.With(memory => memory.IsEnabledAsync(Subject(1))));
    }

    private static async Task OptOutDeletesEveryScopeAndBlocksWritesAndOptInStartsEmpty(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope one = Scope();
        WorkScope two = Scope("t-99", "c-1", "billing");
        h.Resolver.Show(Page("a"));
        await h.RecordAsync(Caller(), one, Page("a"));
        await h.RecordAsync(Caller(), two, Page("a"));
        await h.RecordAsync(Caller(2), one, Page("a"));

        await h.With(memory => memory.SetEnabledAsync(Caller(), false));

        Assert.Empty(await h.RowsAsync(1, one));
        Assert.Empty(await h.RowsAsync(1, two));
        Assert.Single(await h.RowsAsync(2, one));
        Assert.False(await h.With(memory => memory.IsEnabledAsync(Subject(1))));
        h.Clock.Advance(Window);
        await h.RecordAsync(Caller(), one, Page("a"));
        Assert.Empty(await h.RowsAsync(1, one));
        UsageList list = await h.FrequentAsync(Caller(), one);
        Assert.True(list.OptedOut);
        Assert.Empty(list.Items);
        Assert.Empty(h.Resolver.Asked);

        // A write that slipped in after the delete is removed by opting in
        // again, so memory starts empty.
        string subject = UsageKeys.SubjectKey(Subject(1));
        await h.Store.InsertAsync(
            subject,
            UsageKeys.ScopeKey(one),
            UsageKeys.TenantKey(one.Tenant),
            new UsageRow(UsageKind.Page, "late", 1, 1, 1_209_600, 1, 1)
        );
        await h.With(memory => memory.SetEnabledAsync(Caller(), true));
        Assert.True(await h.With(memory => memory.IsEnabledAsync(Subject(1))));
        Assert.Empty(await h.RowsAsync(1, one));
        await h.RecordAsync(Caller(), one, Page("a"));
        Assert.Single(await h.RowsAsync(1, one));
    }

    private static async Task ReadsAreScopedToTheSubjectAndTheScope(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        WorkScope other = Scope(company: "c-8");
        h.Resolver.Show(Page("mine"), Page("theirs"), Page("elsewhere"));
        await h.RecordAsync(Caller(1), scope, Page("mine"));
        await h.RecordAsync(Caller(2), scope, Page("theirs"));
        await h.RecordAsync(Caller(1), other, Page("elsewhere"));

        UsageList list = await h.FrequentAsync(Caller(1), scope);

        Assert.Equal(["mine"], list.Items.Select(item => item.Key.Id));
        // The resolver was asked only about this person's keys in this scope.
        Assert.Equal([Page("mine")], Assert.Single(h.Resolver.Asked));
    }

    private static async Task TheResolverDecidesAndFailsClosed(StoreKind kind)
    {
        await using UsageHarness h = await CreateAsync(kind, o =>
            o.ResolverTimeout = TimeSpan.FromMilliseconds(200)
        );
        WorkScope scope = Scope();
        await h.RecordAsync(Caller(), scope, Page("a"), Page("b"));
        h.Resolver.Show(Page("a"));

        // The person lost the right to "b": only "a" comes back, with the
        // resolver's own display data.
        UsageList allowed = await h.FrequentAsync(Caller(), scope);
        Assert.Equal(["a"], allowed.Items.Select(item => item.Key.Id));
        Assert.Equal("Title a", allowed.Items[0].Title);
        Assert.False(allowed.Incomplete);

        foreach (
            Func<
                IReadOnlyList<UsageKey>,
                CancellationToken,
                Task<UsageResolution?>
            > fault in new Func<
                IReadOnlyList<UsageKey>,
                CancellationToken,
                Task<UsageResolution?>
            >[]
            {
                (_, _) => throw new InvalidOperationException("db down"),
                async (_, _) =>
                {
                    // Ignores its token: only the bound ends the wait.
                    await Task.Delay(Timeout.Infinite, CancellationToken.None);
                    return null;
                },
                (keys, _) =>
                    Task.FromResult<UsageResolution?>(
                        new UsageResolution([
                            ScriptedResolver.Item(UsageKind.Page, "unasked"),
                        ])
                    ),
                (_, _) =>
                    Task.FromResult<UsageResolution?>(
                        new UsageResolution(null!)
                    ),
                (_, _) =>
                    Task.FromResult<UsageResolution?>(
                        new UsageResolution([
                            ScriptedResolver.Item(UsageKind.Page, "a"),
                        ])
                        {
                            Forget = null!,
                        }
                    ),
            }
        )
        {
            h.Resolver.Override = fault;
            UsageList failed = await h.FrequentAsync(Caller(), scope);
            Assert.Empty(failed.Items);
            Assert.True(failed.Incomplete);
            Assert.False(failed.OptedOut);
        }
        Assert.DoesNotContain("db down", h.Logs.All, StringComparison.Ordinal);

        // The resolver's display data is checked with the hit rules.
        h.Resolver.Override = (keys, _) =>
            Task.FromResult<UsageResolution?>(
                new UsageResolution([
                    new UsageItem(Page("a"), "Fine", "/a"),
                    new UsageItem(Page("b"), "Evil", "javascript:alert(1)"),
                ])
            );
        UsageList checkedList = await h.FrequentAsync(Caller(), scope);
        Assert.Equal(["a"], checkedList.Items.Select(item => item.Key.Id));
    }

    private static async Task HiddenItemsCrowdingTheCandidatesAreSteppedPastAtMostThreeTimes(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        for (int index = 0; index < 20; index++)
        {
            h.Clock.Advance(Window);
            await h.RecordAsync(Caller(), scope, Page("k" + index));
        }
        // k19 is the most used. With limit 2 each step reads 4 candidates:
        // k19..k16, k15..k12, k11..k8.
        h.Resolver.Show(Page("k9"), Page("k4"));

        UsageList found = await h.FrequentAsync(Caller(), scope, limit: 2);

        Assert.Equal(["k9"], found.Items.Select(item => item.Key.Id));
        Assert.Equal(3, h.Resolver.Asked.Count);

        h.Resolver.Asked.Clear();
        h.Resolver.Visible.Clear();
        h.Resolver.Show(Page("k0"));
        UsageList none = await h.FrequentAsync(Caller(), scope, limit: 2);

        Assert.Empty(none.Items);
        Assert.False(none.Incomplete);
        Assert.Equal(3, h.Resolver.Asked.Count);
        Assert.Equal(4, h.Resolver.Asked.First().Length);
    }

    private static async Task ForgetDeletesOnlyRequestedKeysAndOmittedKeysStay(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        await h.RecordAsync(
            Caller(),
            scope,
            Page("a"),
            Page("b"),
            Page("c"),
            Page("d")
        );
        h.Resolver.Show(Page("a"));
        h.Resolver.Gone.Add(Page("b"));
        h.Resolver.Gone.Add(Page("never-asked"));

        // "c" and "d" are left out silently: a right that is gone today may
        // come back; "b" is gone for good; a key nobody asked about is ignored.
        UsageList list = await h.FrequentAsync(Caller(), scope);

        Assert.Equal(["a"], list.Items.Select(item => item.Key.Id));
        Assert.Equal(
            ["a", "c", "d"],
            (await h.RowsAsync(1, scope)).Select(row => row.ItemId).Order()
        );
    }

    private static async Task ForgetAndForgetScopeTouchOnlyTheCallersRowsInTheScope(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        WorkScope other = Scope(app: "billing");
        await h.RecordAsync(
            Caller(1),
            scope,
            Page("a"),
            Page("b"),
            Record("order:1")
        );
        await h.RecordAsync(Caller(1), other, Page("a"));
        await h.RecordAsync(Caller(2), scope, Page("a"));

        await h.With(memory =>
            memory.ForgetAsync(
                Caller(1),
                scope,
                [Page("a"), Record("order:1"), Page("zzz")]
            )
        );

        Assert.Equal(
            ["b"],
            (await h.RowsAsync(1, scope)).Select(row => row.ItemId)
        );
        Assert.Single(await h.RowsAsync(1, other));
        Assert.Single(await h.RowsAsync(2, scope));

        await h.With(memory => memory.ForgetScopeAsync(Caller(1), scope));
        await h.With(memory => memory.ForgetScopeAsync(Caller(1), scope));

        Assert.Empty(await h.RowsAsync(1, scope));
        Assert.Single(await h.RowsAsync(1, other));
        Assert.Single(await h.RowsAsync(2, scope));
        // A forget over the batch cap is refused.
        UsageException error = await Assert.ThrowsAsync<UsageException>(() =>
            h.With(memory =>
                memory.ForgetAsync(
                    Caller(),
                    scope,
                    [.. Enumerable.Range(0, 33).Select(n => Page("p" + n))]
                )
            )
        );
        Assert.Equal(UsageErrors.InvalidInput, error.Code);
    }

    private static async Task RemoveItemClearsEveryScopeOfTheTenantAndLeavesOtherTenants(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope crm = Scope();
        WorkScope billing = Scope(company: "c-8", app: "billing");
        WorkScope otherTenant = Scope("t-99");
        UsageKey erased = Record("customer:31");
        await h.RecordAsync(Caller(1), crm, erased, Record("customer:32"));
        await h.RecordAsync(Caller(2), billing, erased);
        await h.RecordAsync(Caller(3), otherTenant, erased);

        int removed = await h.Store.RemoveItemAsync(
            "t-42",
            UsageKind.Record,
            "customer:31"
        );

        Assert.Equal(2, removed);
        Assert.Equal(
            ["customer:32"],
            (await h.RowsAsync(1, crm)).Select(row => row.ItemId)
        );
        Assert.Empty(await h.RowsAsync(2, billing));
        // The same id in another tenant is another record.
        Assert.Single(await h.RowsAsync(3, otherTenant));
        Assert.Equal(
            0,
            await h.Store.RemoveItemAsync("t-42", UsageKind.Page, "customer:32")
        );
    }

    private static async Task RemoveTenantClearsEverySubjectOfTheTenantOnly(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope doomed = Scope();
        WorkScope doomedToo = Scope(company: "c-8");
        WorkScope kept = Scope("t-99");
        await h.RecordAsync(Caller(1), doomed, Page("a"));
        await h.RecordAsync(Caller(2), doomedToo, Page("a"));
        await h.RecordAsync(Caller(1), kept, Page("a"));

        int removed = await h.Store.RemoveTenantAsync("t-42");

        Assert.Equal(2, removed);
        Assert.Empty(await h.RowsAsync(1, doomed));
        Assert.Empty(await h.RowsAsync(2, doomedToo));
        Assert.Single(await h.RowsAsync(1, kept));
        Assert.Equal(0, await h.Store.RemoveTenantAsync("t-42"));
    }

    // A case-insensitive collation (SQL Server's default) must not merge "Abc"
    // and "abc", and rows of equal rank come back in one order on every store.
    private static async Task IdsThatDifferInCaseAreTwoItemsAndTiesOrderAlike(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        string[] ids = ["Abc", "abc", "ABC", "b", "B", "a"];
        await h.RecordAsync(Caller(), scope, [.. ids.Select(Page)]);

        IReadOnlyList<UsageRow> rows = await h.RowsAsync(1, scope);

        // One batch at one instant: every rank is equal, so the tie order
        // decides, and it is the ordinal order of the hex item key.
        Assert.Equal(
            ids.OrderBy(UsageItemKeys.Of, StringComparer.Ordinal),
            rows.Select(row => row.ItemId)
        );
        Assert.Equal(
            ids.OrderBy(UsageItemKeys.Of, StringComparer.Ordinal),
            (await h.RowsAsync(1, scope, UsageOrder.LastUsed)).Select(row =>
                row.ItemId
            )
        );
        Assert.Equal(
            [.. ids.Select(Page)],
            (
                await h.Store.ReadAsync(
                    UsageKeys.SubjectKey(Subject(1)),
                    UsageKeys.ScopeKey(scope),
                    [.. ids.Select(Page)]
                )
            )
                .Select(row => new UsageKey(row.Kind, row.ItemId))
                .OrderBy(key => Array.IndexOf(ids, key.Id))
        );

        // A later use of one spelling counts for that spelling only.
        h.Clock.Advance(Window);
        await h.RecordAsync(Caller(), scope, Page("abc"));
        Assert.Equal("abc", (await h.RowsAsync(1, scope))[0].ItemId);

        // Forget and item removal reach only the exact spelling.
        await h.With(memory =>
            memory.ForgetAsync(Caller(), scope, [Page("ABC")])
        );
        Assert.Equal(
            1,
            await h.Store.RemoveItemAsync("t-42", UsageKind.Page, "abc")
        );
        Assert.Equal(
            ["Abc", "B", "a", "b"],
            (await h.RowsAsync(1, scope))
                .Select(row => row.ItemId)
                .Order(StringComparer.Ordinal)
        );
    }

    private static async Task TheCapEvictsTheLowestRank(StoreKind kind)
    {
        await using UsageHarness h = await CreateAsync(kind, o =>
            o.MaximumEntriesPerScope = 50
        );
        WorkScope scope = Scope();
        for (int index = 0; index < 60; index++)
        {
            h.Clock.Advance(Window);
            await h.RecordAsync(
                Caller(),
                scope,
                Page(
                    "k"
                        + index.ToString(
                            "D2",
                            System.Globalization.CultureInfo.InvariantCulture
                        )
                )
            );
        }

        IReadOnlyList<UsageRow> rows = await h.RowsAsync(1, scope);

        Assert.Equal(50, rows.Count);
        Assert.Equal("k59", rows[0].ItemId);
        Assert.DoesNotContain(rows, row =>
            string.CompareOrdinal(row.ItemId, "k10") < 0
        );
        // Another person's rows never count toward the cap.
        await h.RecordAsync(Caller(2), scope, Page("x"));
        Assert.Equal(50, (await h.RowsAsync(1, scope)).Count);
    }

    private static async Task TheSweepDeletesAtRetentionAndOfOptedOutSubjects(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        await h.RecordAsync(Caller(1), scope, Page("old"));
        h.Clock.Advance(TimeSpan.FromDays(89));
        await h.RecordAsync(Caller(1), scope, Page("fresh"));
        await h.RecordAsync(Caller(2), scope, Page("other-old"));
        h.Clock.Advance(TimeSpan.FromDays(2));

        UsageSweepResult first = await h.SweepAsync();

        Assert.Equal(
            ["fresh", "other-old"],
            (await h.RowsAsync(1, scope))
                .Concat(await h.RowsAsync(2, scope))
                .Select(row => row.ItemId)
                .Order()
        );
        Assert.Equal(1, first.Expired);

        // A row that raced an opt-out is removed with the next sweep.
        string subject = UsageKeys.SubjectKey(Subject(1));
        await h.Store.SetOptOutAsync(subject, true, h.Clock.GetUtcNow());
        UsageSweepResult second = await h.SweepAsync();
        Assert.Empty(await h.RowsAsync(1, scope));
        Assert.Equal(1, second.OptedOut);
        Assert.Single(await h.RowsAsync(2, scope));
    }

    private static async Task ARankRebuildFollowsAHalfLifeChange(StoreKind kind)
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        await h.RecordAsync(Caller(), scope, Page("a"), Page("b"));
        h.Clock.Advance(Window);
        await h.RecordAsync(Caller(), scope, Page("a"));
        IReadOnlyList<UsageRow> before = await h.RowsAsync(1, scope);

        int seconds = (int)TimeSpan.FromDays(7).TotalSeconds;
        int rebuilt = await h.Store.RebuildRanksAsync(seconds, 10);
        IReadOnlyList<UsageRow> after = await h.RowsAsync(1, scope);

        Assert.Equal(2, rebuilt);
        foreach (UsageRow row in after)
        {
            Assert.Equal(seconds, row.RankHalfLifeSeconds);
            // The rank is what a fresh write with the new half-life holds.
            Assert.Equal(
                Math.Log2(row.Score)
                    + UsageFrecency.Days(row.CountedUtcTicks) / 7.0,
                row.Rank,
                6
            );
        }
        Assert.Equal(
            before.Select(row => row.ItemId),
            after.Select(row => row.ItemId)
        );
        // Nothing left to rebuild.
        Assert.Equal(0, await h.Store.RebuildRanksAsync(seconds, 10));
    }

    private static async Task RecentOrdersByLastUseAndAKindFilterApplies(
        StoreKind kind
    )
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        h.Resolver.Show(Page("p"), Action("act"), Record("order:1"));
        await h.RecordAsync(Caller(), scope, Page("p"));
        h.Clock.Advance(Window);
        await h.RecordAsync(Caller(), scope, Page("p"));
        h.Clock.Advance(TimeSpan.FromSeconds(10));
        await h.RecordAsync(Caller(), scope, Action("act"));
        h.Clock.Advance(Window);
        await h.RecordAsync(Caller(), scope, Record("order:1"));

        UsageList recent = await h.RecentAsync(Caller(), scope);
        UsageList actions = await h.FrequentAsync(
            Caller(),
            scope,
            kind: UsageKind.Action
        );

        Assert.Equal(
            ["order:1", "act", "p"],
            recent.Items.Select(item => item.Key.Id)
        );
        Assert.Equal(["act"], actions.Items.Select(item => item.Key.Id));
    }

    private static async Task InvalidInputIsRefused(StoreKind kind)
    {
        await using UsageHarness h = await CreateAsync(kind);
        WorkScope scope = Scope();
        foreach (
            UsageKey[] keys in new[]
            {
                new[] { Page("has space") },
                [new UsageKey((UsageKind)7, "x")],
                [Page(new string('x', 201))],
                [.. Enumerable.Range(0, 33).Select(n => Page("p" + n))],
            }
        )
        {
            UsageException error = await Assert.ThrowsAsync<UsageException>(
                () =>
                    h.RecordAsync(Caller(), scope, keys)
            );
            Assert.Equal(UsageErrors.InvalidInput, error.Code);
        }
        foreach (int limit in new[] { 0, 21 })
        {
            UsageException error = await Assert.ThrowsAsync<UsageException>(
                () =>
                    h.FrequentAsync(Caller(), scope, limit)
            );
            Assert.Equal(UsageErrors.InvalidInput, error.Code);
        }
        // 32 distinct keys and duplicates inside a batch are fine.
        await h.RecordAsync(Caller(), scope, Page("a"), Page("a"));
        Assert.Single(await h.RowsAsync(1, scope));
        await h.RecordAsync(Caller(), scope, []);
        Assert.Empty(h.Resolver.Asked);
        _ = ImmutableArray<int>.Empty;
    }
}
