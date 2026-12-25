using System.Data.Common;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;
using Seed = Tasselli.Integrations.Tests.WebhookFairnessTests.Seed;

namespace Tasselli.Integrations.Tests;

// PerGroupInFlight and IWebhookScopeGroups of RFC 0026.
public sealed partial class WebhookGroupTests
{
    private const int Cap = 5;
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(60);

    // The statements of a claim before the cap existed, with their parameters
    // numbered: the compiler names some of them.
    private const string ClaimWithoutACap = """
        SELECT "w3"."Scope"
        FROM (
            SELECT DISTINCT "w"."Scope"
            FROM "webhook_deliveries" AS "w"
            WHERE (("w"."State" = 0 AND "w"."DueUtcTicks" <= @0) OR ("w"."State" = 1 AND "w"."LeaseExpiresUtcTicks" <= @1)) AND EXISTS (
                SELECT 1
                FROM "webhook_subscriptions" AS "w0"
                WHERE "w0"."Id" = "w"."SubscriptionId" AND ("w"."Ping" OR "w0"."State" = 0) AND ("w0"."PausedUntilUtcTicks" IS NULL OR "w0"."PausedUntilUtcTicks" <= @2)) AND "w"."Scope" NOT IN (
                SELECT "w1"."Scope"
                FROM "webhook_deliveries" AS "w1"
                WHERE "w1"."State" = 1 AND "w1"."LeaseExpiresUtcTicks" > @3
                GROUP BY "w1"."Scope"
                HAVING COUNT(*) >= @4
            ) AND "w"."SubscriptionId" NOT IN (
                SELECT "w2"."SubscriptionId"
                FROM "webhook_deliveries" AS "w2"
                WHERE "w2"."State" = 1 AND "w2"."LeaseExpiresUtcTicks" > @3
                GROUP BY "w2"."SubscriptionId"
                HAVING COUNT(*) >= @5
            )
        ) AS "w3"
        ORDER BY CASE
            WHEN "w3"."Scope" > @6 THEN 0
            ELSE 1
        END, "w3"."Scope"
        LIMIT @7
        ---
        SELECT "w"."Scope", "w"."SubscriptionId", COUNT(*) AS "Count"
        FROM "webhook_deliveries" AS "w"
        WHERE "w"."Scope" = @0 AND "w"."State" = 1 AND "w"."LeaseExpiresUtcTicks" > @1
        GROUP BY "w"."Scope", "w"."SubscriptionId"
        ---
        SELECT "w"."SubscriptionId" AS "Subscription", MIN(CASE
            WHEN "w1"."PausedUntilUtcTicks" > "w"."DueUtcTicks" THEN "w1"."PausedUntilUtcTicks"
            ELSE "w"."DueUtcTicks"
        END) AS "Since", MAX(COALESCE("w1"."PausedUntilUtcTicks", 0)) AS "PausedUntil"
        FROM "webhook_deliveries" AS "w"
        INNER JOIN "webhook_subscriptions" AS "w1" ON "w"."SubscriptionId" = "w1"."Id"
        WHERE (("w"."State" = 0 AND "w"."DueUtcTicks" <= @0) OR ("w"."State" = 1 AND "w"."LeaseExpiresUtcTicks" <= @1)) AND EXISTS (
            SELECT 1
            FROM "webhook_subscriptions" AS "w0"
            WHERE "w0"."Id" = "w"."SubscriptionId" AND ("w"."Ping" OR "w0"."State" = 0) AND ("w0"."PausedUntilUtcTicks" IS NULL OR "w0"."PausedUntilUtcTicks" <= @2)) AND "w"."Scope" = @3
        GROUP BY "w"."SubscriptionId"
        ORDER BY MIN(CASE
            WHEN "w1"."PausedUntilUtcTicks" > "w"."DueUtcTicks" THEN "w1"."PausedUntilUtcTicks"
            ELSE "w"."DueUtcTicks"
        END)
        LIMIT @4
        ---
        SELECT "w"."Id"
        FROM "webhook_deliveries" AS "w"
        WHERE (("w"."State" = 0 AND "w"."DueUtcTicks" <= @0) OR ("w"."State" = 1 AND "w"."LeaseExpiresUtcTicks" <= @1)) AND EXISTS (
            SELECT 1
            FROM "webhook_subscriptions" AS "w0"
            WHERE "w0"."Id" = "w"."SubscriptionId" AND ("w"."Ping" OR "w0"."State" = 0) AND ("w0"."PausedUntilUtcTicks" IS NULL OR "w0"."PausedUntilUtcTicks" <= @2)) AND "w"."Scope" = @3 AND "w"."SubscriptionId" = @4
        ORDER BY "w"."Ping" DESC, CASE
            WHEN "w"."DueUtcTicks" < @5 THEN @5
            ELSE "w"."DueUtcTicks"
        END, "w"."Attempts", "w"."Id"
        LIMIT @6
        ---
        UPDATE "webhook_deliveries" AS "w"
        SET "State" = @0,
            "LeaseToken" = @1,
            "LeaseExpiresUtcTicks" = @2
        WHERE "w"."Id" = @3 AND (("w"."State" = 0 AND "w"."DueUtcTicks" <= @4) OR ("w"."State" = 1 AND "w"."LeaseExpiresUtcTicks" <= @5))
        ---
        SELECT "w"."Id", "w"."AgeFromUtcTicks", "w"."Attempts", "w"."CompletedUtcTicks", "w"."CreatedUtcTicks", "w"."DueUtcTicks", "w"."EndReason", "w"."LastClass", "w"."LastStatus", "w"."LeaseExpiresUtcTicks", "w"."LeaseToken", "w"."MessageId", "w"."Ping", "w"."Scope", "w"."State", "w"."SubscriptionId", "w"."UrlAcceptedUtcTicks"
        FROM "webhook_deliveries" AS "w"
        WHERE "w"."LeaseToken" = @0 AND "w"."State" = 1
        """;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WithoutTheOptionAClaimSendsTheStatementsItSentBefore(
        bool mapped
    )
    {
        var log = new StatementLog();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                interceptors: [log],
                groups: mapped
            );
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        await fixture.Worker().FanOutAsync(default);
        log.Texts.Clear();

        Assert.Single(await fixture.Worker().ClaimAsync(default));

        Assert.Equal(
            ClaimWithoutACap.ReplaceLineEndings("\n"),
            string.Join("\n---\n", log.Texts.Select(Numbered))
                .ReplaceLineEndings("\n")
        );
    }

    // SQLite runs these queries in the other tests; the servers get the same
    // ones, so the translation is checked without them.
    [Theory]
    [InlineData("sqlite")]
    [InlineData("postgres")]
    [InlineData("sqlserver")]
    public async Task EveryProviderTranslatesTheQueriesOfTheGroups(
        string provider
    )
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        await using var context = new WebhookStoreFixture.GroupedContext(
            WebhookStoreShapeTests.Options<WebhookStoreFixture.WebhookContext>(
                provider
            ),
            0
        );
        string[] names = ["a", "b"];

        foreach (
            string text in new[]
            {
                fixture
                    .Worker()
                    .OpenTurns(context, 1, Cap)
                    .Take(50)
                    .ToQueryString(),
                WebhookWorker.GroupFlights(context, 1, names).ToQueryString(),
                WebhookWorker.DueGroups(context, 1).ToQueryString(),
                fixture.Worker().OpenMembers(context, 1, names).ToQueryString(),
            }
        )
        {
            Assert.Contains(
                "webhook_scope_groups",
                text,
                StringComparison.Ordinal
            );
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task TheScopesOfAGroupShareItsCap(bool retry) =>
        SharedAsync(false, retry);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerTheScopesOfAGroupShareItsCap()
    {
        await SharedAsync(true, false);
        await SharedAsync(true, true);
    }

    [Fact]
    public Task OneNodeNeverPassesTheCapAndTheNextClaimCountsTheOthers() =>
        RaceAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerOneNodeNeverPassesTheCapAndTheNextClaimCountsTheOthers() =>
        RaceAsync(true);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task AGroupTakesOneTurnAndServesEachOfItsScopes(bool full) =>
        TurnsAsync(false, full);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerAGroupTakesOneTurnAndServesEachOfItsScopes()
    {
        await TurnsAsync(true, false);
        await TurnsAsync(true, true);
    }

    // A group is named by its first scope, and here another one comes first
    // between two reads of the claim.
    [Fact]
    public Task AScopeThatJoinsDuringAClaimHidesNothingInFlight() =>
        JoinsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAScopeThatJoinsDuringAClaimHidesNothingInFlight() =>
        JoinsAsync(true);

    [Fact]
    public Task AMovedScopeCountsForItsNewGroup() => MoveAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAMovedScopeCountsForItsNewGroup() => MoveAsync(true);

    [Fact]
    public Task AScopeSetByManyCallsAtOnceHasOneGroup() => SetAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAScopeSetByManyCallsAtOnceHasOneGroup() => SetAsync(true);

    [Fact]
    public Task APurgeAndTheClaimsOfItsGroupRunTogether() => PurgeAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAPurgeAndTheClaimsOfItsGroupRunTogether() =>
        PurgeAsync(true);

    [Fact]
    public Task AScopeMovesWhileClaimsRun() => MovesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAScopeMovesWhileClaimsRun() => MovesAsync(true);

    // A purge that stops before its commit, with every row of its scope
    // locked, holds back no claim of the other scopes of the group. SQLite has
    // one writer, so this one needs a server.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ServerAnOpenPurgeHoldsBackNoClaimOfItsGroup()
    {
        var stop = new StopAtGroupDelete();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                true,
                interceptors: [stop],
                configure: options => options.PerGroupInFlight = Cap,
                groups: true
            );
        await SeedAsync(fixture, ["kept"], 2);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        var rows = new Seed();
        rows.Add(
            "gone",
            rows.Subscribe("gone"),
            1,
            now + TimeSpan.TicksPerHour
        );
        await rows.SaveAsync(fixture);
        await GroupAsync(fixture, "account", "gone", "kept");

        Task purge = WebhookGateTests
            .Service(fixture)
            .PurgeScopeAsync("gone", default);
        try
        {
            await stop.Reached.Task.WaitAsync(Guard);
            Assert.Equal(
                2,
                (
                    await fixture.Worker().ClaimAsync(default).WaitAsync(Guard)
                ).Length
            );
            Assert.False(purge.IsCompleted);
        }
        finally
        {
            stop.Release.TrySetResult();
        }
        await purge.WaitAsync(Guard);
        Assert.Equal(["kept"], await StoredAsync(fixture));
    }

    // The deliveries of a group in flight above a cap that was lowered go on,
    // and it takes no more until it is under the new one.
    [Fact]
    public async Task ALoweredCapHoldsFromTheNextClaim()
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            configure: options => options.PerGroupInFlight = 7
        );
        await SeedAsync(fixture, ["a", "b", "c", "d"], 4);
        await GroupAsync(fixture, "account", "a", "b", "c", "d");
        WebhookDeliveryRecord[] before = await fixture
            .Worker()
            .ClaimAsync(default);
        Assert.Equal(7, before.Length);

        // As a node that starts again with the new value.
        fixture.Runtime.Options.PerGroupInFlight = 4;
        WebhookWorker node = new(fixture.Runtime, fixture.Router, new(0));
        Assert.Empty(await node.ClaimAsync(default));
        await EndSomeAsync(3);
        Assert.Empty(await node.ClaimAsync(default));
        await EndSomeAsync(1);
        Assert.Single(await node.ClaimAsync(default));

        Task<int> EndSomeAsync(int count)
        {
            Guid[] ids = [.. before.Take(count).Select(row => row.Id)];
            before = before[count..];
            return fixture.ReadAsync(context =>
                context
                    .Set<WebhookDeliveryRecord>()
                    .Where(row => ids.Contains(row.Id))
                    .ExecuteDeleteAsync()
            );
        }
    }

    // Eight places. The groups have six scopes with rows each, and a claim
    // reads the rows of the scopes it takes from, not of the others: next to
    // as many scopes without a group it sends one statement more.
    [Theory]
    [InlineData(8, 1)]
    [InlineData(4, 2)]
    [InlineData(2, 4)]
    public async Task AClaimOfGroupsSendsOneStatementMoreThanOneOfScopes(
        int groups,
        int scopesTaken
    )
    {
        string[] scopes =
        [
            .. Enumerable.Range(0, groups * scopesTaken).Select(Name),
        ];
        int alone = await CountAsync(fixture => SeedAsync(fixture, scopes, 3));
        int grouped = await CountAsync(async fixture =>
        {
            for (int group = 0; group < groups; group++)
            {
                string[] members =
                [
                    .. Enumerable.Range(group * 6, 6).Select(Name),
                ];
                await SeedAsync(fixture, members, 3);
                await GroupAsync(fixture, "account" + group, members);
            }
        });

        // The turns, what is in flight, two reads for each scope, a lease for
        // each delivery and the read of what was won.
        Assert.Equal(2 + 2 * 8 + 8 + 1, alone);
        Assert.Equal(alone + 1, grouped);

        static async Task<int> CountAsync(Func<WebhookStoreFixture, Task> seed)
        {
            var log = new StatementLog();
            await using WebhookStoreFixture fixture =
                await WebhookStoreFixture.CreateAsync(
                    interceptors: [log],
                    configure: options => options.PerGroupInFlight = Cap,
                    groups: true
                );
            await seed(fixture);
            log.Texts.Clear();
            Assert.Equal(
                8,
                (await fixture.Worker().ClaimAsync(default, 8)).Length
            );
            return log.Texts.Count;
        }
    }

    // Test messages and challenges hold a place, and so does a scope of the
    // group that has nothing due.
    [Fact]
    public async Task EveryDeliveryInFlightCounts()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long lease = now + TimeSpan.TicksPerMinute;
        var rows = new Seed();
        rows.Add("a", rows.Subscribe("a"), 1, now, lease, ping: true);
        rows.Add("b", rows.Subscribe("b"), 2, now, lease);
        rows.Add("c", rows.Subscribe("c"), 1, now, lease, ping: true);
        Guid ping = rows.Subscribe("d");
        rows.Add("d", ping, 2, now);
        rows.Add("d", ping, 1, now, ping: true);
        await rows.SaveAsync(fixture);
        await GroupAsync(fixture, "account", "a", "b", "c", "d");

        // A test message goes first, and takes the last place of the group.
        Assert.True(
            Assert.Single(await fixture.Worker().ClaimAsync(default)).Ping
        );
        Assert.Empty(await fixture.Worker().ClaimAsync(default));
    }

    [Fact]
    public async Task ADeliveryWhoseCheckFailedHoldsAPlaceOfItsGroup()
    {
        var gate = new ScriptedGate
        {
            Ask = (check, _) =>
                check.Scope.StartsWith("down", StringComparison.Ordinal)
                    ? throw new InvalidOperationException("down")
                    : new(WebhookGateDecision.Send),
        };
        await using WebhookStoreFixture fixture = await CreateAsync(
            extra: services => services.AddSingleton<IWebhookDeliveryGate>(gate)
        );
        foreach (string scope in new[] { "down1", "down2", "down3", "up" })
        {
            await fixture.SubscribeAsync(scope);
            await fixture.PublishAsync(scope);
            await fixture.PublishAsync(scope);
        }
        await GroupAsync(fixture, "account", "down1", "down2", "down3");
        await fixture.PassAsync();
        await fixture.PassAsync();

        WebhookDeliveryRecord[] rows = await fixture.DeliveriesAsync();
        Assert.Equal(
            Cap,
            rows.Count(row => row.State == WebhookDeliveryState.Leased)
        );
        Assert.Equal(
            ["up", "up"],
            rows.Where(row => row.State == WebhookDeliveryState.Delivered)
                .Select(row => row.Scope)
        );
        Assert.Equal(1, rows.Count(row => row.State == default));
    }

    // Four clients of one account with an endpoint that hangs. Without the cap
    // they take all eight places, and the last scope gets none.
    [Fact]
    public async Task SlowScopesOfAGroupLeavePlacesToTheOthers()
    {
        var held = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        await using WebhookStoreFixture fixture = await CreateAsync(
            configure: options => options.Parallelism = 8
        );
        fixture.Receiver.Answer = request => new ReceiverAnswer(
            200,
            Hold: request.Path == "/slow" ? held.Task : null
        );
        string[] slow = ["a1", "a2", "a3", "a4"];
        foreach (string scope in slow)
        {
            await fixture.SubscribeAsync(
                scope,
                "http://hooks.example.com:8080/slow"
            );
            for (int index = 0; index < 4; index++)
            {
                await fixture.PublishAsync(scope);
            }
        }
        await GroupAsync(fixture, "account", slow);
        await fixture.SubscribeAsync("other");
        await fixture.Worker().FanOutAsync(default);
        int slowSent = await fixture.Worker().StartAsync(null, default);

        await fixture.PublishAsync("other");
        await fixture.Worker().FanOutAsync(default);
        Assert.Equal(1, await fixture.Worker().StartAsync(null, default));
        Assert.Equal(Cap, slowSent);
        await UntilAsync(async () =>
            (await fixture.DeliveriesAsync())
                .Single(row => row.Scope == "other")
                .State == WebhookDeliveryState.Delivered
        );

        held.SetResult();
        await fixture.Worker().DrainAsync().WaitAsync(Guard);
    }

    [Fact]
    public async Task TheLeasesOfADeadNodeFreeTheirPlaces()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        await SeedAsync(fixture, ["a", "b", "c"], 4);
        await GroupAsync(fixture, "account", "a", "b", "c");
        WebhookWorker dead = new(fixture.Runtime, fixture.Router, new(0));

        Assert.Equal(Cap, (await dead.ClaimAsync(default)).Length);
        Assert.Empty(await fixture.Worker().ClaimAsync(default));
        fixture.Clock.Advance(TimeSpan.FromSeconds(46));

        Assert.Equal(Cap, (await fixture.Worker().ClaimAsync(default)).Length);
    }

    [Fact]
    public async Task AGroupAndAScopeWithTheSameTextStayApart()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        await SeedAsync(fixture, ["a", "b", "account"], 4);
        await GroupAsync(fixture, "account", "a", "b");

        WebhookDeliveryRecord[] claimed = await fixture
            .Worker()
            .ClaimAsync(default);

        // Two for each subscription: the group is at four, under its cap.
        Assert.Equal(
            ["a", "a", "account", "account", "b", "b"],
            claimed.Select(row => row.Scope).Order()
        );
    }

    // A place in the round that a group no longer needs is not kept: the next
    // rows start from its first scope again.
    [Fact]
    public async Task ThePlaceReachedInAGroupEndsWithItsWork()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        await GroupAsync(fixture, "account", "a", "b", "c");
        foreach (string expected in new[] { "a", "a" })
        {
            await SeedAsync(fixture, ["a", "b", "c"], 1);
            Assert.Equal(expected, await NextAsync());
            await EndAsync(fixture, WebhookDeliveryState.Pending);
            await fixture.Worker().MaintainAsync(default);
        }

        async Task<string> NextAsync()
        {
            string scope = Assert
                .Single(await fixture.Worker().ClaimAsync(default, 1))
                .Scope;
            await EndAsync(fixture, WebhookDeliveryState.Leased);
            return scope;
        }
    }

    // Room for five and one slot: a claim reads the next scopes of the group
    // and takes one, and the others keep their turn.
    [Fact]
    public async Task AScopeThatWasReadAndNotTakenKeepsItsTurn()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        string[] account = [.. Enumerable.Range(0, 6).Select(Name)];
        await SeedAsync(fixture, account, 3);
        await GroupAsync(fixture, "account", account);
        var served = new List<string>();
        for (int claim = 0; claim < 2 * account.Length; claim++)
        {
            served.Add(
                Assert
                    .Single(await fixture.Worker().ClaimAsync(default, 1))
                    .Scope
            );
            await EndAsync(fixture, WebhookDeliveryState.Leased);
        }

        Assert.Equal([.. account, .. account], served);
    }

    [Fact]
    public async Task EachChangeOfAGroupIsAudited()
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture = await CreateAsync(
            extra: watch.Register
        );
        IWebhookScopeGroups groups = Groups(fixture);

        await groups.SetAsync("tenant", "one", default);
        await groups.SetAsync("tenant", "one", default);
        await groups.SetAsync("tenant", "two", default);
        await groups.SetAsync("tenant", null, default);
        await groups.SetAsync("tenant", null, default);

        Assert.Empty(await StoredAsync(fixture));
        Assert.All(watch.Drafts, draft =>
        {
            Assert.Equal("webhooks.scope-group-changed", draft.Reason?.Code);
            Assert.Equal("tenant", draft.EntityKey);
            Assert.Equal(AuditAction.Modified, draft.Action);
        });
        Assert.Equal(
            [(null, "one"), ("one", "two"), ("two", null)],
            watch
                .Drafts.Select(draft => Assert.Single(draft.Changes))
                .Select(change =>
                    (Text(change.OldValue), Text(change.NewValue))
                )
        );

        static string? Text(JsonElement? value) => value?.GetString();
    }

    [Fact]
    public async Task AGroupOrAScopeThatIsNotValidIsRefused()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        IWebhookScopeGroups groups = Groups(fixture);
        foreach (
            string group in new[] { "", " ", "a\nb", new string('g', 201) }
        )
        {
            Assert.Equal(
                WebhookErrors.Invalid,
                (
                    await Assert.ThrowsAsync<WebhookException>(() =>
                        groups.SetAsync("tenant", group, default)
                    )
                ).Code
            );
        }
        foreach (string scope in new[] { "", "missing/tenant" })
        {
            Assert.Equal(
                WebhookErrors.NotFound,
                (
                    await Assert.ThrowsAsync<WebhookException>(() =>
                        groups.SetAsync(scope, "account", default)
                    )
                ).Code
            );
        }
        Assert.Empty(await StoredAsync(fixture));
        await groups.SetAsync("tenant", new string('g', 200), default);
        Assert.Single(await StoredAsync(fixture));
    }

    [Fact]
    public async Task WithoutTheTableASetNamesTheMissingCall()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                Groups(fixture).SetAsync("tenant", "account", default)
            );

        Assert.Contains(
            "ApplyTasselliWebhookGroups",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task WithTheCapAndWithoutTheTableThePassFailsAndSendsNothing()
    {
        using var watch = new DisableWatch();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                configure: options => options.PerGroupInFlight = Cap,
                extra: watch.Register
            );
        await fixture.SubscribeAsync();
        await fixture.PublishAsync();
        WebhookDispatcher dispatcher =
            fixture.Services.GetRequiredService<WebhookDispatcher>();

        for (int pass = 0; pass < 2; pass++)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await dispatcher.PassAsync(new TenantDatabase(0), default)
            );
        }

        Assert.Empty(await fixture.DeliveriesAsync());
        Assert.Empty(fixture.Receiver.Requests);
        Assert.Single(watch.Lines, line =>
            line.Contains(
                "ApplyTasselliWebhookGroups",
                StringComparison.Ordinal
            )
        );
    }

    [Fact]
    public async Task APurgeDeletesTheGroupOfItsScopeOnly()
    {
        await using WebhookStoreFixture fixture = await CreateAsync();
        await GroupAsync(fixture, "account", "gone", "kept");

        await WebhookGateTests
            .Service(fixture)
            .PurgeScopeAsync("gone", default);

        Assert.Equal(["kept"], await StoredAsync(fixture));
    }

    // Four scopes with more rows than the cap, whose own caps would let them
    // take all the places, and one scope without a group.
    private static async Task SharedAsync(bool server, bool retry)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            server,
            retry: retry
        );
        string[] account = ["a", "b", "c", "d"];
        await SeedAsync(fixture, [.. account, "other"], 4, subscriptions: 2);
        await GroupAsync(fixture, "account", account);

        WebhookDeliveryRecord[] claimed = await fixture
            .Worker()
            .ClaimAsync(default);

        Assert.Equal(Cap, claimed.Count(row => account.Contains(row.Scope)));
        Assert.Equal(
            account,
            claimed
                .Select(row => row.Scope)
                .Where(account.Contains)
                .Distinct()
                .Order()
        );
        // A scope without a group keeps its own caps.
        Assert.Equal(4, claimed.Count(row => row.Scope == "other"));
        Assert.Empty(await fixture.Worker().ClaimAsync(default));
    }

    // Workers with a memory of their own, as on several nodes, that claim at
    // the same moment. Together they can pass the cap; a claim after them
    // counts what they took. Each round frees every place.
    private static async Task RaceAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        string[] account = [.. Enumerable.Range(0, 12).Select(Name)];
        await SeedAsync(fixture, account, 40);
        await GroupAsync(fixture, "account", account);
        WebhookWorker[] nodes =
        [
            .. Enumerable
                .Range(0, 4)
                .Select(_ => new WebhookWorker(
                    fixture.Runtime,
                    fixture.Router,
                    new(0)
                )),
        ];
        var served = new HashSet<string>();
        for (int round = 0; round < 20; round++)
        {
            using var start = new Barrier(nodes.Length);
            WebhookDeliveryRecord[][] claimed = await Task.WhenAll(
                    nodes.Select(node =>
                        Task.Factory.StartNew(
                                () =>
                                {
                                    start.SignalAndWait(Guard);
                                    return node.ClaimAsync(default, 8);
                                },
                                default,
                                TaskCreationOptions.LongRunning,
                                TaskScheduler.Default
                            )
                            .Unwrap()
                    )
                )
                .WaitAsync(Guard);
            Assert.All(claimed, rows => Assert.InRange(rows.Length, 0, Cap));
            int held = claimed.Sum(rows => rows.Length);
            Assert.InRange(held, 1, Cap * nodes.Length);
            Assert.Equal(held, await LeasedAsync(fixture));
            Assert.Equal(
                Math.Max(0, Cap - held),
                (await nodes[0].ClaimAsync(default, 8)).Length
            );
            served.UnionWith(
                claimed.SelectMany(rows => rows).Select(row => row.Scope)
            );
            await EndAsync(fixture, WebhookDeliveryState.Leased);
        }
        Assert.Equal(account.Length, served.Count);
    }

    // Six scopes of a group, of which three are purged while two nodes claim
    // and end what they took.
    private static async Task PurgeAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        string[] account = [.. Enumerable.Range(0, 6).Select(Name)];
        string[] gone = account[..3];
        await SeedAsync(fixture, account, 20);
        await GroupAsync(fixture, "account", account);

        await WhileClaimsRunAsync(fixture, async () =>
        {
            foreach (string scope in gone)
            {
                await WebhookGateTests
                    .Service(fixture)
                    .PurgeScopeAsync(scope, default);
            }
        });

        Assert.Equal(account[3..], await StoredAsync(fixture));
        Assert.DoesNotContain(await fixture.DeliveriesAsync(), row =>
            gone.Contains(row.Scope)
        );
        await AllServedAsync(fixture);
    }

    // A scope that goes from one group to another and out of both while two
    // nodes claim: no claim fails, and no row is lost.
    private static async Task MovesAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        await SeedAsync(fixture, ["a", "b", "moves"], 60);
        await GroupAsync(fixture, "one", "a", "moves");
        await GroupAsync(fixture, "two", "b");

        await WhileClaimsRunAsync(fixture, async () =>
        {
            for (int round = 0; round < 5; round++)
            {
                foreach (string? group in new[] { "two", null, "one" })
                {
                    await Groups(fixture).SetAsync("moves", group, default);
                }
            }
        });

        Assert.Equal(["a", "b", "moves"], await StoredAsync(fixture));
        await AllServedAsync(fixture);
    }

    // Two nodes claim and end their rows until the change is done and each has
    // claimed once more.
    private static async Task WhileClaimsRunAsync(
        WebhookStoreFixture fixture,
        Func<Task> change
    )
    {
        var done = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task[] nodes =
        [
            .. Enumerable
                .Range(0, 2)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        WebhookWorker node = new(
                            fixture.Runtime,
                            fixture.Router,
                            new(0)
                        );
                        bool last;
                        do
                        {
                            last = done.Task.IsCompleted;
                            await EndAsync(
                                fixture,
                                await node.ClaimAsync(default, 2)
                            );
                        } while (!last);
                    })
                ),
        ];
        try
        {
            await Task.Run(change).WaitAsync(Guard);
        }
        finally
        {
            done.SetResult();
        }
        await Task.WhenAll(nodes).WaitAsync(Guard);
    }

    // Claims until nothing is due, and leaves no row behind.
    private static async Task AllServedAsync(WebhookStoreFixture fixture)
    {
        WebhookDeliveryRecord[] claimed;
        do
        {
            claimed = await fixture.Worker().ClaimAsync(default);
            await EndAsync(fixture, claimed);
        } while (claimed.Length > 0);
        Assert.Empty(await fixture.DeliveriesAsync());
    }

    private static Task<int> EndAsync(
        WebhookStoreFixture fixture,
        WebhookDeliveryRecord[] rows
    )
    {
        Guid[] ids = [.. rows.Select(row => row.Id)];
        return fixture.ReadAsync(context =>
            context
                .Set<WebhookDeliveryRecord>()
                .Where(row => ids.Contains(row.Id))
                .ExecuteDeleteAsync()
        );
    }

    // Thirty scopes of a group, room for one delivery of it, and three scopes
    // without a group whose names come after. With full, a claim and a
    // maintenance find the group at its cap before its delivery ends.
    private static async Task TurnsAsync(bool server, bool full)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(
            server,
            options =>
            {
                options.Parallelism = 2;
                options.PerScopeInFlight = 1;
                options.PerSubscriptionInFlight = 1;
                options.PerGroupInFlight = 1;
            }
        );
        string[] account = [.. Enumerable.Range(0, 30).Select(Name)];
        string[] others = ["x", "y", "z"];
        await SeedAsync(fixture, account, 3);
        await SeedAsync(fixture, others, 70);
        await GroupAsync(fixture, "account", account);

        var served = new List<string>();
        while (served.Count < 2 * account.Length * (1 + others.Length))
        {
            string scope = Assert
                .Single(await fixture.Worker().ClaimAsync(default, 1))
                .Scope;
            served.Add(scope);
            if (full && account.Contains(scope))
            {
                await fixture.Worker().MaintainAsync(default);
                string next = Assert
                    .Single(await fixture.Worker().ClaimAsync(default, 1))
                    .Scope;
                Assert.DoesNotContain(next, account);
                served.Add(next);
            }
            await EndAsync(fixture, WebhookDeliveryState.Leased);
        }

        // Two rounds inside the group, in the order of the names both times.
        Assert.Equal([.. account, .. account], served.Where(account.Contains));
        Assert.All(others, other =>
            Assert.Equal(60, served.Count(scope => scope == other))
        );
    }

    private static async Task JoinsAsync(bool server)
    {
        var between = new BeforeSecondRead();
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync(
                server,
                interceptors: [between],
                configure: options => options.PerGroupInFlight = Cap,
                groups: true
            );
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        var rows = new Seed();
        for (int index = 0; index < Cap - 1; index++)
        {
            rows.Add(
                "b",
                rows.Subscribe("b"),
                1,
                now,
                now + TimeSpan.TicksPerMinute
            );
        }
        rows.Add("c", rows.Subscribe("c"), 4, now);
        await rows.SaveAsync(fixture);
        await GroupAsync(fixture, "account", "b", "c");

        between.Run = () => Groups(fixture).SetAsync("a", "account", default);
        Assert.Single(await fixture.Worker().ClaimAsync(default, 8));
        Assert.Null(between.Run);
    }

    private static async Task MoveAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        long lease = now + TimeSpan.TicksPerMinute;
        var rows = new Seed();
        rows.Add("moves", rows.Subscribe("moves"), 2, now, lease);
        rows.Add("moves", rows.Subscribe("moves"), 2, now, lease);
        rows.Add("left", rows.Subscribe("left"), 1, now, lease);
        rows.Add("left", rows.Subscribe("left"), 2, now);
        rows.Add("joined", rows.Subscribe("joined"), 1, now, lease);
        rows.Add("joined", rows.Subscribe("joined"), 2, now);
        await rows.SaveAsync(fixture);
        await GroupAsync(fixture, "old", "moves", "left");
        await GroupAsync(fixture, "new", "joined");

        // The old group is full; the new one has four places.
        WebhookWorker worker = fixture.Worker();
        Assert.Equal(["joined"], await ScopesAsync(1));

        await Groups(fixture).SetAsync("moves", "new", default);

        // Now the new one is over its cap and the old one has room.
        Assert.Equal(["left", "left"], await ScopesAsync(8));

        async Task<string[]> ScopesAsync(int limit) =>
            [
                .. (await worker.ClaimAsync(default, limit)).Select(row =>
                    row.Scope
                ),
            ];
    }

    private static async Task SetAsync(bool server)
    {
        await using WebhookStoreFixture fixture = await CreateAsync(server);
        for (int round = 0; round < 5; round++)
        {
            string scope = "scope" + round;
            await Task.WhenAll(
                    Enumerable
                        .Range(0, 3)
                        .Select(index =>
                            Task.Run(() =>
                                Groups(fixture)
                                    .SetAsync(scope, "group" + index, default)
                            )
                        )
                )
                .WaitAsync(Guard);
        }

        Assert.Equal(
            Enumerable.Range(0, 5).Select(round => "scope" + round),
            await StoredAsync(fixture)
        );
    }

    private static Task<WebhookStoreFixture> CreateAsync(
        bool server = false,
        Action<WebhookOptions>? configure = null,
        Action<IServiceCollection>? extra = null,
        bool retry = false
    ) =>
        WebhookStoreFixture.CreateAsync(
            server,
            configure: options =>
            {
                options.PerGroupInFlight = Cap;
                // Room for a full group and a scope beside it.
                options.Parallelism = 9;
                configure?.Invoke(options);
            },
            extra: extra,
            retry: retry,
            groups: true
        );

    private static IWebhookScopeGroups Groups(WebhookStoreFixture fixture) =>
        fixture.Services.GetRequiredService<IWebhookScopeGroups>();

    private static async Task GroupAsync(
        WebhookStoreFixture fixture,
        string group,
        params string[] scopes
    )
    {
        foreach (string scope in scopes)
        {
            await Groups(fixture).SetAsync(scope, group, default);
        }
    }

    // Due rows of each scope, count for each of its subscriptions.
    private static async Task SeedAsync(
        WebhookStoreFixture fixture,
        string[] scopes,
        int count,
        int subscriptions = 1
    )
    {
        long now = fixture.Clock.GetUtcNow().UtcTicks;
        var rows = new Seed();
        foreach (string scope in scopes)
        {
            for (int index = 0; index < subscriptions; index++)
            {
                rows.Add(scope, rows.Subscribe(scope), count, now);
            }
        }
        await rows.SaveAsync(fixture);
    }

    private static Task<int> EndAsync(
        WebhookStoreFixture fixture,
        WebhookDeliveryState state
    ) =>
        fixture.ReadAsync(context =>
            context
                .Set<WebhookDeliveryRecord>()
                .Where(row => row.State == state)
                .ExecuteDeleteAsync()
        );

    private static Task<int> LeasedAsync(WebhookStoreFixture fixture) =>
        fixture.ReadAsync(context =>
            context
                .Set<WebhookDeliveryRecord>()
                .CountAsync(row => row.State == WebhookDeliveryState.Leased)
        );

    private static Task<string[]> StoredAsync(WebhookStoreFixture fixture) =>
        fixture.ReadAsync(context =>
            context
                .Set<WebhookScopeGroupRecord>()
                .Select(row => row.Scope)
                .OrderBy(scope => scope)
                .ToArrayAsync()
        );

    private static async Task UntilAsync(Func<Task<bool>> reached)
    {
        using var guard = new CancellationTokenSource(Guard);
        while (!await reached())
        {
            await Task.Delay(20, guard.Token);
        }
    }

    private static string Name(int index) =>
        "a" + index.ToString("00", CultureInfo.InvariantCulture);

    private static string Numbered(string statement)
    {
        var numbers = new Dictionary<string, string>();
        return Parameter()
            .Replace(statement, match =>
            {
                if (!numbers.TryGetValue(match.Value, out string? number))
                {
                    number = "@" + numbers.Count;
                    numbers[match.Value] = number;
                }
                return number;
            });
    }

    [GeneratedRegex(@"@\w+")]
    private static partial Regex Parameter();

    // Holds the delete of a group row until it is released.
    private sealed class StopAtGroupDelete : DbCommandInterceptor
    {
        public TaskCompletionSource Reached { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async ValueTask<int> NonQueryExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            int result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                command.CommandText.StartsWith(
                    "DELETE",
                    StringComparison.Ordinal
                )
                && command.CommandText.Contains(
                    "webhook_scope_groups",
                    StringComparison.Ordinal
                )
            )
            {
                Reached.TrySetResult();
                await Release.Task.WaitAsync(Guard, cancellationToken);
            }
            return result;
        }
    }

    // Runs once, after the first read is over and before the second.
    private sealed class BeforeSecondRead : DbCommandInterceptor
    {
        private int _reads;

        public Func<Task>? Run { get; set; }

        public override async ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (Run is { } run && ++_reads == 2)
            {
                Run = null;
                await run();
            }
            return result;
        }
    }

    private sealed class StatementLog : DbCommandInterceptor
    {
        public List<string> Texts { get; } = [];

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Texts.Add(command.CommandText);
            return ValueTask.FromResult(result);
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Texts.Add(command.CommandText);
            return ValueTask.FromResult(result);
        }
    }
}
