using System.Collections.Concurrent;
using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Idempotency;
using Tasselli.Application.Mailing;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.Secrets;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Idempotency;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Mailing;
using Tasselli.Security.DataProtection;
using Tasselli.Templating.Scriban;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The router over the list and the contexts of the host (RFC 0017).
public sealed class TenantDatabaseSourceTests
{
    private static readonly CancellationToken None = CancellationToken.None;
    private static readonly string[] ErasedStores =
    [
        "idempotency_requests",
        "mail",
        "notifications",
    ];
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(30);

    // The row beside a good one, of index 2, the rule it breaks and the
    // databases that work over every database finds broken.
    public static TheoryData<string, string, short[]> BrokenRows =>
        new()
        {
            { "null entry", "is null", [-1] },
            { "zero", "index 0", [-1] },
            { "negative", "Index -3 is negative", [-1] },
            { "blank", "of index 3 is not valid", [3] },
            { "control", "of index 3 is not valid", [3] },
            { "long", "of index 3 is not valid", [3] },
            { "null id", "of index 3 is not valid", [3] },
        };

    // Two rows that no rule can choose between while both are new.
    public static TheoryData<string, string, string, short[], short[]> Pairs =>
        new()
        {
            {
                "index twice",
                "Index 2 is listed twice",
                "Index 2 belonged to another tenant",
                [2],
                [-1]
            },
            {
                "row twice",
                "Index 2 is listed twice",
                "Index 2 is listed twice",
                [2],
                [-1]
            },
            {
                "id twice",
                "of index 3 is listed twice",
                "of index 3 had index 2 before",
                [2, 3],
                [3]
            },
            {
                "case",
                "of index 3 is listed twice",
                "of index 3 had index 2 before",
                [2, 3],
                [3]
            },
            {
                "trailing space",
                "of index 3 is listed twice",
                "of index 3 had index 2 before",
                [2, 3],
                [3]
            },
        };

    [Fact]
    public Task Every_member_answers_from_the_host() => MembersAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Every_member_answers_from_the_host_on_the_test_server() =>
        MembersAsync(true);

    [Fact]
    public Task Mail_leaves_with_the_transaction_of_a_host_context() =>
        MailAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Mail_leaves_with_the_transaction_of_a_host_context_on_the_test_server() =>
        MailAsync(true);

    [Fact]
    public Task A_refused_opening_stops_one_database_until_the_next_pass() =>
        RefusalAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_refused_opening_stops_one_database_until_the_next_pass_on_the_test_server() =>
        RefusalAsync(true);

    [Fact]
    public Task A_suspended_tenant_keeps_erasure_and_stops_dispatch() =>
        SuspendedAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_suspended_tenant_keeps_erasure_and_stops_dispatch_on_the_test_server() =>
        SuspendedAsync(true);

    [Fact]
    public async Task A_tenant_added_after_the_read_is_found_with_one_more()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        ITenantDatabaseRouter router = Router(await host.StartAsync());
        await host.AddAsync("b");
        int reads = host.Reads;

        await using (SessionDb session = host.Session("b"))
        {
            Assert.Equal((short)2, await router.IndexOfAsync(session, None));
        }
        Assert.Equal(reads + 1, host.Reads);
        Assert.Equal((short)2, (await router.ForScopeAsync("b", None))?.Index);
        Assert.Equal(reads + 1, host.Reads);

        // Unknown is an answer of a new read too.
        host.Clock.Advance(HostTenantList.ExtraGap);
        host.Pools["c"] = host.Pools["a"];
        await using (SessionDb unknown = host.Session("c"))
        {
            Assert.Null(await router.IndexOfAsync(unknown, None));
        }
        Assert.Equal(reads + 2, host.Reads);

        // An erasure never works on an older list.
        await host.AddAsync("d");
        Assert.Equal([0, 1, 2, 4], await IndexesAsync(router));
    }

    [Fact]
    public async Task A_tenant_added_right_after_a_read_waits_for_the_next()
    {
        using var clock = new WaitClock();
        var source = new CountingList("a");
        using var list = new HostTenantList(
            new(() => source),
            TimeSpan.FromSeconds(30),
            TimeSpan.FromMinutes(5),
            clock,
            NullLogger<HostTenantList>.Instance
        );
        Assert.Null(await list.FindAsync("b", None));
        Assert.Equal(1, source.Reads);

        source.Tenants = ["a", "b"];
        Task<TenantDatabaseEntry?> added = list.FindAsync("b", None).AsTask();
        Task<TenantDatabaseEntry?> unknown = list.FindAsync("c", None).AsTask();
        await clock.WaitedAsync(Wait);
        Assert.False(added.IsCompleted);
        clock.Advance(HostTenantList.ExtraGap);

        Assert.Equal((short)2, (await added.WaitAsync(Wait))?.Index);
        Assert.Null(await unknown.WaitAsync(Wait));
        Assert.Equal(2, source.Reads);

        // After a failure nobody waits, or an outage would hold every request.
        source.Tenants = null;
        clock.Advance(HostTenantList.ExtraGap);
        await ThrowsUnavailableAsync(() =>
            list.FindAsync("d", None).AsTask().WaitAsync(Wait)
        );
        await ThrowsUnavailableAsync(() =>
            list.FindAsync("d", None).AsTask().WaitAsync(Wait)
        );
        Assert.Equal(3, source.Reads);
    }

    [Fact]
    public async Task An_unreadable_list_throws_and_known_tenants_go_on()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        IHost app = await host.StartAsync();
        ITenantDatabaseRouter router = Router(app);
        ITenantScope scope = app.Services.GetRequiredService<ITenantScope>();
        host.Reading = _ => throw new IOException("Host=secret-host");
        host.Pools["new"] = host.Pools["a"];
        await using SessionDb known = host.Session("a");
        await using SessionDb unknown = host.Session("new");

        // Null would say that the scope or the context is wrong.
        await ThrowsUnavailableAsync(() =>
            router.IndexOfAsync(unknown, None).AsTask()
        );
        await ThrowsUnavailableAsync(() =>
            router.ForScopeAsync("new", None).AsTask()
        );
        await ThrowsUnavailableAsync(() =>
            router.ForTenantAsync("new", None).AsTask()
        );
        await ThrowsUnavailableAsync(() =>
            router.ForIndexAsync(9, None).AsTask()
        );
        await ThrowsUnavailableAsync(() => IndexesAsync(router));
        Assert.Equal(TenantListState.Unread, router.ListState);
        ValueTask<short?> index = router.IndexOfAsync(known, None);
        Assert.True(index.IsCompletedSuccessfully);
        Assert.Equal((short)1, await index);
        await scope.RunAsync("a", _ => Task.CompletedTask, None);

        host.Clock.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(TenantListState.TooOld, router.ListState);
        await ThrowsUnavailableAsync(() =>
            router.IndexOfAsync(known, None).AsTask()
        );
        await ThrowsUnavailableAsync(() =>
            router.OpenAsync(new(1), default, None).AsTask()
        );
        await ThrowsUnavailableAsync(() => router.SnapshotAsync(None).AsTask());
        await ThrowsUnavailableAsync(() =>
            scope.RunAsync("a", _ => Task.CompletedTask, None)
        );
        // An outage does not look like a suspension.
        Assert.True(router.AcceptsDispatch(new(1)));
        Assert.DoesNotContain(host.Logs, line =>
            line.Contains("secret", StringComparison.Ordinal)
        );

        host.Reading = null;
        host.Clock.Advance(HostTenantList.ExtraGap);
        Assert.Equal((short)1, await router.IndexOfAsync(known, None));
        Assert.Equal(TenantListState.Current, router.ListState);
    }

    [Fact]
    public async Task A_host_without_its_list_does_not_start()
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        host.Reading = _ => throw new IOException("down");
        await ThrowsUnavailableAsync(() => host.StartAsync());
    }

    [Fact]
    public async Task A_null_list_is_a_failed_read()
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        host.Listed = () => null;
        await Assert.ThrowsAsync<HostTenantListException>(() =>
            host.StartAsync()
        );

        host.Listed = () => [new("a", 1)];
        ITenantDatabaseRouter router = Router(await host.StartAsync());
        host.Listed = () => null;
        await Assert.ThrowsAsync<HostTenantListException>(() =>
            IndexesAsync(router)
        );
        Assert.Equal(TenantListState.Unread, router.ListState);
        Assert.Equal((short)1, (await router.ForTenantAsync("a", None))?.Index);
    }

    [Theory]
    [MemberData(nameof(BrokenRows))]
    public async Task A_row_that_breaks_a_rule_is_left_out_alone(
        string kind,
        string reason,
        short[] broken
    )
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        TenantDatabaseEntry good = new("Secret", 2);
        TenantDatabaseEntry? bad = kind switch
        {
            "null entry" => null,
            "zero" => new("bad-secret", 0),
            "negative" => new("bad-secret", -3),
            "blank" => new(" ", 3),
            "control" => new("secret\n", 3),
            "long" => new(new string('x', 129), 3),
            "null id" => new(null!, 3),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        host.Listed = () => [bad!, good];
        ITenantDatabaseRouter router = Router(await host.StartAsync());

        Assert.Equal([0, 2, .. broken], await IndexesAsync(router));
        Assert.Equal(
            (short)2,
            (await router.ForTenantAsync("Secret", None))?.Index
        );
        Assert.Null(await router.ForTenantAsync("other", None));
        await AssertLeftOutAsync(router, broken);
        // Once, however often the list is read.
        AssertReported(host, reason);

        // It leaves no trace: its index is still free.
        host.Listed = () => [good, new("c", 3)];
        Assert.Equal([0, 2, 3], await IndexesAsync(router));
        Assert.Empty(router.LeftOut);
        Assert.Equal((short)3, (await router.ForIndexAsync(3, None))?.Index);
    }

    [Theory]
    [MemberData(nameof(Pairs))]
    public async Task A_known_tenant_keeps_its_place_and_of_new_ones_none_has_it(
        string kind,
        string reason,
        string known,
        short[] both,
        short[] second
    )
    {
        TenantDatabaseEntry good = new("Secret", 2);
        TenantDatabaseEntry other = kind switch
        {
            "index twice" => new("b", 2),
            "row twice" => new("Secret", 2),
            "id twice" => new("Secret", 3),
            "case" => new("sECRET", 3),
            "trailing space" => new("Secret ", 3),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        // Whatever the order of the rows.
        foreach (bool first in new[] { true, false })
        {
            await using HostTenants host = await HostTenants.CreateAsync(false);
            TenantDatabaseEntry a = new("a", 1);
            TenantDatabaseEntry[] rows = first
                ? [a, good, other]
                : [a, other, good];
            host.Listed = () => rows;
            ITenantDatabaseRouter router = Router(await host.StartAsync());

            Assert.Equal([0, 1, .. both], await IndexesAsync(router));
            await AssertLeftOutAsync(
                router,
                both,
                good.TenantId,
                other.TenantId
            );
            AssertReported(host, reason);
            host.Logs.Clear();

            host.Listed = () => [a, good];
            Assert.Equal([0, 1, 2], await IndexesAsync(router));
            host.Listed = () => rows;
            Assert.Equal([0, 1, 2, .. second], await IndexesAsync(router));
            Assert.Equal(
                (short)2,
                (await router.ForTenantAsync("Secret", None))?.Index
            );
            await AssertLeftOutAsync(router, second);
            AssertReported(host, known);
        }
    }

    [Theory]
    [InlineData((short)1)]
    [InlineData((short)9)]
    [InlineData((short)0)]
    public async Task Two_rows_of_a_known_tenant_keep_its_suspension(
        short second
    )
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        host.Listed = () => [new("a", 1)];
        ITenantDatabaseRouter router = Router(await host.StartAsync());
        Assert.True(router.AcceptsDispatch(new(1)));

        // The row of another tenant, whose id differs in case, says nothing.
        host.Listed = () =>
            [new("a", 1), new("A", second) { Suspended = true }];
        short[] leftOut = [second == 9 ? second : (short)-1];
        Assert.Equal([0, 1, .. leftOut], await IndexesAsync(router));
        Assert.True(router.AcceptsDispatch(new(1)));

        host.Listed = () =>
            [new("a", 1), new("a", second) { Suspended = true }];
        Assert.Equal([0, 1, .. leftOut], await IndexesAsync(router));
        Assert.False(router.AcceptsDispatch(new(1)));
    }

    [Fact]
    public async Task A_tenant_left_out_is_unavailable_and_not_unknown()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost app = await host.StartAsync();
        ITenantDatabaseRouter router = Router(app);
        ITenantScope scope = app.Services.GetRequiredService<ITenantScope>();
        host.Listed = () => [new("a", 1), new("b", 7)];
        await IndexesAsync(router);
        int reads = host.Reads;

        await using SessionDb session = host.Session("b");
        await ThrowsUnavailableAsync(() =>
            router.ForTenantAsync("b", None).AsTask()
        );
        await ThrowsUnavailableAsync(() =>
            router.ForScopeAsync("b", None).AsTask()
        );
        await ThrowsUnavailableAsync(() =>
            router.IndexOfAsync(session, None).AsTask()
        );
        await ThrowsUnavailableAsync(() =>
            scope.RunAsync("b", _ => Task.CompletedTask, None)
        );
        // The index that it had is still named by its tokens and partitions.
        await AssertLeftOutAsync(router, [2, 7], "b");
        Assert.Equal(reads, host.Reads);
        Assert.Equal("left-out", router.FaultOf(new(7), default));

        host.Listed = null;
        Assert.Equal([0, 1, 2], await IndexesAsync(router));
        Assert.Equal((short)2, await router.IndexOfAsync(session, None));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_erasure_is_not_complete_while_a_row_is_left_out(
        bool unplaced
    )
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost app = await MailHostAsync(
            host,
            new RecordingTransport(),
            services =>
            {
                services.AddTasselliTenantMailErasure();
                services.AddTasselliNotificationErasure();
                services.AddTasselliIdempotencyStore<ControlDb>();
            }
        );
        Assert.Equal([0, 1, 2], await IndexesAsync(Router(app)));
        // A second tenant with the index of the first has none of its own.
        host.Listed = unplaced
            ? () => [new("a", 1), new("b", 2), new("c", 1)]
            : () => [new("a", 1), new("b", 9)];
        string[] stores = unplaced ? ["-1"] : ["2", "9"];

        SubjectErasureReport report = await EraseAsync();

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(
            ErasedStores.SelectMany(store =>
                stores.Select(index => store + ":" + index)
            ),
            report
                .Stores.Where(store =>
                    store.Outcome == SubjectErasureOutcome.Failed
                    && store.Store.Split(':')[1] is not ("0" or "1")
                )
                .Select(store => store.Store)
                .Order(StringComparer.Ordinal)
        );
        // The others are done all the same.
        Assert.Equal(
            unplaced ? ["mail:0", "mail:1", "mail:2"] : ["mail:0", "mail:1"],
            report
                .Stores.Where(store =>
                    store.Participant == "tasselli.mail"
                    && store.Outcome == SubjectErasureOutcome.Done
                )
                .Select(store => store.Store)
        );

        host.Listed = null;
        report = await EraseAsync();
        Assert.DoesNotContain(report.Stores, store =>
            store.Participant != "tasselli.notifications"
            && store.Outcome != SubjectErasureOutcome.Done
        );

        Task<SubjectErasureReport> EraseAsync() =>
            new SubjectEraser(
                new MemoryIdentity(),
                app.Services.GetServices<ISubjectErasureStore>(),
                [],
                Options.Create(new SubjectErasureOptions()),
                host.Clock
            ).EraseAsync(
                new(new("cloud", TestUserIds.Of("user-1")), "staff-1"),
                None
            );
    }

    // A dispatcher passes it too: idle would look like a suspension.
    [Fact]
    public async Task A_pass_over_a_database_left_out_fails_and_the_others_run()
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        host.Listed = () => [new("a", 1), new("b", 2)];
        ITenantDatabaseRouter router = Router(await host.StartAsync());
        host.Listed = () => [new("a", 1), new("b", 3), null!];
        foreach (bool dispatch in new[] { false, true })
        {
            var passed = new ConcurrentQueue<short>();
            int failed = 0;
            var passes = new TenantDatabasePasses(
                router,
                new()
                {
                    Parallelism = 8,
                    DispatchOnly = dispatch,
                    Failed = () => Interlocked.Increment(ref failed),
                },
                (database, _) =>
                {
                    passed.Enqueue(database.Index);
                    return ValueTask.FromResult(false);
                },
                NullLogger.Instance,
                host.Clock
            );

            await RunDueAsync(passes, 5);

            Assert.Equal([0, 1], passed.Order().ToArray());
            Assert.Equal(3, failed);
        }
    }

    [Fact]
    public async Task The_health_check_names_the_rows_left_out()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        host.Listed = () => [new("a", 1), new("secret", 4), new("Secret", 5)];
        foreach (bool accountOnly in new[] { true, false })
        {
            IHost app = await host.StartAsync(after: services =>
                services
                    .AddHealthChecks()
                    .AddTasselliDatabases(accountOnly: accountOnly)
            );
            HealthReportEntry found = Assert
                .Single(
                    (
                        await app
                            .Services.GetRequiredService<HealthCheckService>()
                            .CheckHealthAsync()
                    ).Entries
                )
                .Value;
            Assert.Equal(HealthStatus.Degraded, found.Status);
            Assert.Equal(
                new Dictionary<string, object>
                {
                    ["catalog"] = "incomplete",
                    ["database:4"] = "left-out",
                    ["database:5"] = "left-out",
                },
                found.Data
            );
        }
    }

    [Fact]
    public async Task An_index_never_goes_to_a_second_tenant()
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        host.Listed = () => [new("a", 1), new("b", 2)];
        ITenantDatabaseRouter router = Router(await host.StartAsync());

        // Not only against the last list: the first tenant left long ago.
        host.Listed = () => [new("a", 1)];
        Assert.Equal([0, 1], await IndexesAsync(router));
        Assert.Equal([0, 1], await IndexesAsync(router));
        foreach (string second in new[] { "c", "B" })
        {
            host.Listed = () => [new("a", 1), new(second, 2)];
            Assert.Equal([0, 1, 2], await IndexesAsync(router));
            await AssertLeftOutAsync(router, [2], "b", second);
        }
        AssertReported(host, "Index 2 belonged to another tenant");
        host.Listed = () => [new("a", 1), new("b", 2)];
        Assert.Equal([0, 1, 2], await IndexesAsync(router));
        Assert.Empty(router.LeftOut);
    }

    [Fact]
    public async Task A_tenant_never_gets_another_index()
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        host.Listed = () => [new("a", 1), new("Secret", 2)];
        ITenantDatabaseRouter router = Router(await host.StartAsync());

        // Also when it was gone in between, and in another spelling.
        host.Listed = () => [new("a", 1)];
        Assert.Equal([0, 1], await IndexesAsync(router));
        foreach (string back in new[] { "Secret", "sECRET " })
        {
            host.Listed = () => [new("a", 1), new(back, 3)];
            Assert.Equal([0, 1, 2, 3], await IndexesAsync(router));
            await AssertLeftOutAsync(router, [2, 3], "Secret", back);
        }
        AssertReported(host, "The tenant of index 3 had index 2 before");
        host.Listed = () => [new("a", 1), new("Secret", 2), new("c", 3)];
        Assert.Equal([0, 1, 2, 3], await IndexesAsync(router));
    }

    [Fact]
    public async Task A_read_that_ends_after_a_newer_one_changes_nothing()
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        host.Listed = () => [new("a", 1)];
        ITenantDatabaseRouter router = Router(await host.StartAsync());
        var started = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var hold = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        host.Reading = _ =>
        {
            started.SetResult();
            return hold.Task;
        };
        Task<short[]> older = IndexesAsync(router);
        await started.Task.WaitAsync(Wait);
        host.Reading = null;
        host.Listed = () => [new("a", 1) { Suspended = true }, new("b", 2)];
        Assert.Equal([0, 1, 2], await IndexesAsync(router));

        // The older read answers with what it found.
        host.Listed = () => [new("a", 1)];
        hold.SetResult();
        Assert.Equal([0, 1], await older.WaitAsync(Wait));

        int reads = host.Reads;
        Assert.False(router.AcceptsDispatch(new(1)));
        Assert.Equal((short)2, (await router.ForTenantAsync("b", None))?.Index);
        Assert.Equal(reads, host.Reads);
    }

    [Fact]
    public async Task A_role_the_host_did_not_declare_is_never_opened()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        ITenantDatabaseRouter router = Router(await host.StartAsync());

        Assert.True(router.HasPrincipal(TenantDatabaseAccess.Application));
        foreach (
            TenantDatabaseAccess access in new[]
            {
                TenantDatabaseAccess.Sealer,
                TenantDatabaseAccess.Retention,
            }
        )
        {
            Assert.False(router.HasPrincipal(access));
            foreach (short index in new short[] { 0, 1 })
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    router.OpenAsync(new(index), access, None).AsTask()
                );
            }
            // The start check: the sealer has no fallback here.
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync(after: services =>
                    services.RequireTenantDatabaseAccess(access)
                )
            );
        }
        Assert.Empty(host.Openings);
    }

    [Fact]
    public async Task A_declared_role_opens_both_kinds_of_database()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        var sealer = new Accounts(host);
        ITenantDatabaseRouter router = Router(
            await host.StartAsync(
                options =>
                {
                    options.Roles.Add(TenantDatabaseAccess.Sealer);
                    options.AccountSealerContextFactory = _ => sealer;
                },
                services =>
                    services.RequireTenantDatabaseAccess(
                        TenantDatabaseAccess.Sealer
                    )
            )
        );

        Assert.True(router.HasPrincipal(TenantDatabaseAccess.Sealer));
        Assert.Empty(host.Openings);
        await (
            await router.OpenAsync(new(0), TenantDatabaseAccess.Sealer, None)
        ).DisposeAsync();
        Assert.Equal(1, sealer.Created);
        await (
            await router.OpenAsync(new(1), TenantDatabaseAccess.Sealer, None)
        ).DisposeAsync();
        Assert.Equal(
            ("a", TenantDatabaseAccess.Sealer, null),
            Assert.Single(host.Openings)
        );
    }

    [Fact]
    public async Task Options_that_break_a_rule_stop_the_start()
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        foreach (
            Action<TenantDatabaseSourceOptions<ControlDb>> wrong in new Action<
                TenantDatabaseSourceOptions<ControlDb>
            >[]
            {
                options => options.Roles.Clear(),
                options => options.Roles.Add((TenantDatabaseAccess)9),
                options => options.Roles.Add(TenantDatabaseAccess.Sealer),
                options => options.Roles.Add(TenantDatabaseAccess.Retention),
                options =>
                    options.AccountSealerContextFactory = _ => new Accounts(
                        host
                    ),
                options =>
                    options.AccountRetentionContextFactory = _ => new Accounts(
                        host
                    ),
                options => options.RefreshInterval = TimeSpan.Zero,
                options => options.RefreshInterval = TimeSpan.FromMinutes(6),
                options => options.MaximumStaleness = TimeSpan.FromSeconds(59),
                options => options.MaximumStaleness = TimeSpan.FromHours(2),
            }
        )
        {
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(wrong)
            );
        }
        Assert.Equal(0, host.Reads);
    }

    [Fact]
    public async Task Work_runs_in_the_frame_of_its_tenant_and_no_other()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost app = await host.StartAsync();
        ITenantDatabaseRouter router = Router(app);
        ITenantScope scope = app.Services.GetRequiredService<ITenantScope>();
        host.RunningTenant = () => scope.Current;

        Assert.Null(await CurrentAsync(0));
        Assert.Equal("a", await CurrentAsync(1));
        await Assert.ThrowsAsync<TenantUnknownException>(() => CurrentAsync(9));
        // A frame alone takes no connection and no lock of the host.
        Assert.Empty(host.Openings);

        await router.RunAsync(
            new(1),
            async (database, token) =>
            {
                await (
                    await router.OpenAsync(database, default, token)
                ).DisposeAsync();
                await using (
                    DbContext account = await router.OpenAsync(
                        router.AccountDatabase,
                        default,
                        token
                    )
                )
                {
                    Assert.IsType<ControlDb>(account);
                }
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    router.OpenAsync(new(2), default, token).AsTask()
                );
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    CurrentAsync(2)
                );
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    CurrentAsync(0)
                );
                return true;
            },
            None
        );
        Assert.Equal(("a", default, "a"), Assert.Single(host.Openings));
        await TenantFrame.RunAcrossAsync(
            async token =>
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    router.OpenAsync(new(1), default, token).AsTask()
                ),
            None
        );
        Assert.Single(host.Openings);

        async Task<string?> CurrentAsync(short index) =>
            await router.RunAsync(
                new(index),
                (_, _) => ValueTask.FromResult(scope.Current),
                None
            );
    }

    [Fact]
    public async Task A_context_that_breaks_a_rule_is_refused_and_disposed()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a",
            "b"
        );
        ITenantDatabaseRouter router = Router(await host.StartAsync());

        host.Opens = _ => null;
        await RefusedAsync();
        foreach (
            DbContext wrong in new DbContext[]
            {
                host.Control(),
                host.Session("b"),
            }
        )
        {
            host.Opens = _ => wrong;
            await RefusedAsync();
            Assert.Throws<ObjectDisposedException>(() => wrong.Model);
        }

        // With the lease that the host attached, also when the host fails.
        host.Opens = null;
        host.Names = _ => "b";
        await RefusedAsync();
        Assert.Equal(0, host.Pools["a"].Rented);
        host.Names = _ => throw new DatabaseBusyException();
        await Assert.ThrowsAsync<DatabaseBusyException>(() =>
            router.OpenAsync(new(1), default, None).AsTask()
        );
        Assert.Equal(0, host.Pools["a"].Rented);
        host.Names = null;

        // Given twice, it is still in use by the first caller.
        await using WorkerDb once = host.Worker("a");
        host.Opens = _ => once;
        Assert.Same(once, await router.OpenAsync(new(1), default, None));
        await RefusedAsync();
        _ = once.Model;
        Assert.Equal((short)1, await router.IndexOfAsync(once, None));

        Task RefusedAsync() =>
            Assert.ThrowsAsync<InvalidOperationException>(() =>
                router.OpenAsync(new(1), default, None).AsTask()
            );
    }

    [Fact]
    public async Task A_context_given_to_two_openings_at_once_goes_to_one()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        ITenantDatabaseRouter router = Router(await host.StartAsync());
        await using WorkerDb shared = host.Worker("a");
        host.Opens = _ => shared;
        var asked = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        using var hold = new ManualResetEventSlim();
        int calls = 0;
        host.Names = _ =>
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                asked.SetResult();
                Assert.True(hold.Wait(Wait));
            }
            return "a";
        };

        // The first opening is between the look and its answer.
        Task<DbContext> first = Task.Run(async () =>
            await router.OpenAsync(new(1), default, None)
        );
        await asked.Task.WaitAsync(Wait);
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                router.OpenAsync(new(1), default, None).AsTask()
            );
        }
        finally
        {
            hold.Set();
        }

        Assert.Same(shared, await first.WaitAsync(Wait));
        _ = shared.Model;
    }

    [Fact]
    public async Task A_context_with_two_answers_belongs_to_nobody()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a",
            "b"
        );
        ITenantDatabaseRouter router = Router(await host.StartAsync());
        await using DbContext opened = await router.OpenAsync(
            new(1),
            default,
            None
        );
        await using ControlDb control = host.Control();

        host.Names = _ => "b";
        Assert.Null(await router.IndexOfAsync(opened, None));
        Assert.Null(await router.IndexOfAsync(control, None));

        host.Names = context => context == opened ? "a" : null;
        Assert.Equal((short)1, await router.IndexOfAsync(opened, None));
        Assert.Equal((short)0, await router.IndexOfAsync(control, None));
    }

    [Fact]
    public async Task A_read_has_a_limit_and_carries_no_tenant()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        IHost app = await host.StartAsync();
        ITenantDatabaseRouter router = Router(app);
        ITenantScope scope = app.Services.GetRequiredService<ITenantScope>();
        string? tenant = "none";
        host.Reading = _ =>
        {
            tenant = scope.Current;
            return Task.CompletedTask;
        };
        await scope.RunAsync("a", _ => IndexesAsync(router), None);
        Assert.Null(tenant);

        // A driver that goes on after the cancellation.
        var hung = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        host.Reading = _ => hung.Task;
        app.Services.GetRequiredService<HostTenantList>().ReadLimit =
            TimeSpan.FromMilliseconds(20);
        int reads = host.Reads;
        for (int index = 0; index < 5; index++)
        {
            await ThrowsUnavailableAsync(() =>
                IndexesAsync(router).WaitAsync(Wait)
            );
        }
        // The fifth one did not reach the host.
        Assert.Equal(reads + 4, host.Reads);
        Assert.Equal(TenantListState.Unread, router.ListState);
        hung.SetResult();
    }

    [Fact]
    public async Task The_list_is_read_again_by_itself()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        await host.StartAsync(options =>
            options.RefreshInterval = TimeSpan.FromSeconds(1)
        );
        var read = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        host.Reading = _ =>
        {
            read.TrySetResult();
            return Task.CompletedTask;
        };
        await read.Task.WaitAsync(Wait);
    }

    [Fact]
    public async Task A_pooled_context_loses_the_tag_with_its_lease()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a",
            "b"
        );
        ITenantDatabaseRouter router = Router(await host.StartAsync());
        await using ServiceProvider pool = new ServiceCollection()
            .AddPooledDbContextFactory<OutboxPool>(options =>
                options.UseSqlite("Data Source=:memory:")
            )
            .BuildServiceProvider();
        IDbContextFactory<OutboxPool> factory = pool.GetRequiredService<
            IDbContextFactory<OutboxPool>
        >();
        host.Opens = _ => factory.CreateDbContext();

        DbContext first = await router.OpenAsync(new(1), default, None);
        Assert.Equal((short)1, await router.IndexOfAsync(first, None));
        await first.DisposeAsync();

        // The host takes the same instance for work of its own.
        await using (OutboxPool own = factory.CreateDbContext())
        {
            Assert.Same(first, own);
            Assert.Null(await router.IndexOfAsync(own, None));
        }
        await using DbContext second = await router.OpenAsync(
            new(2),
            default,
            None
        );
        Assert.Same(first, second);
        Assert.Equal((short)2, await router.IndexOfAsync(second, None));
    }

    [Fact]
    public async Task A_synchronous_save_of_a_host_context_sends_the_hint()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        ITenantDatabaseRouter router = Router(await host.StartAsync());
        int passed = 0;
        var passes = new TenantDatabasePasses(
            router,
            new(),
            (database, _) =>
            {
                passed += database.Index;
                return ValueTask.FromResult(false);
            },
            NullLogger.Instance,
            host.Clock
        );
        await RunDueAsync(passes, 2);
        await RunDueAsync(passes, 0);

        await using SessionDb session = host.Session(
            "a",
            new TenantDatabaseWorkHintInterceptor<OutboxNote>(router, passes)
        );
        session.Add(new OutboxNote());
#pragma warning disable CA1849 // The synchronous save is what the test is about.
        session.SaveChanges();
#pragma warning restore CA1849

        await RunDueAsync(passes, 1);
        Assert.Equal(2, passed);
    }

    [Fact]
    public async Task The_health_check_names_the_list_and_the_failure()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a",
            "b",
            "c"
        );
        IHost app = await host.StartAsync(after: services =>
            services.AddHealthChecks().AddTasselliDatabases()
        );
        Assert.Equal(HealthStatus.Healthy, (await CheckAsync()).Status);

        host.Opens = entry =>
            entry.TenantId switch
            {
                "a" => throw new DatabaseBusyException(),
                "b" => throw new InvalidOperationException(
                    "secret",
                    new IOException("secret")
                ),
                _ => throw new TimeoutException("secret"),
            };
        HealthReportEntry failed = await CheckAsync();
        Assert.Equal(HealthStatus.Degraded, failed.Status);
        Assert.Equal(
            new Dictionary<string, object>
            {
                ["database:1"] = "refused",
                ["database:2"] = "unreachable",
                ["database:3"] = "timeout",
            },
            failed.Data
        );

        host.Opens = Worker;
        host.Reading = _ => throw new IOException("secret");
        await ThrowsUnavailableAsync(() => IndexesAsync(Router(app)));
        HealthReportEntry unread = await CheckAsync();
        Assert.Equal(HealthStatus.Degraded, unread.Status);
        Assert.Equal("unread", Assert.Single(unread.Data).Value);

        host.Clock.Advance(TimeSpan.FromMinutes(6));
        HealthReportEntry old = await CheckAsync();
        Assert.Equal(HealthStatus.Unhealthy, old.Status);
        Assert.DoesNotContain(
            "secret",
            failed.Description + unread.Description + old.Description,
            StringComparison.Ordinal
        );

        DbContext Worker(TenantDatabaseEntry entry) =>
            host.Worker(entry.TenantId);

        async Task<HealthReportEntry> CheckAsync() =>
            Assert
                .Single(
                    (
                        await app
                            .Services.GetRequiredService<HealthCheckService>()
                            .CheckHealthAsync()
                    ).Entries
                )
                .Value;
    }

    [Fact]
    public async Task An_idempotency_key_finds_the_tenant_without_a_scope()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        // As a host that uses no product scope.
        host.ScopeMap = _ => null;
        IHost app = host.Build(after: services =>
        {
            services.AddSingleton<IBinarySecretProtector>(
                new DataProtectionSecretProtector(MailOutboxFixture.Keys)
            );
            services.AddTasselliIdempotencyStore<ControlDb>();
        });
        Assert.Null(await Router(app).ForScopeAsync("a", None));

        IdempotencyClaim claim = await app
            .Services.GetRequiredService<IIdempotencyStore>()
            .ClaimAsync(
                new(new string('0', 64), new string('1', 64), "test")
                {
                    TenantId = "a",
                },
                TimeSpan.FromMinutes(1),
                None
            );

        Assert.Equal(IdempotencyOutcome.Claimed, claim.Outcome);
        await using SessionDb session = host.Session("a");
        Assert.Equal(1, await session.Set<IdempotencyRecord>().CountAsync());
        await using ControlDb control = host.Control();
        Assert.Equal(0, await control.Set<IdempotencyRecord>().CountAsync());
    }

    [Fact]
    public async Task The_scope_refuses_an_unknown_tenant()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        IHost app = await host.StartAsync(after: services =>
            services.AddTasselliTenantScope()
        );
        ITenantScope scope = app.Services.GetRequiredService<ITenantScope>();

        await Assert.ThrowsAsync<TenantUnknownException>(() =>
            scope.RunAsync("b", _ => Task.CompletedTask, None)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            scope.RunAsync(" ", _ => Task.CompletedTask, None)
        );
        string? inside = null;
        await scope.RunAsync(
            "a",
            _ =>
            {
                inside = scope.Current;
                return Task.CompletedTask;
            },
            None
        );
        Assert.Equal("a", inside);
        Assert.Empty(host.Openings);
    }

    [Fact]
    public async Task One_registration_owns_the_router_and_the_scope()
    {
        await using HostTenants host = await HostTenants.CreateAsync(false);
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection()
                .AddTasselliSingleTenantDatabase<ControlDb>()
                .AddTasselliTenantDatabaseSource<
                    ControlDb,
                    HostTenantDirectory
                >()
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.StartAsync(after: services =>
                services.AddSingleton<ITenantDatabaseRouter>(
                    new FakeTenantRouter(0)
                )
            )
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            host.StartAsync(after: services =>
                services.AddSingleton<ITenantScope>(new OtherScope())
            )
        );
    }

    // The branches written for the catalog: partitions name databases, and
    // the sealer of one database refuses to start.
    [Fact]
    public async Task The_audit_trail_takes_it_for_a_router_of_several()
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            false,
            "a"
        );
        ITenantDatabaseRouter router = Router(await host.StartAsync());

        Assert.False(router is ISingleTenantDatabaseRouter);
        OptionsValidationException refused =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync(after: services =>
                    services.AddTasselliAuditSealer<ControlDb>(_ => { })
                )
            );
        Assert.Contains(
            "AddTasselliAuditTenantSealer",
            refused.Message,
            StringComparison.Ordinal
        );
    }

    private static async Task MembersAsync(bool server)
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            server,
            "b",
            "a",
            "gone"
        );
        await host.ChangeAsync("gone", row => row.Ready = false);
        ITenantDatabaseRouter router = Router(await host.StartAsync());

        Assert.Equal(0, router.AccountDatabase.Index);
        Assert.Equal([0, 1, 2], await IndexesAsync(router));
        Assert.Equal((short)1, (await router.ForIndexAsync(1, None))?.Index);
        Assert.Equal((short)0, (await router.ForIndexAsync(0, None))?.Index);
        Assert.Null(await router.ForIndexAsync(-1, None));
        Assert.Null(await router.ForIndexAsync(3, None));
        Assert.Equal((short)2, (await router.ForScopeAsync("a", None))?.Index);
        Assert.Equal((short)2, (await router.ForTenantAsync("a", None))?.Index);
        Assert.Null(await router.ForScopeAsync("\n", None));

        // Two context types on one database, each with an answer at once.
        await using (
            DbContext worker = await router.OpenAsync(new(2), default, None)
        )
        await using (SessionDb session = host.Session("a"))
        await using (ControlDb control = host.Control())
        await using (var foreign = OutboxPool.Create())
        {
            Assert.IsType<WorkerDb>(worker);
            Assert.Equal(1, host.Pools["a"].Rented);
            Assert.Equal((short)2, Now(router.IndexOfAsync(worker, None)));
            Assert.Equal((short)2, Now(router.IndexOfAsync(session, None)));
            Assert.Equal((short)0, Now(router.IndexOfAsync(control, None)));
            Assert.Null(Now(router.IndexOfAsync(foreign, None)));
            worker.Add(new OutboxNote());
            await worker.SaveChangesAsync();
            Assert.Equal(1, await session.Set<OutboxNote>().CountAsync());
        }
        // Disposing the context gave the lease back.
        Assert.Equal(0, host.Pools["a"].Rented);

        static short? Now(ValueTask<short?> answer)
        {
            Assert.True(answer.IsCompletedSuccessfully);
            return answer.Result;
        }
    }

    private static async Task MailAsync(bool server)
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            server,
            "a",
            "b"
        );
        var transport = new RecordingTransport();
        IHost app = await MailHostAsync(host, transport);
        MailOutboxTenantDispatcher dispatcher =
            app.Services.GetRequiredService<MailOutboxTenantDispatcher>();
        IMailOutboxWriter writer =
            app.Services.GetRequiredService<IMailOutboxWriter>();
        await RunDueAsync(dispatcher.Passes, 3);
        await RunDueAsync(dispatcher.Passes, 0);

        foreach (bool commit in new[] { false, true })
        {
            await using SessionDb session = host.Session(
                "b",
                app.Services.GetRequiredService<MailOutboxWorkHintForwarder>()
            );
            await using IDbContextTransaction transaction =
                await session.Database.BeginTransactionAsync();
            session.Add(new OutboxNote());
            await writer.EnqueueAsync(
                MailOutboxFixture.Item("ada@example.test"),
                session
            );
            await session.SaveChangesAsync();
            if (commit)
            {
                await transaction.CommitAsync();
            }
            else
            {
                await transaction.RollbackAsync();
            }
            // The commit alone wakes the database, and only that one.
            await RunDueAsync(dispatcher.Passes, commit ? 1 : 0);
            Assert.Equal(commit ? 1 : 0, transport.Sent.Count);
        }

        Assert.Equal(
            "ada@example.test",
            Assert.Single(transport.Sent).To.Single()
        );
        await using SessionDb after = host.Session("b");
        Assert.Equal(1, await after.Set<OutboxNote>().CountAsync());
        Assert.Equal(1, await after.Set<MailOutboxRecord>().CountAsync());
        Assert.All(host.Pools.Values, pool => Assert.Equal(0, pool.Rented));

        // A context of a tenant that is not listed writes nothing.
        host.Pools["x"] = host.Pools["b"];
        host.Clock.Advance(HostTenantList.ExtraGap);
        await using SessionDb stranger = host.Session("x");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            writer.EnqueueAsync(
                MailOutboxFixture.Item("eve@example.test"),
                stranger
            )
        );
        host.Pools.TryRemove("x", out _);
    }

    private static async Task RefusalAsync(bool server)
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            server,
            "a",
            "b"
        );
        var transport = new RecordingTransport();
        IHost app = await MailHostAsync(host, transport);
        ITenantMailOutbox outbox =
            app.Services.GetRequiredService<ITenantMailOutbox>();
        foreach (short index in new short[] { 1, 2 })
        {
            await outbox
                .For(new(index))
                .EnqueueAndSaveAsync(
                    MailOutboxFixture.Item($"u{index}@example.test")
                );
        }
        host.Pools["a"].Busy = true;
        TenantDatabasePasses passes = app
            .Services.GetRequiredService<MailOutboxTenantDispatcher>()
            .Passes;

        await RunDueAsync(passes, 3);
        Assert.Equal(
            "u2@example.test",
            Assert.Single(transport.Sent).To.Single()
        );
        Assert.Contains(host.Logs, line =>
            line.Contains(
                "tenant database 1 failed with DatabaseBusyException",
                StringComparison.Ordinal
            )
        );
        Assert.DoesNotContain(host.Logs, line =>
            line.Contains("secret", StringComparison.Ordinal)
        );
        Assert.Equal(0, host.Pools["a"].Rented);

        // The exception of the host reaches a caller as it is.
        await Assert.ThrowsAsync<DatabaseBusyException>(() =>
            Router(app).OpenAsync(new(1), default, None).AsTask()
        );

        host.Pools["a"].Busy = false;
        host.Clock.Advance(new TenantDatabasePassesOptions().FailureDelay);
        await Task.WhenAll(await passes.StartDueAsync(None)).WaitAsync(Wait);
        Assert.Contains(transport.Sent, mail =>
            mail.To.Single() == "u1@example.test"
        );
        Assert.Equal(0, host.Pools["a"].Rented);
    }

    private static async Task SuspendedAsync(bool server)
    {
        await using HostTenants host = await HostTenants.CreateAsync(
            server,
            "a",
            "b"
        );
        await host.ChangeAsync("a", row => row.Enabled = false);
        var transport = new RecordingTransport();
        IHost app = await MailHostAsync(host, transport, services =>
            services.AddTasselliTenantMailErasure()
        );
        ITenantDatabaseRouter router = Router(app);
        ITenantScope scope = app.Services.GetRequiredService<ITenantScope>();
        Assert.Equal([0, 1, 2], await IndexesAsync(router));
        Assert.Equal(
            [true, false, true],
            new short[] { 0, 1, 2 }.Select(index =>
                router.AcceptsDispatch(new(index))
            )
        );
        await app
            .Services.GetRequiredService<ITenantMailOutbox>()
            .For(new(1))
            .EnqueueAndSaveAsync(MailOutboxFixture.Item("ada@example.test"));
        TenantDatabasePasses passes = app
            .Services.GetRequiredService<MailOutboxTenantDispatcher>()
            .Passes;
        await RunDueAsync(passes, 3);
        Assert.Empty(transport.Sent);
        await Assert.ThrowsAsync<TenantSuspendedException>(() =>
            scope.RunAsync("a", _ => Task.CompletedTask, None)
        );

        ImmutableArray<SubjectErasureStoreReport> reports = await app
            .Services.GetServices<ISubjectErasureStore>()
            .Single()
            .EraseAsync(
                new(
                    Guid.NewGuid(),
                    "cloud",
                    TestUserIds.Of("user-1").ToString("D"),
                    AuthenticationRules.SubjectKey(
                        new("cloud", TestUserIds.Of("user-1"))
                    ),
                    host.Clock.Now
                )
                {
                    MailAddresses = ["ada@example.test"],
                },
                None
            );
        Assert.Equal(
            [("mail:0", 0), ("mail:1", 1), ("mail:2", 0)],
            reports.Select(report => (report.Store, report.Deleted))
        );
        Assert.All(reports, report =>
            Assert.Equal(SubjectErasureOutcome.Done, report.Outcome)
        );
        await using (SessionDb session = host.Session("a"))
        {
            Assert.Equal(0, await session.Set<MailOutboxRecord>().CountAsync());
        }
        // Host code called from such work can name the open tenant again.
        await router.RunAsync(
            new(1),
            async (_, token) =>
            {
                await scope.RunAsync("a", _ => Task.CompletedTask, token);
                return true;
            },
            None
        );

        await host.ChangeAsync("a", row => row.Enabled = true);
        await IndexesAsync(router);
        Assert.True(router.AcceptsDispatch(new(1)));
        await scope.RunAsync("a", _ => Task.CompletedTask, None);
    }

    // Not started: the test runs the passes itself.
    private static async Task<IHost> MailHostAsync(
        HostTenants host,
        RecordingTransport transport,
        Action<IServiceCollection>? extra = null
    )
    {
        IHost app = host.Build(after: services =>
        {
            services.AddTasselliMailTemplates(options =>
            {
                options.Locales.Add("en");
                options.DefaultLocale = "en";
            });
            services.AddTasselliMailTemplateStore<ControlDb>();
            services.AddSingleton<IMailTextDeriver, HtmlMailTextDeriver>();
            services.AddSingleton<IBinarySecretProtector>(
                new DataProtectionSecretProtector(MailOutboxFixture.Keys)
            );
            services.AddSingleton<IMailTransport>(transport);
            services.AddTasselliMailOutbox<ControlDb>(options =>
            {
                options.MessageIdDomain = "mail.test";
                options.DefaultFrom = "noreply@app.test";
            });
            services.AddTasselliTenantMailOutboxDispatcher<WorkerDb>();
            extra?.Invoke(services);
        });
        await new EfMailTemplateStore<ControlDb>(
            app.Services.GetRequiredService<IDbContextFactory<ControlDb>>()
        ).SaveAsync(
            "qa",
            "welcome",
            "en",
            new MailTemplateContent(
                "Welcome {{ Name }}",
                "Hello {{ Name }}",
                "<p>Hello {{ html.escape Name }}</p>"
            )
            {
                HtmlKind = TemplateOutputKind.HtmlExplicitEscaping,
            },
            null,
            host.Clock.Now,
            default
        );
        return app;
    }

    private static async Task RunDueAsync(
        TenantDatabasePasses passes,
        int expected
    )
    {
        IReadOnlyList<Task> started = await passes.StartDueAsync(None);
        Assert.Equal(expected, started.Count);
        await Task.WhenAll(started).WaitAsync(Wait);
    }

    // Every way to reach a database whose tenant is not certain.
    private static async Task AssertLeftOutAsync(
        ITenantDatabaseRouter router,
        short[] indexes,
        params string[] names
    )
    {
        foreach (string name in names)
        {
            await ThrowsUnavailableAsync(() =>
                router.ForTenantAsync(name, None).AsTask()
            );
        }
        Assert.Equal(
            indexes.Order(),
            router.LeftOut.Select(database => database.Index)
        );
        foreach (short index in indexes)
        {
            TenantDatabase database = new(index);
            await ThrowsUnavailableAsync(() =>
                router.OpenAsync(database, default, None).AsTask()
            );
            await ThrowsUnavailableAsync(() =>
                router
                    .RunAsync(database, (_, _) => ValueTask.FromResult(1), None)
                    .AsTask()
            );
            if (index > 0)
            {
                await ThrowsUnavailableAsync(() =>
                    router.ForIndexAsync(index, None).AsTask()
                );
            }
            Assert.True(router.AcceptsDispatch(database));
        }
    }

    // Once, however often the list is read, and without the tenant.
    private static void AssertReported(HostTenants host, string reason)
    {
        string line = Assert.Single(host.Logs, line =>
            line.Contains("left out of the list", StringComparison.Ordinal)
            && line.Contains(reason, StringComparison.Ordinal)
        );
        Assert.DoesNotContain(
            "secret",
            line,
            StringComparison.OrdinalIgnoreCase
        );
    }

    private static ITenantDatabaseRouter Router(IHost host) =>
        host.Services.GetRequiredService<ITenantDatabaseRouter>();

    private static async Task<short[]> IndexesAsync(
        ITenantDatabaseRouter router
    )
    {
        var indexes = new List<short>();
        await foreach (TenantDatabase database in router.AllAsync(None))
        {
            indexes.Add(database.Index);
        }
        return [.. indexes];
    }

    private static Task<TenantUnavailableException> ThrowsUnavailableAsync(
        Func<Task> call
    ) => Assert.ThrowsAsync<TenantUnavailableException>(call);

    private sealed class Accounts(HostTenants host)
        : IDbContextFactory<ControlDb>
    {
        public int Created { get; private set; }

        public ControlDb CreateDbContext()
        {
            Created++;
            return host.Control();
        }
    }

    private sealed class OtherScope : ITenantScope
    {
        public string? Current => null;

        public Task RunAsync(
            string tenantId,
            Func<CancellationToken, Task> work,
            CancellationToken cancellationToken
        ) => work(cancellationToken);
    }

    // A context that says nothing about its tenant.
    private sealed class OutboxPool(DbContextOptions<OutboxPool> options)
        : DbContext(options)
    {
        public static OutboxPool Create() =>
            new(
                new DbContextOptionsBuilder<OutboxPool>()
                    .UseSqlite("Data Source=:memory:")
                    .Options
            );
    }

    // Fails while it has no tenants.
    private sealed class CountingList(params string[] tenants)
        : ITenantDatabaseSource
    {
        private int _reads;

        public string[]? Tenants { get; set; } = tenants;

        public int Reads => Volatile.Read(ref _reads);

        public ValueTask<IReadOnlyList<TenantDatabaseEntry>> ListAsync(
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _reads);
            return Tenants is { } listed
                ? ValueTask.FromResult<IReadOnlyList<TenantDatabaseEntry>>([
                    .. listed.Select(
                        (tenant, at) =>
                            new TenantDatabaseEntry(tenant, (short)(at + 1))
                    ),
                ])
                : throw new IOException("down");
        }

        public ValueTask<DbContext> OpenAsync(
            TenantDatabaseEntry tenant,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class MemoryIdentity : ISubjectErasureIdentity
    {
        public Task<SubjectErasurePreflight> PreflightAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        ) => Task.FromResult(new SubjectErasurePreflight(false, null, 0));

        public Task<SubjectErasureIdentityResult> EraseAsync(
            SubjectErasureScope scope,
            string actorKey,
            SubjectErasurePreflight preflight,
            CancellationToken cancellationToken
        ) => Task.FromResult(new SubjectErasureIdentityResult([], true));

        public Task<bool> AccountExistsAsync(
            string accountKey,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<LegacySubjectBinding> BindLegacyAsync(
            string authority,
            string legacyUserId,
            string accountKey,
            string? tenantPartition,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new LegacySubjectBinding(LegacySubjectProof.NothingFound, false)
            );
    }
}
