using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Scoping;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// The creation of a tenant: its steps, what stops them and what follows.
public sealed class TenantProvisioningTests
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan AfterLease = TimeSpan.FromMinutes(3);

    // No renewal while the test runs, and a short wait for code that hangs.
    private static readonly TenantLeaseTimes NoRenewal = new(
        TimeSpan.FromMinutes(2),
        TimeSpan.FromHours(1),
        TimeSpan.FromSeconds(30)
    )
    {
        Grace = TimeSpan.FromMilliseconds(100),
    };

    [Fact]
    public Task A_created_tenant_is_reached_by_the_application() =>
        CreateAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task A_created_tenant_is_reached_by_the_application_on_the_test_server() =>
        CreateAsync(server: true);

    [Theory]
    [InlineData(1, 2, 1)]
    [InlineData(2, 1, 1)]
    [InlineData(3, 1, 2)]
    [InlineData(4, 1, 2)]
    [InlineData(5, 1, 2)]
    [InlineData(6, 1, 2)]
    public async Task A_creation_goes_on_after_a_process_that_died(
        int last,
        int creations,
        int migrations
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess first = fixture.Process();
        // After the work of the step and before it is recorded.
        first.Gate.DieBefore((TenantProvisioningStep)(last + 1));

        TenantProvisioningResult stopped = await first.CreateAsync("a");

        Assert.Equal(new("a", last, nameof(IOException)), stopped);
        TenantDatabaseRecord row = await fixture.RowAsync("a");
        Assert.Equal(TenantState.Provisioning, row.State);
        Assert.Equal(last, (int)row.Step);
        IHost application = await fixture.Catalog.StartAsync();
        await Assert.ThrowsAsync<TenantUnknownException>(() =>
            application.OwnerInAsync("a")
        );

        // The process that died still holds the tenant.
        ProvisioningProcess next = fixture.Process();
        Assert.Equal(new("a", last, "Busy"), await next.CreateAsync("a"));
        Assert.Empty(next.Databases.Calls);
        fixture.Catalog.Clock.Advance(AfterLease);
        Assert.Equal(new("a", 7, null), await next.CreateAsync("a"));

        Assert.Equal(
            creations,
            first.Databases.Count("create:a") + next.Databases.Count("create:a")
        );
        Assert.Equal(
            migrations,
            first.Databases.Count("migrate:a")
                + next.Databases.Count("migrate:a")
        );
        Assert.Equal(row.InstanceId, (await fixture.RowAsync("a")).InstanceId);
        Assert.Equal("a", await application.OwnerInAsync("a"));
    }

    [Fact]
    public async Task Another_run_of_one_tenant_is_told_that_it_is_busy()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        var block = new Block("create");
        ProvisioningProcess first = fixture.Process(databases =>
            databases.Before = block.RunAsync
        );
        ProvisioningProcess second = fixture.Process();

        Task<TenantProvisioningResult> running = first.CreateAsync("a");
        await block.Entered.WaitAsync(Guard);
        Assert.Equal(new("a", 1, "Busy"), await second.CreateAsync("a"));
        await second.Provisioning.RefusedAsync("Busy", item =>
            item.RetireAsync("a", CancellationToken.None)
        );
        // Another tenant does not wait.
        Assert.Equal(new("b", 7, null), await second.CreateAsync("b"));
        block.Release();

        Assert.Equal(new("a", 7, null), await running.WaitAsync(Guard));
        Assert.Equal(0, second.Databases.Count("create:a"));
    }

    // Both find the lease of a dead process ended before one of them writes.
    [Fact]
    public async Task One_of_two_runs_that_find_a_lease_ended_goes_on()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess dead = fixture.Process();
        dead.Gate.DieBefore(TenantProvisioningStep.Connected);
        Assert.Equal(1, (await dead.CreateAsync("a")).LastStep);
        fixture.Catalog.Clock.Advance(AfterLease);
        var block = new Block("create");
        ProvisioningProcess second = fixture.Process(databases =>
            databases.Before = block.RunAsync
        );
        ProvisioningProcess first = fixture.Process();
        Task<TenantProvisioningResult>? running = null;
        first.Gate.Writing = async _ =>
        {
            running ??= second.CreateAsync("a");
            await block.Entered.WaitAsync(Guard);
        };

        TenantProvisioningResult refused = await first.CreateAsync("a");
        block.Release();

        Assert.Equal(new("a", 1, "Busy"), refused);
        Assert.Equal(new("a", 7, null), await running!.WaitAsync(Guard));
        Assert.Equal(0, first.Databases.Count("create:a"));
        Assert.Equal(1, second.Databases.Count("create:a"));
    }

    [Fact]
    public Task Tenants_created_at_once_get_their_own_index() =>
        AtOnceAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Tenants_created_at_once_get_their_own_index_on_the_test_server() =>
        AtOnceAsync(server: true);

    // The other run takes the index or the id after this one has chosen.
    [Theory]
    [InlineData("b")]
    [InlineData("a")]
    public async Task A_key_that_was_taken_meanwhile_is_looked_up_again(
        string other
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess second = fixture.Process();
        ProvisioningProcess first = fixture.Process();
        int writes = 0;
        first.Gate.Writing = async _ =>
        {
            if (Interlocked.Increment(ref writes) == 1)
            {
                Assert.Null((await second.CreateAsync(other)).ErrorType);
            }
        };

        Assert.Equal(new("a", 7, null), await first.CreateAsync("a"));

        Assert.Equal(1, (await fixture.RowAsync(other)).Index);
        Assert.Equal(other == "a" ? 1 : 2, (await fixture.RowAsync("a")).Index);
        Assert.Equal(other == "a" ? 0 : 1, first.Databases.Count("create:a"));
    }

    [Fact]
    public async Task The_last_index_ends_the_creations()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        await fixture.AddLegacyAsync("old");
        ProvisioningProcess process = fixture.Process();
        Assert.Null(
            (
                await process.AdoptAsync(
                    "old",
                    32_766,
                    fixture.ConnectionsOf("old")
                )
            ).ErrorType
        );

        Assert.Equal(new("last", 7, null), await process.CreateAsync("last"));
        Assert.Equal(
            new("over", 0, "NoIndexLeft"),
            await process.CreateAsync("over")
        );

        Assert.Equal(short.MaxValue, (await fixture.RowAsync("last")).Index);
        Assert.Equal(2, await fixture.CountAsync<TenantDatabaseRecord>());
    }

    [Fact]
    public Task The_database_of_another_tenant_is_not_migrated() =>
        MistakenAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task The_database_of_another_tenant_is_not_migrated_on_the_test_server() =>
        MistakenAsync(server: true);

    // The first run stopped after its check, and the host then opens another
    // database for the same tenant.
    [Theory]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public async Task The_database_is_examined_again_when_a_creation_goes_on(
        int last
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        Assert.Null((await fixture.Process().CreateAsync("owner")).ErrorType);
        ProvisioningProcess first = fixture.Process();
        first.Gate.DieBefore((TenantProvisioningStep)(last + 1));
        await first.CreateAsync("b");
        fixture.Catalog.Clock.Advance(AfterLease);
        ProvisioningProcess next = fixture.Process(databases =>
            databases.Mistaken["b"] = "owner"
        );

        Assert.Equal(new("b", 2, "Identity"), await next.CreateAsync("b"));

        Assert.Equal(0, next.Databases.Count("migrate:b"));
        Assert.Equal(last, (int)(await fixture.RowAsync("b")).Step);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_tenant_stopped_by_its_schema_goes_on_once_the_host_is_corrected(
        bool adopt
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(options: options =>
            options.RequiredSchemaVersion = 2
        );
        if (adopt)
        {
            await fixture.AddLegacyAsync("a");
        }
        Assert.Equal(
            new("a", 5, "Schema"),
            await StartAsync(fixture, process, adopt)
        );

        process.Databases.Version = 2;

        Assert.Equal(
            new("a", 7, null),
            await StartAsync(fixture, process, adopt)
        );
        Assert.Equal(2, (await fixture.IdentityAsync("a"))!.SchemaVersion);
    }

    // A new release raises the required version between the two runs.
    [Theory]
    [InlineData(false, 5)]
    [InlineData(false, 6)]
    [InlineData(true, 5)]
    [InlineData(true, 6)]
    public Task A_tenant_never_becomes_active_below_the_schema_of_a_new_release(
        bool adopt,
        int last
    ) => NewReleaseAsync(server: false, adopt, last);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task A_tenant_never_becomes_active_below_the_schema_of_a_new_release_on_the_test_server()
    {
        await NewReleaseAsync(server: true, adopt: false, last: 6);
        await NewReleaseAsync(server: true, adopt: true, last: 6);
    }

    [Theory]
    [InlineData(false, 5)]
    [InlineData(false, 6)]
    [InlineData(true, 5)]
    [InlineData(true, 6)]
    public async Task A_run_that_goes_on_tells_its_own_steps_and_lowers_no_record(
        bool adopt,
        int last
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        await StopAfterAsync(fixture, adopt, last);
        ProvisioningProcess next = fixture.Process(databases =>
            databases.Before = (call, _, _) =>
                call == "migrate"
                    ? throw new InvalidOperationException()
                    : Task.CompletedTask
        );

        Assert.Equal(
            new("a", 3, nameof(InvalidOperationException)),
            await StartAsync(fixture, next, adopt)
        );

        Assert.Equal(last, (int)(await fixture.RowAsync("a")).Step);
    }

    // The row was recorded, so a database without it is another one.
    [Theory]
    [InlineData(false, 5)]
    [InlineData(false, 6)]
    [InlineData(true, 5)]
    [InlineData(true, 6)]
    public async Task A_database_that_lost_its_identity_row_is_not_migrated(
        bool adopt,
        int last
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        await StopAfterAsync(fixture, adopt, last);
        await using (TenantDb tenant = fixture.Catalog.PlainTenant("a"))
        {
            Assert.Equal(
                1,
                await tenant.Set<TenantIdentityRecord>().ExecuteDeleteAsync()
            );
        }
        ProvisioningProcess next = fixture.Process();

        Assert.Equal(
            new("a", 2, "IdentityMissing"),
            await StartAsync(fixture, next, adopt)
        );

        Assert.Equal(0, next.Databases.Count("migrate:a"));
        Assert.Null(await fixture.IdentityAsync("a"));
    }

    [Fact]
    public async Task A_tenant_that_is_ready_is_left_as_it_is()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        Assert.Null(
            (
                await fixture.Process().CreateAsync("a", TenantStart.Suspended)
            ).ErrorType
        );
        TenantDatabaseRecord ready = await fixture.RowAsync("a");
        ProvisioningProcess next = fixture.Process(
            databases => databases.Version = 2,
            options: options => options.RequiredSchemaVersion = 2
        );

        Assert.Equal(new("a", 7, null), await next.CreateAsync("a"));

        Assert.Empty(next.Databases.Calls);
        Assert.Equivalent(ready, await fixture.RowAsync("a"));
    }

    // Only the connections are of another tenant: the database that is
    // migrated is the right one, and the tenant does not become active.
    [Fact]
    public async Task A_connection_to_another_tenant_never_becomes_active()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        Assert.Null((await fixture.Process().CreateAsync("owner")).ErrorType);
        ProvisioningProcess process = fixture.Process(databases =>
            databases.Connections = own =>
                new(own, null, fixture.Catalog.Connections["owner"])
        );

        Assert.Equal(new("b", 5, "Identity"), await process.CreateAsync("b"));
        Assert.Equal(new("b", 5, "Identity"), await process.CreateAsync("b"));

        // The host corrects it, and the creation goes on.
        await process.Provisioning.ReplaceConnectionAsync(
            "b",
            TenantDatabaseAccess.Retention,
            fixture.Catalog.Rotated("b"),
            CancellationToken.None
        );
        Assert.Equal(new("b", 7, null), await process.CreateAsync("b"));
        Assert.Equal(1, process.Databases.Count("create:b"));
    }

    [Fact]
    public async Task A_new_database_with_tables_and_no_identity_is_refused()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        await fixture.AddLegacyAsync("a");
        ProvisioningProcess process = fixture.Process();

        Assert.Equal(new("a", 2, "NotEmpty"), await process.CreateAsync("a"));

        Assert.Equal(0, process.Databases.Count("migrate:a"));
    }

    [Fact]
    public async Task A_role_without_a_connection_stops_before_it_is_stored()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(configure: options =>
            options.RequiredAccess.Add(TenantDatabaseAccess.Sealer)
        );

        Assert.Equal(
            new("a", 1, "ConnectionMissing"),
            await process.CreateAsync("a")
        );
        process.Databases.Connections = connection =>
            new(connection, connection, null);
        Assert.Equal(new("a", 7, null), await process.CreateAsync("a"));

        // The host was asked again.
        Assert.Equal(2, process.Databases.Count("create:a"));
    }

    [Fact]
    public async Task A_role_that_is_required_later_stops_the_creation()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess first = fixture.Process();
        first.Gate.DieBefore(TenantProvisioningStep.Opened);
        await first.CreateAsync("a");
        fixture.Catalog.Clock.Advance(AfterLease);
        ProvisioningProcess next = fixture.Process(configure: options =>
            options.RequiredAccess.Add(TenantDatabaseAccess.Sealer)
        );

        Assert.Equal(
            new("a", 5, "ConnectionMissing"),
            await next.CreateAsync("a")
        );
    }

    [Fact]
    public async Task A_schema_below_the_required_one_is_not_activated()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(options: options =>
            options.RequiredSchemaVersion = 2
        );

        Assert.Equal(new("a", 5, "Schema"), await process.CreateAsync("a"));
    }

    [Theory]
    [InlineData("create", 1)]
    [InlineData("open", 2)]
    [InlineData("migrate", 3)]
    public async Task The_message_of_the_host_never_leaves(
        string method,
        int last
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(databases =>
            databases.Before = (call, _, _) =>
                call == method
                    ? throw new TimeoutException("Password=hunter2 secret-host")
                    : Task.CompletedTask
        );

        TenantProvisioningResult stopped = await process.CreateAsync(
            "secret-tenant"
        );

        Assert.Equal(
            new("secret-tenant", last, nameof(TimeoutException)),
            stopped
        );
        Assert.DoesNotContain(
            "secret",
            stopped.ToString(),
            StringComparison.Ordinal
        );
        LogLine line = Assert.Single(fixture.Catalog.Logs, item =>
            item.Category == typeof(ITenantProvisioning).FullName
        );
        Assert.Contains(
            nameof(TimeoutException),
            line.Text,
            StringComparison.Ordinal
        );
        Assert.All(
            fixture.Catalog.Logs.Where(item =>
                item.Category.StartsWith("Tasselli", StringComparison.Ordinal)
            ),
            item =>
            {
                Assert.DoesNotContain(
                    "secret",
                    item.Text,
                    StringComparison.Ordinal
                );
                Assert.DoesNotContain(
                    "hunter2",
                    item.Text,
                    StringComparison.Ordinal
                );
            }
        );
        // The lease ended with the run.
        process.Databases.Before = null;
        Assert.Null((await process.CreateAsync("secret-tenant")).ErrorType);
    }

    [Fact]
    public async Task A_host_that_hangs_is_left_behind_and_keeps_the_tenant()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        var block = new Block("migrate");
        var ended = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        ProvisioningProcess process = fixture.Process(
            databases =>
            {
                databases.Before = block.RunAsync;
                databases.After = (call, _, _) =>
                {
                    if (call == "migrate")
                    {
                        ended.TrySetResult();
                    }
                    return Task.CompletedTask;
                };
            },
            times: NoRenewal
        );
        using var stop = new CancellationTokenSource();

        Task<TenantProvisioningResult> running = process.CreateAsync(
            "a",
            cancellationToken: stop.Token
        );
        await block.Entered.WaitAsync(Guard);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            running.WaitAsync(Guard)
        );

        // Its code still runs, so nobody else starts on the tenant.
        ProvisioningProcess next = fixture.Process();
        Assert.Equal(new("a", 3, "Busy"), await next.CreateAsync("a"));
        block.Release();
        // It migrates now, and SQLite takes one writer at a time.
        await ended.Task.WaitAsync(Guard);
        fixture.Catalog.Clock.Advance(AfterLease);
        Assert.Equal(new("a", 7, null), await next.CreateAsync("a"));
    }

    [Fact]
    public async Task A_host_that_ends_with_its_cancellation_frees_the_tenant()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        using var stop = new CancellationTokenSource();
        ProvisioningProcess process = fixture.Process(databases =>
            databases.Before = async (call, _, token) =>
            {
                if (call == "migrate")
                {
                    await stop.CancelAsync();
                    await Task.Delay(Timeout.Infinite, token);
                }
            }
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            process
                .CreateAsync("a", cancellationToken: stop.Token)
                .WaitAsync(Guard)
        );

        Assert.Equal(
            new("a", 7, null),
            await fixture.Process().CreateAsync("a")
        );
    }

    [Fact]
    public async Task The_lease_is_renewed_while_the_host_works()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        var block = new Block("create");
        ProvisioningProcess process = fixture.Process(
            databases => databases.Before = block.RunAsync,
            times: TenantLeaseTimes.Default with
            {
                Renewal = TimeSpan.FromMilliseconds(50),
            }
        );
        Task<TenantProvisioningResult> running = process.CreateAsync("a");
        await block.Entered.WaitAsync(Guard);

        // Longer than one lease in the end.
        for (int minute = 0; minute < 4; minute++)
        {
            fixture.Catalog.Clock.Advance(TimeSpan.FromMinutes(1));
            long expected = (
                fixture.Catalog.Clock.Now + TimeSpan.FromMinutes(2)
            ).UtcTicks;
            using var guard = new CancellationTokenSource(Guard);
            while (
                (await fixture.RowAsync("a")).LeaseExpiresUtcTicks != expected
            )
            {
                await Task.Delay(20, guard.Token);
            }
        }
        Assert.Equal(
            new("a", 1, "Busy"),
            await fixture.Process().CreateAsync("a")
        );
        block.Release();

        Assert.Equal(new("a", 7, null), await running.WaitAsync(Guard));
    }

    [Theory]
    [InlineData("create")]
    [InlineData("migrate")]
    public async Task A_run_that_lost_its_lease_changes_nothing_more(
        string method
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        var block = new Block(method);
        ProvisioningProcess first = fixture.Process(
            databases =>
            {
                databases.Before = block.RunAsync;
                databases.Version = 1;
            },
            times: NoRenewal
        );
        Task<TenantProvisioningResult> running = first.CreateAsync("a");
        await block.Entered.WaitAsync(Guard);
        fixture.Catalog.Clock.Advance(AfterLease);
        ProvisioningProcess second = fixture.Process(databases =>
            databases.Version = 2
        );
        Assert.Equal(
            new("a", 7, null),
            await second.CreateAsync("a", TenantStart.Suspended)
        );
        TenantDatabaseRecord after = await fixture.RowAsync("a");

        block.Release();
        TenantProvisioningResult lost = await running.WaitAsync(Guard);

        Assert.Equal("LeaseLost", lost.ErrorType);
        Assert.Equivalent(after, await fixture.RowAsync("a"));
        Assert.Equal(TenantState.Suspended, after.State);
        Assert.Equal(2, (await fixture.IdentityAsync("a"))!.SchemaVersion);
        await using AccountDb account = fixture.Catalog.PlainAccount();
        Assert.Equal(
            1,
            (
                await account
                    .Set<TenantApplicationConnectionRecord>()
                    .SingleAsync()
            ).CredentialVersion
        );
    }

    [Fact]
    public async Task A_run_whose_catalog_is_away_stops_before_its_lease_ends()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        TenantLeaseTimes times = TenantLeaseTimes.Default with
        {
            Renewal = TimeSpan.FromMilliseconds(50),
        };
        ProvisioningProcess process = fixture.Process(times: times);
        CancellationToken seen = default;
        process.Databases.Before = async (call, _, token) =>
        {
            if (call == "migrate")
            {
                seen = token;
                // The last renewal that succeeds leaves the run little time.
                process.Gate.Writing = _ =>
                {
                    fixture.Catalog.Clock.Advance(
                        times.Length
                            - times.Margin
                            - TimeSpan.FromMilliseconds(200)
                    );
                    process.Gate.Writing = _ =>
                    {
                        process.Gate.Die();
                        return Task.CompletedTask;
                    };
                    return Task.CompletedTask;
                };
                await Task.Delay(Timeout.Infinite, token);
            }
        };

        TenantProvisioningResult stopped = await process
            .CreateAsync("a")
            .WaitAsync(Guard);

        Assert.Equal(new("a", 3, "LeaseLost"), stopped);
        Assert.True(seen.IsCancellationRequested);
    }

    // The server commits and the answer is lost: the strategy writes again and
    // finds its own change.
    [Fact]
    public async Task A_repeated_write_of_the_catalog_counts_once()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        var lost = new LostAnswers();
        ProvisioningProcess process = fixture.Process(services: services =>
            services.ConfigureDbContext<AccountDb>(options =>
                options
                    .UseSqlite(fixture.Catalog.AccountConnection, sqlite =>
                        sqlite.ExecutionStrategy(dependencies => new RepeatOnce(
                            dependencies
                        ))
                    )
                    .AddInterceptors(lost)
            )
        );

        Assert.Equal(new("a", 7, null), await process.CreateAsync("a"));
        await process.Provisioning.SuspendAsync("a", CancellationToken.None);
        await process.Provisioning.ReplaceConnectionAsync(
            "a",
            TenantDatabaseAccess.Application,
            fixture.Catalog.Rotated("a"),
            CancellationToken.None
        );

        Assert.True(lost.Count > 10);
        TenantDatabaseRecord row = await fixture.RowAsync("a");
        Assert.Equal(TenantState.Suspended, row.State);
        Assert.Equal(lost.Count, row.Version);
        Assert.Equal(1, await fixture.CountAsync<TenantDatabaseRecord>());
        await using AccountDb account = fixture.Catalog.PlainAccount();
        Assert.Equal(
            2,
            (
                await account
                    .Set<TenantApplicationConnectionRecord>()
                    .SingleAsync()
            ).CredentialVersion
        );
    }

    // A renewal that took too long is given up and commits later, between the
    // read and the write of a step. It leaves the Version that the step wanted
    // to write, under the same owner.
    [Theory]
    [InlineData(2)]
    [InlineData(7)]
    public async Task A_late_renewal_does_not_pass_for_the_write_of_a_step(
        int step
    )
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(times: NoRenewal);
        TenantCatalogStore<AccountDb> store =
            process.Host.Services.GetRequiredService<
                TenantCatalogStore<AccountDb>
            >();
        int late = 0;
        process.Gate.Writing = async row =>
        {
            if ((int)row.Step == step && Interlocked.Exchange(ref late, 1) == 0)
            {
                fixture.Catalog.Clock.Advance(TimeSpan.FromSeconds(20));
                _ = await store.WriteAsync(
                    row,
                    null,
                    release: false,
                    CancellationToken.None
                );
            }
        };

        Assert.Equal(new("a", 7, null), await process.CreateAsync("a"));

        Assert.Equal(1, late);
        Assert.Equal(TenantState.Active, (await fixture.RowAsync("a")).State);
        Assert.Equal(
            1,
            await fixture.CountAsync<TenantApplicationConnectionRecord>()
        );
        Assert.Equal(1, process.Databases.Count("create:a"));
    }

    // The host reads with its account context: it neither tracks nor looks for
    // changes by default.
    [Fact]
    public async Task A_context_that_does_not_track_stores_every_change()
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ProvisioningProcess process = fixture.Process(services: services =>
            services.ConfigureDbContext<AccountDb>(options =>
                options
                    .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking)
                    .AddInterceptors(new NoDetection())
            )
        );

        Assert.Equal(new("a", 7, null), await process.CreateAsync("a"));
        await process.Provisioning.SuspendAsync("a", CancellationToken.None);
        Assert.Equal(
            TenantState.Suspended,
            (await fixture.RowAsync("a")).State
        );
        await process.Provisioning.RetireAsync("a", CancellationToken.None);

        Assert.Equal(TenantState.Retired, (await fixture.RowAsync("a")).State);
        Assert.Equal(
            0,
            await fixture.CountAsync<TenantApplicationConnectionRecord>()
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("a\n")]
    public async Task An_id_that_is_not_valid_is_refused(string tenantId)
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync();
        ITenantProvisioning provisioning = fixture.Process().Provisioning;

        await Assert.ThrowsAsync<ArgumentException>(() =>
            provisioning.CreateAsync(tenantId, TenantStart.Active, default)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            provisioning.SuspendAsync(tenantId, default)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            provisioning.RunMaintenanceAsync(
                tenantId,
                _ => Task.CompletedTask,
                default
            )
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            provisioning.CreateAsync("a", (TenantStart)2, default)
        );
        Assert.Equal(0, await fixture.CountAsync<TenantDatabaseRecord>());
    }

    [Fact]
    public void Nothing_of_a_tenant_is_in_the_text_of_the_types() =>
        Assert.All(
            new object[]
            {
                new TenantTarget("secret", 7),
                new TenantConnections("secret", "secret", "secret"),
                new TenantProvisioningResult("secret", 7, null),
            },
            item =>
                Assert.DoesNotContain(
                    "secret",
                    item.ToString(),
                    StringComparison.Ordinal
                )
        );

    private static async Task NewReleaseAsync(bool server, bool adopt, int last)
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync(server);
        await StopAfterAsync(fixture, adopt, last);
        ProvisioningProcess next = fixture.Process(
            databases => databases.Version = 2,
            options: options => options.RequiredSchemaVersion = 2
        );

        Assert.Equal(new("a", 7, null), await StartAsync(fixture, next, adopt));

        Assert.Equal(2, (await fixture.IdentityAsync("a"))!.SchemaVersion);
        Assert.Equal(TenantState.Active, (await fixture.RowAsync("a")).State);
        Assert.Equal("a", await next.Host.OwnerInAsync("a"));
    }

    // Creates the tenant, or adopts the database it has already.
    private static Task<TenantProvisioningResult> StartAsync(
        ProvisioningFixture fixture,
        ProvisioningProcess process,
        bool adopt
    ) =>
        adopt
            ? process.AdoptAsync("a", 1, fixture.ConnectionsOf("a"))
            : process.CreateAsync("a");

    // A process that died after it recorded this step, and whose lease ended.
    private static async Task StopAfterAsync(
        ProvisioningFixture fixture,
        bool adopt,
        int last
    )
    {
        if (adopt)
        {
            await fixture.AddLegacyAsync("a");
        }
        ProvisioningProcess process = fixture.Process();
        process.Gate.DieBefore((TenantProvisioningStep)(last + 1));
        Assert.Equal(
            last,
            (await StartAsync(fixture, process, adopt)).LastStep
        );
        fixture.Catalog.Clock.Advance(AfterLease);
    }

    private static async Task CreateAsync(bool server)
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync(server);
        ProvisioningProcess process = fixture.Process(databases =>
        {
            databases.Version = 12;
            databases.Connections = connection =>
                new(connection, connection + ";", null);
        });

        TenantProvisioningResult created = await process.CreateAsync("a");
        TenantProvisioningResult second = await process.CreateAsync("b");

        Assert.Equal(new("a", 7, null), created);
        Assert.Equal(new("b", 7, null), second);
        TenantDatabaseRecord row = await fixture.RowAsync("a");
        Assert.Equal(1, row.Index);
        Assert.Equal(2, (await fixture.RowAsync("b")).Index);
        Assert.Equal(TenantState.Active, row.State);
        Assert.False(row.Adopted);
        Assert.Null(row.LeaseExpiresUtcTicks);
        TenantIdentityRecord identity = (await fixture.IdentityAsync("a"))!;
        Assert.Equal(12, identity.SchemaVersion);
        Assert.Equal(row.InstanceId, identity.InstanceId);
        Assert.Equal(1, identity.Index);
        Assert.Equal(TenantIdHashes.Of("a"), identity.TenantIdHash);
        // No audit trail is registered.
        Assert.Equal(
            0,
            await fixture.CountAsync<Tasselli.Auditing.EntityFrameworkCore.AuditEntryRecord>()
        );
        Assert.Equal(
            2,
            await fixture.CountAsync<TenantSealerConnectionRecord>()
        );
        Assert.Equal(
            0,
            await fixture.CountAsync<TenantRetentionConnectionRecord>()
        );
        await using (AccountDb account = fixture.Catalog.PlainAccount())
        {
            TenantApplicationConnectionRecord stored = await account
                .Set<TenantApplicationConnectionRecord>()
                .SingleAsync(item => item.Index == 1);
            Assert.Equal(1, stored.CredentialVersion);
            Assert.DoesNotContain(
                fixture.Catalog.Connections["a"],
                stored.Sealed,
                StringComparison.Ordinal
            );
        }
        // The process itself knows the tenant, and so does an application.
        Assert.Equal("a", await process.Host.OwnerInAsync("a"));
        IHost application = await fixture.Catalog.StartAsync(options =>
            options.RequiredSchemaVersion = 12
        );
        Assert.Equal("a", await application.OwnerInAsync("a"));
        Assert.Equal("b", await application.OwnerInAsync("b"));

        // A second call finds a tenant that is ready.
        Assert.Equal(new("a", 7, null), await process.CreateAsync("a"));
        Assert.Equal(1, process.Databases.Count("create:a"));
    }

    private static async Task AtOnceAsync(bool server)
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync(server);
        string[] tenants = ["a", "b", "c", "d", "e", "a"];
        ProvisioningProcess[] processes =
        [
            .. tenants.Select(_ => fixture.Process()),
        ];

        TenantProvisioningResult[] results = await Task.WhenAll(
            tenants.Select(
                (tenant, position) =>
                    Task.Run(() => processes[position].CreateAsync(tenant))
            )
        );

        Assert.All(results, result =>
            Assert.True(result.ErrorType is null or "Busy")
        );
        await using AccountDb account = fixture.Catalog.PlainAccount();
        List<TenantDatabaseRecord> rows = await account
            .Set<TenantDatabaseRecord>()
            .OrderBy(row => row.Index)
            .ToListAsync();
        Assert.Equal([1, 2, 3, 4, 5], rows.Select(row => (int)row.Index));
        Assert.All(rows, row => Assert.Equal(TenantState.Active, row.State));
    }

    private static async Task MistakenAsync(bool server)
    {
        await using ProvisioningFixture fixture =
            await ProvisioningFixture.CreateAsync(server);
        Assert.Null((await fixture.Process().CreateAsync("owner")).ErrorType);
        TenantIdentityRecord before = (await fixture.IdentityAsync("owner"))!;
        ProvisioningProcess process = fixture.Process(databases =>
        {
            databases.Mistaken["b"] = "owner";
            databases.Version = 99;
        });

        Assert.Equal(new("b", 2, "Identity"), await process.CreateAsync("b"));
        // The next call does not get further.
        Assert.Equal(new("b", 2, "Identity"), await process.CreateAsync("b"));

        Assert.Equal(0, process.Databases.Count("migrate:b"));
        Assert.Equivalent(before, await fixture.IdentityAsync("owner"));
        Assert.Equal(
            TenantState.Provisioning,
            (await fixture.RowAsync("b")).State
        );
    }

    // Answers every commit of a write with an error that the strategy repeats.
    private sealed class LostAnswers
        : SaveChangesInterceptor,
            IDbTransactionInterceptor
    {
        private int _count;

        public int Count => _count;

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            // Also for a write of one statement.
            eventData.Context!.Database.AutoTransactionBehavior =
                AutoTransactionBehavior.Always;
            return ValueTask.FromResult(result);
        }

        public Task TransactionCommittedAsync(
            System.Data.Common.DbTransaction transaction,
            TransactionEndEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _count);
            throw new LostAnswerException();
        }
    }

    private sealed class LostAnswerException : Exception;

    private sealed class RepeatOnce(ExecutionStrategyDependencies dependencies)
        : ExecutionStrategy(dependencies, 3, TimeSpan.Zero)
    {
        protected override bool ShouldRetryOn(Exception exception) =>
            exception is LostAnswerException;
    }
}

// Switches the detection of changes off as soon as a context reads a row.
internal sealed class NoDetection : IMaterializationInterceptor
{
    public object InitializedInstance(
        MaterializationInterceptionData materializationData,
        object entity
    )
    {
        materializationData.Context.ChangeTracker.AutoDetectChangesEnabled =
            false;
        return entity;
    }
}

// Holds one method of the host until the test releases it; it ignores its
// cancellation.
internal sealed class Block(string method)
{
    private readonly TaskCompletionSource _entered = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );
    private readonly TaskCompletionSource _released = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );

    public Task Entered => _entered.Task;

    public void Release() => _released.TrySetResult();

    public async Task RunAsync(
        string call,
        TenantTarget target,
        CancellationToken cancellationToken
    )
    {
        if (call == method)
        {
            _entered.TrySetResult();
            await _released.Task;
        }
    }
}
