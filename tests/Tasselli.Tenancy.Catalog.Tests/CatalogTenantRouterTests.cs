using System.Collections.Concurrent;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Scoping;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// The members of the router over the catalog, for the features that call it.
public sealed class CatalogTenantRouterTests
{
    private static readonly CancellationToken None = CancellationToken.None;

    [Fact]
    public Task Every_member_answers_from_the_catalog() =>
        MembersAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Every_member_answers_from_the_catalog_on_the_test_server() =>
        MembersAsync(server: true);

    [Fact]
    public async Task A_list_comes_from_a_new_read_and_renews_the_snapshot()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync();
        await fixture.AddAsync("b");

        // Activated on another node a moment ago: an erasure must see it.
        Assert.Equal([0, 1, 2], await host.Router().IndexesAsync());
        int reads = fixture.Account.Opened;
        Assert.NotNull(await host.Router().ForScopeAsync("b", None));
        TenantDatabaseSnapshot snapshot = await host.Router()
            .SnapshotAsync(None);
        Assert.Equal(reads, fixture.Account.Opened);
        Assert.Equal(3, snapshot.Databases.Count);
        Assert.Equal(TimeSpan.Zero, snapshot.Age);

        fixture.Account.Before = (_, _) => throw new IOException("down");
        fixture.Clock.Advance(TimeSpan.FromMinutes(2));
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.Router().IndexesAsync()
        );
        // The list with its age, for a check that does not read the catalog.
        snapshot = await host.Router().SnapshotAsync(None);
        Assert.Equal(3, snapshot.Databases.Count);
        Assert.Equal(TimeSpan.FromMinutes(2), snapshot.Age);
        Assert.Equal("a", await host.OwnerInAsync("a"));

        // A writer hears of the outage and not of an unknown scope.
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.Router().ForScopeAsync("new", None).AsTask()
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(4));
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.OwnerInAsync("a")
        );
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.Router().SnapshotAsync(None).AsTask()
        );
    }

    [Fact]
    public async Task Work_on_a_database_runs_in_the_frame_of_its_tenant()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        await fixture.AddAsync("b", TenantState.Suspended);
        IHost host = await fixture.StartAsync();
        ITenantDatabaseRouter router = host.Router();
        ITenantScope scope = host.Scope();

        Assert.Null(await CurrentAsync(0));
        Assert.Equal("a", await CurrentAsync(1));
        // Erasure, sealing and retention go on in a suspended tenant, and the
        // host code they call has its database, also through the scope.
        string owner = await router.RunAsync(
            new(2),
            async (database, token) =>
            {
                Assert.Equal((short)2, database.Index);
                await using TenantDb synchronous = host.Databases()
                    .CreateDbContext();
                Assert.Equal("b", await synchronous.OwnerAsync());
                return await host.OwnerInAsync("b");
            },
            None
        );
        Assert.Equal("b", owner);
        Assert.Null(scope.Current);
        await Assert.ThrowsAsync<TenantUnknownException>(() => CurrentAsync(9));

        await scope.RunAsync(
            "a",
            async _ =>
            {
                await using (
                    DbContext own = await router.OpenAsync(
                        new(1),
                        TenantDatabaseAccess.Application,
                        None
                    )
                )
                {
                    Assert.Equal("a", await own.OwnerAsync());
                }
                await using (
                    DbContext account = await router.OpenAsync(
                        new(0),
                        TenantDatabaseAccess.Application,
                        None
                    )
                )
                {
                    Assert.IsType<AccountDb>(account);
                }
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    router
                        .OpenAsync(
                            new(2),
                            TenantDatabaseAccess.Application,
                            None
                        )
                        .AsTask()
                );
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    CurrentAsync(2)
                );
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    CurrentAsync(0)
                );
            },
            None
        );
        await TenantFrame.RunAcrossAsync(
            async _ =>
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    router
                        .OpenAsync(
                            new(1),
                            TenantDatabaseAccess.Application,
                            None
                        )
                        .AsTask()
                ),
            None
        );

        async Task<string?> CurrentAsync(short index) =>
            await router.RunAsync(
                new(index),
                (_, _) => ValueTask.FromResult(scope.Current),
                None
            );
    }

    [Fact]
    public async Task Only_an_active_tenant_accepts_dispatch()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        await fixture.AddAsync("b", TenantState.Suspended);
        await fixture.AddAsync("c", TenantState.Provisioning);
        IHost host = await fixture.StartAsync();
        ITenantDatabaseRouter router = host.Router();

        Assert.Equal(
            [true, true, false, false],
            new short[] { 0, 1, 2, 3 }.Select(index =>
                router.AcceptsDispatch(new(index))
            )
        );

        await fixture.SetStateAsync("b", TenantState.Active);
        await router.IndexesAsync();
        Assert.True(router.AcceptsDispatch(new(2)));
    }

    [Fact]
    public async Task Each_role_has_its_own_connection_and_never_another()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b"
        );
        await fixture.ChangeAsync(account =>
        {
            // The same database as another principal; tenant b has none.
            account.Add(
                new TenantSealerConnectionRecord
                {
                    Index = 1,
                    CredentialVersion = 1,
                    Sealed = fixture.Seal(
                        "a",
                        1,
                        fixture.Rotated("a"),
                        TenantDatabaseAccess.Sealer
                    ),
                }
            );
            return Task.CompletedTask;
        });
        var sealer = new Factory(fixture.PlainAccount);
        IHost host = await fixture.StartAsync(
            options => options.AccountSealerContextFactory = _ => sealer,
            after: services =>
                services.RequireTenantDatabaseAccess(
                    TenantDatabaseAccess.Sealer
                )
        );
        ITenantDatabaseRouter router = host.Router();

        Assert.True(router.HasPrincipal(TenantDatabaseAccess.Application));
        Assert.True(router.HasPrincipal(TenantDatabaseAccess.Sealer));
        Assert.False(router.HasPrincipal(TenantDatabaseAccess.Retention));
        await using (DbContext a = await OpenAsync(1))
        {
            Assert.Equal(
                fixture.Rotated("a"),
                a.Database.GetConnectionString()
            );
        }
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            OpenAsync(2)
        );
        await (await OpenAsync(0)).DisposeAsync();
        Assert.Equal(1, sealer.Created);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            router
                .OpenAsync(new(0), TenantDatabaseAccess.Retention, None)
                .AsTask()
        );
        InvalidOperationException undeclared =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                router
                    .OpenAsync(new(1), TenantDatabaseAccess.Retention, None)
                    .AsTask()
            );
        Assert.Contains(
            "RequireTenantDatabaseAccess",
            undeclared.Message,
            StringComparison.Ordinal
        );

        async Task<DbContext> OpenAsync(short index) =>
            await router.OpenAsync(
                new(index),
                TenantDatabaseAccess.Sealer,
                None
            );
    }

    // The login of the API has no grant on the other two tables.
    [Theory]
    [InlineData(null)]
    [InlineData(TenantDatabaseAccess.Sealer)]
    [InlineData(TenantDatabaseAccess.Retention)]
    public async Task A_process_reads_the_connections_of_its_roles_only(
        TenantDatabaseAccess? role
    )
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        var commands = new Commands();
        var catalog = new Factory(fixture.PlainAccount);
        await fixture.StartAsync(
            options =>
            {
                options.AccountSealerContextFactory = _ => catalog;
                options.AccountRetentionContextFactory = _ => catalog;
            },
            after: services =>
            {
                services.ConfigureDbContext<AccountDb>(options =>
                    options.AddInterceptors(commands)
                );
                if (role is { } access)
                {
                    services.RequireTenantDatabaseAccess(access);
                }
            }
        );

        Assert.True(commands.Read("tenancy_databases"));
        Assert.True(commands.Read("tenancy_connections"));
        Assert.Equal(
            role == TenantDatabaseAccess.Sealer,
            commands.Read("tenancy_sealer_connections")
        );
        Assert.Equal(
            role == TenantDatabaseAccess.Retention,
            commands.Read("tenancy_retention_connections")
        );
    }

    [Fact]
    public async Task The_catalog_is_read_with_its_own_login()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        var catalog = new Factory(fixture.PlainAccount);
        IHost host = await fixture.StartAsync(options =>
            options.CatalogContextFactory = _ => catalog
        );

        Assert.Equal("a", await host.OwnerInAsync("a"));
        Assert.Equal(1, catalog.Created);
        // The account database itself stays with the application.
        await using DbContext account = await host.Router()
            .OpenAsync(new(0), TenantDatabaseAccess.Application, None);
        Assert.Equal(1, catalog.Created);
    }

    [Fact]
    public async Task A_scope_that_is_not_a_tenant_id_is_translated()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync(options =>
            options.TenantOfScope = scope =>
                scope.Split('/') is [var tenant, _] ? tenant : null
        );
        ITenantDatabaseRouter router = host.Router();

        Assert.Equal(
            (short)1,
            (await router.ForScopeAsync("a/orders", None))!.Index
        );
        int reads = fixture.Account.Opened;
        Assert.Null(await router.ForScopeAsync("a", None));
        // A tenant id is not a scope.
        Assert.Equal((short)1, (await router.ForTenantAsync("a", None))!.Index);
        Assert.Null(await router.ForScopeAsync(" /orders", None));
        Assert.Equal(reads, fixture.Account.Opened);
    }

    private static async Task MembersAsync(bool server)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            server,
            "a"
        );
        await fixture.AddAsync("b", TenantState.Suspended);
        await fixture.AddAsync("c", TenantState.Provisioning);
        await fixture.AddAsync("d", TenantState.Retired);
        IHost host = await fixture.StartAsync();
        ITenantDatabaseRouter router = host.Router();

        Assert.Equal((short)0, router.AccountDatabase.Index);
        Assert.Equal([0, 1, 2], await router.IndexesAsync());
        Assert.Equal((short)1, (await router.ForScopeAsync("a", None))?.Index);
        Assert.Equal((short)2, (await router.ForScopeAsync("b", None))?.Index);
        Assert.Equal((short)0, (await router.ForIndexAsync(0, None))?.Index);
        Assert.Equal((short)2, (await router.ForIndexAsync(2, None))?.Index);
        Assert.Null(await router.ForIndexAsync(-1, None));
        foreach (short unknown in new short[] { 3, 4, 5 })
        {
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            Assert.Null(await router.ForIndexAsync(unknown, None));
        }
        foreach (string unknown in new[] { "c", "d", "A" })
        {
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            Assert.Null(await router.ForScopeAsync(unknown, None));
        }

        // The tag of the contexts the router and the ambient factory opened.
        await using DbContext opened = await router.OpenAsync(
            new(2),
            TenantDatabaseAccess.Application,
            None
        );
        Assert.Equal("b", await opened.OwnerAsync());
        Assert.Equal((short)2, Index(opened));
        await host.Scope()
            .RunAsync(
                "a",
                async token =>
                {
                    await using TenantDb ambient = await host.Databases()
                        .CreateDbContextAsync(token);
                    Assert.Equal((short)1, Index(ambient));
                },
                None
            );
        await using AccountDb account = fixture.PlainAccount();
        Assert.Equal((short)0, Index(account));
        // Built by the host itself: writers refuse it.
        await using TenantDb foreign = fixture.PlainTenant("a");
        Assert.Null(Index(foreign));

        short? Index(DbContext context)
        {
            ValueTask<short?> index = router.IndexOfAsync(context, None);
            Assert.True(index.IsCompletedSuccessfully);
            return index.Result;
        }
    }

    // An account factory of another principal, which counts its contexts.
    private sealed class Factory(Func<AccountDb> create)
        : IDbContextFactory<AccountDb>
    {
        private int _created;

        public int Created => Volatile.Read(ref _created);

        public AccountDb CreateDbContext()
        {
            Interlocked.Increment(ref _created);
            return create();
        }
    }

    private sealed class Commands : DbCommandInterceptor
    {
        private readonly ConcurrentQueue<string> _texts = new();

        public bool Read(string table) =>
            _texts.Any(text =>
                text.Contains("\"" + table + "\"", StringComparison.Ordinal)
            );

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            _texts.Enqueue(command.CommandText);
            return ValueTask.FromResult(result);
        }
    }
}
