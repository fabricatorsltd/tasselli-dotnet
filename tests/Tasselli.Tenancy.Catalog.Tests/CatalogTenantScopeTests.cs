using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Scoping;
using Tasselli.Infrastructure.Persistence;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// Entering a tenant with the catalog, and the contexts of the running tenant.
public sealed class CatalogTenantScopeTests
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    [Fact]
    public Task Each_tenant_works_in_its_own_database() =>
        OwnDatabaseAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Each_tenant_works_in_its_own_database_on_the_test_server() =>
        OwnDatabaseAsync(server: true);

    [Fact]
    public Task Every_state_but_active_is_refused() =>
        StatesAsync(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Every_state_but_active_is_refused_on_the_test_server() =>
        StatesAsync(server: true);

    [Fact]
    public async Task Tenants_run_side_by_side()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b",
            "c"
        );
        IHost host = await fixture.StartAsync();

        string[] owners = await Task.WhenAll(
            Enumerable
                .Range(0, 30)
                .Select(item => host.OwnerInAsync("abc"[item % 3].ToString()))
        );

        Assert.Equal(
            Enumerable.Range(0, 30).Select(item => "abc"[item % 3].ToString()),
            owners
        );
    }

    [Fact]
    public async Task Without_a_tenant_there_is_no_context()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync();
        IDbContextFactory<TenantDb> databases = host.Databases();

        await RefusedAsync();
        await TenantFrame.RunAcrossAsync(
            _ => RefusedAsync(),
            CancellationToken.None
        );

        // Work that outlives its tenant has none.
        var ended = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task late = Task.CompletedTask;
        await host.Scope()
            .RunAsync(
                "a",
                _ =>
                {
                    late = Task.Run(
                        async () =>
                        {
                            await ended.Task;
                            await RefusedAsync();
                        },
                        CancellationToken.None
                    );
                    return Task.CompletedTask;
                },
                CancellationToken.None
            );
        ended.SetResult();
        await late.WaitAsync(Guard);

        async Task RefusedAsync()
        {
            Assert.Throws<TenantRequiredException>(databases.CreateDbContext);
            await Assert.ThrowsAsync<TenantRequiredException>(() =>
                databases.CreateDbContextAsync()
            );
            await using AsyncServiceScope scope =
                host.Services.CreateAsyncScope();
            Assert.Throws<TenantRequiredException>(() =>
                scope.ServiceProvider.GetRequiredService<TenantDb>()
            );
        }
    }

    // The modules keep one factory for each key while the tenants change.
    [Fact]
    public async Task A_keyed_module_factory_follows_the_running_tenant()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost host = await fixture.StartAsync(after: services =>
            services
                .AddTasselliModuleDbContext<AccountDb>("account")
                .AddTasselliModuleDbContext<TenantDb>("tenant")
        );
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        IModuleDbContextFactory account =
            scope.ServiceProvider.GetRequiredKeyedService<IModuleDbContextFactory>(
                "account"
            );
        IModuleDbContextFactory tenant =
            scope.ServiceProvider.GetRequiredKeyedService<IModuleDbContextFactory>(
                "tenant"
            );

        foreach (string id in (string[])["a", "b", "a"])
        {
            await host.Scope()
                .RunAsync(
                    id,
                    async token =>
                    {
                        await using DbContext own =
                            await tenant.CreateDbContextAsync(token);
                        Assert.Equal(id, await own.OwnerAsync());
                        await using DbContext shared =
                            await account.CreateDbContextAsync(token);
                        Assert.IsType<AccountDb>(shared);
                    },
                    CancellationToken.None
                );
        }

        await Assert.ThrowsAsync<TenantRequiredException>(() =>
            tenant.CreateDbContextAsync()
        );
        await using DbContext outside = await account.CreateDbContextAsync();
        Assert.Equal(2, await outside.Set<TenantDatabaseRecord>().CountAsync());
    }

    [Fact]
    public async Task A_context_asked_for_when_the_tenant_ends_is_not_created()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync();
        var opening = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var hold = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task<TenantDb> late = Task.FromResult<TenantDb>(null!);
        await host.Scope()
            .RunAsync(
                "a",
                async token =>
                {
                    // The check is due for its renewal, and it waits.
                    fixture.Clock.Advance(TimeSpan.FromMinutes(3));
                    fixture.Tenants.Before = async (_, _) =>
                    {
                        opening.TrySetResult();
                        await hold.Task;
                    };
                    late = host.Databases().CreateDbContextAsync(token);
                    await opening.Task.WaitAsync(Guard, token);
                },
                CancellationToken.None
            );
        hold.SetResult();

        await Assert.ThrowsAsync<TenantRequiredException>(() =>
            late.WaitAsync(Guard)
        );
    }

    [Fact]
    public async Task An_injected_context_is_the_one_of_the_running_tenant()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost host = await fixture.StartAsync();
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();

        await host.Scope()
            .RunAsync(
                "a",
                async _ =>
                {
                    TenantDb injected =
                        scope.ServiceProvider.GetRequiredService<TenantDb>();
                    Assert.Equal("a", await injected.OwnerAsync());
                    // A child service scope is in the same tenant.
                    await using AsyncServiceScope child =
                        host.Services.CreateAsyncScope();
                    Assert.Equal(
                        "a",
                        await child
                            .ServiceProvider.GetRequiredService<TenantDb>()
                            .OwnerAsync()
                    );
                },
                CancellationToken.None
            );

        // The service scope still holds the context of the first tenant.
        await host.Scope()
            .RunAsync(
                "b",
                async _ =>
                {
                    TenantDb injected =
                        scope.ServiceProvider.GetRequiredService<TenantDb>();
                    InvalidOperationException error =
                        await Assert.ThrowsAsync<InvalidOperationException>(
                            injected.OwnerAsync
                        );
                    Assert.Contains(
                        "used inside another",
                        error.Message,
                        StringComparison.Ordinal
                    );
                    Assert.Throws<InvalidOperationException>(() =>
                        injected.Notes.ToList()
                    );
                },
                CancellationToken.None
            );
    }

    // An open transaction keeps the connection open from one tenant to the next.
    [Fact]
    public async Task An_injected_context_with_an_open_transaction_is_refused_too()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost host = await fixture.StartAsync();
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        TenantDb injected = null!;
        await host.Scope()
            .RunAsync(
                "a",
                async token =>
                {
                    injected =
                        scope.ServiceProvider.GetRequiredService<TenantDb>();
                    _ = await injected.Database.BeginTransactionAsync(token);
                },
                CancellationToken.None
            );

        await host.Scope()
            .RunAsync(
                "b",
                async token =>
                {
                    await Assert.ThrowsAsync<InvalidOperationException>(
                        injected.OwnerAsync
                    );
                    Assert.Throws<InvalidOperationException>(() =>
                        injected.Notes.ToList()
                    );
                    injected.Add(new Note { Text = "from b" });
                    DbUpdateException error =
                        await Assert.ThrowsAsync<DbUpdateException>(() =>
                            injected.SaveChangesAsync(token)
                        );
                    Assert.IsType<InvalidOperationException>(
                        error.InnerException
                    );
                },
                CancellationToken.None
            );

        await injected.Database.CommitTransactionAsync();
        await using TenantDb a = fixture.PlainTenant("a");
        Assert.Equal("a", (await a.Notes.SingleAsync()).Text);
    }

    // The pass over a suspended tenant ends while an entry that nobody awaited
    // still checks its database.
    [Fact]
    public async Task An_entry_that_outlives_its_pass_does_not_enter_a_suspended_tenant()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        short index = await fixture.AddAsync("s", TenantState.Suspended);
        IHost host = await fixture.StartAsync();
        var opening = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var hold = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        bool ran = false;
        Task late = Task.CompletedTask;
        await host.Router()
            .RunAsync(
                new(index),
                async (_, token) =>
                {
                    fixture.Clock.Advance(TimeSpan.FromMinutes(3));
                    fixture.Tenants.Before = async (_, _) =>
                    {
                        opening.TrySetResult();
                        await hold.Task;
                    };
                    late = host.Scope()
                        .RunAsync(
                            "s",
                            _ =>
                            {
                                ran = true;
                                return Task.CompletedTask;
                            },
                            CancellationToken.None
                        );
                    await opening.Task.WaitAsync(
                        TimeSpan.FromSeconds(30),
                        token
                    );
                    return true;
                },
                CancellationToken.None
            );

        hold.SetResult();

        await Assert.ThrowsAsync<TenantSuspendedException>(() =>
            late.WaitAsync(TimeSpan.FromSeconds(30))
        );
        Assert.False(ran);
    }

    [Fact]
    public async Task The_same_tenant_can_be_entered_again_and_no_other()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a",
            "b"
        );
        IHost host = await fixture.StartAsync();
        ITenantScope scope = host.Scope();

        await scope.RunAsync(
            "a",
            async cancellationToken =>
            {
                Assert.Equal("a", scope.Current);
                Assert.Equal("a", await host.OwnerInAsync("a"));
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    host.OwnerInAsync("b")
                );
                // Before the catalog is asked, so it tells nothing.
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    host.OwnerInAsync("unknown")
                );
                Assert.Equal("a", scope.Current);
            },
            CancellationToken.None
        );
        Assert.Null(scope.Current);
        Assert.Throws<ArgumentException>(() =>
        {
            _ = scope.RunAsync(
                " ",
                _ => Task.CompletedTask,
                CancellationToken.None
            );
        });
    }

    [Fact]
    public async Task A_suspension_during_the_check_stops_the_work()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync();
        var opening = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var hold = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        fixture.Tenants.Before = async (_, _) =>
        {
            opening.TrySetResult();
            await hold.Task;
        };
        bool ran = false;
        Task entering = host.Scope()
            .RunAsync(
                "a",
                _ =>
                {
                    ran = true;
                    return Task.CompletedTask;
                },
                CancellationToken.None
            );
        await opening.Task.WaitAsync(Guard);

        await fixture.SetStateAsync("a", TenantState.Suspended);
        await host.Catalog().ReadAsync(CancellationToken.None);
        hold.SetResult();

        await Assert.ThrowsAsync<TenantSuspendedException>(() =>
            entering.WaitAsync(Guard)
        );
        Assert.False(ran);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_plain_scope_gives_way_in_either_order(bool first)
    {
        // What AddTasselliTenantScope and AddTasselliTenantRows register.
        static void Plain(IServiceCollection services) =>
            services.TryAddSingleton<ITenantScope, TenantScope>();
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync(
            before: first ? Plain : null,
            after: first ? null : Plain
        );

        Assert.IsType<CatalogTenantScope<TenantDb>>(host.Scope());
        Assert.Single(host.Services.GetServices<ITenantScope>());
        await Assert.ThrowsAsync<TenantUnknownException>(() =>
            host.OwnerInAsync("unknown")
        );
    }

    [Fact]
    public async Task Entering_a_tenant_again_touches_no_database()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync();
        ITenantScope scope = host.Scope();
        static Task WorkAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;
        await scope.RunAsync("a", WorkAsync, CancellationToken.None);
        int account = fixture.Account.Opened;
        int tenants = fixture.Tenants.Opened;

        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int entry = 0; entry < 1000; entry++)
        {
            Task entering = scope.RunAsync(
                "a",
                WorkAsync,
                CancellationToken.None
            );
            Assert.True(entering.IsCompletedSuccessfully);
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(account, fixture.Account.Opened);
        Assert.Equal(tenants, fixture.Tenants.Opened);
        // The frame and what the async flow needs for it.
        Assert.True(allocated < 1000 * 1024, $"{allocated} bytes");
    }

    private static async Task OwnDatabaseAsync(bool server)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            server,
            "a",
            "b"
        );
        IHost host = await fixture.StartAsync();

        Assert.Equal("a", await host.OwnerInAsync("a"));
        Assert.Equal("b", await host.OwnerInAsync("b"));
        await host.Scope()
            .RunAsync(
                "b",
                async token =>
                {
                    // Ordinary synchronous code of EF Core.
                    await using TenantDb database = host.Databases()
                        .CreateDbContext();
                    database.Add(new Note { Text = "second" });
                    await database.SaveChangesAsync(token);
                },
                CancellationToken.None
            );
        await using TenantDb a = fixture.PlainTenant("a");
        await using TenantDb b = fixture.PlainTenant("b");
        Assert.Equal(1, await a.Notes.CountAsync());
        Assert.Equal(2, await b.Notes.CountAsync());

        // One created on another node while this one runs.
        await fixture.AddAsync("c");
        Assert.Equal("c", await host.OwnerInAsync("c"));
    }

    private static async Task StatesAsync(bool server)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            server,
            "active"
        );
        await fixture.AddAsync("suspended", TenantState.Suspended);
        await fixture.AddAsync("provisioning", TenantState.Provisioning);
        await fixture.AddAsync("retired", TenantState.Retired);
        IHost host = await fixture.StartAsync();

        Assert.Equal("active", await host.OwnerInAsync("active"));
        await Assert.ThrowsAsync<TenantSuspendedException>(() =>
            host.OwnerInAsync("suspended")
        );
        foreach (string unknown in new[] { "provisioning", "retired", "none" })
        {
            fixture.Clock.Advance(TimeSpan.FromSeconds(1));
            await Assert.ThrowsAsync<TenantUnknownException>(() =>
                host.OwnerInAsync(unknown)
            );
        }

        await fixture.SetStateAsync("suspended", TenantState.Active);
        await fixture.SetStateAsync("active", TenantState.Suspended);
        await host.Catalog().ReadAsync(CancellationToken.None);
        Assert.Equal("suspended", await host.OwnerInAsync("suspended"));
        await Assert.ThrowsAsync<TenantSuspendedException>(() =>
            host.OwnerInAsync("active")
        );
    }
}
