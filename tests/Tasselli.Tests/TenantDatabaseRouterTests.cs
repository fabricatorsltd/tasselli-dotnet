using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Integrations.Tests;
using Tasselli.Tenancy;
using Xunit;

namespace Tasselli.Tests;

public sealed class TenantDatabaseRouterTests
{
    [Fact]
    public async Task Single_router_answers_index_zero_for_any_context()
    {
        using ServiceProvider provider = Services().BuildServiceProvider();
        ITenantDatabaseRouter router =
            provider.GetRequiredService<ITenantDatabaseRouter>();
        await using var tenant = new TenantContext(Options<TenantContext>());
        await using var other = new OtherContext(Options<OtherContext>());

        Assert.Equal((short?)0, await router.IndexOfAsync(tenant, default));
        Assert.Equal((short?)0, await router.IndexOfAsync(other, default));
        Assert.Equal(
            0,
            (await router.ForScopeAsync("any:scope", default))!.Index
        );
        Assert.Equal(0, (await router.ForIndexAsync(0, default))!.Index);
        Assert.Null(await router.ForIndexAsync(1, default));
        Assert.Null(await router.ForIndexAsync(-1, default));
        Assert.Equal(new TenantDatabase(0), router.AccountDatabase);
        Assert.Equal(
            [new TenantDatabase(0)],
            await ToListAsync(router.AllAsync(default))
        );
        await using DbContext opened = await router.OpenAsync(
            router.AccountDatabase,
            TenantDatabaseAccess.Application,
            default
        );
        Assert.IsType<TenantContext>(opened);
        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await router.OpenAsync(
                new TenantDatabase(1),
                TenantDatabaseAccess.Application,
                default
            )
        );
    }

    [Fact]
    public async Task Single_router_runs_the_work_as_it_is()
    {
        using ServiceProvider provider = Services().BuildServiceProvider();
        ITenantDatabaseRouter router =
            provider.GetRequiredService<ITenantDatabaseRouter>();
        TenantDatabase database = router.AccountDatabase;
        Func<TenantDatabase, CancellationToken, ValueTask<short>> work = (
            item,
            token
        ) => new(token.CanBeCanceled ? item.Index : (short)-1);
        using var stop = new CancellationTokenSource();

        Assert.Equal(0, await router.RunAsync(database, work, stop.Token));
        Assert.True(router.AcceptsDispatch(database));
        TenantDatabaseSnapshot snapshot = await router.SnapshotAsync(default);
        Assert.Equal([database], snapshot.Databases);
        Assert.Equal(TimeSpan.Zero, snapshot.Age);

        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int index = 0; index < 100; index++)
        {
            _ = await router.RunAsync(database, work, stop.Token);
            _ = await router.SnapshotAsync(default);
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
    }

    [Fact]
    public async Task Single_router_opens_each_role_with_its_own_factory()
    {
        var sealer = new MarkedFactory("sealer");
        var retention = new MarkedFactory("retention");
        ServiceCollection services = Services(_ => sealer, _ => retention);
        using ServiceProvider provider = services.BuildServiceProvider();
        ITenantDatabaseRouter router =
            provider.GetRequiredService<ITenantDatabaseRouter>();

        await using DbContext application = await router.OpenAsync(
            router.AccountDatabase,
            TenantDatabaseAccess.Application,
            default
        );
        await using DbContext sealed_ = await router.OpenAsync(
            router.AccountDatabase,
            TenantDatabaseAccess.Sealer,
            default
        );
        await using DbContext retained = await router.OpenAsync(
            router.AccountDatabase,
            TenantDatabaseAccess.Retention,
            default
        );

        Assert.Null(((TenantContext)application).Principal);
        Assert.Equal("sealer", ((TenantContext)sealed_).Principal);
        Assert.Equal("retention", ((TenantContext)retained).Principal);
    }

    [Fact]
    public async Task Single_router_never_opens_retention_as_the_application()
    {
        using ServiceProvider provider = Services().BuildServiceProvider();
        ITenantDatabaseRouter router =
            provider.GetRequiredService<ITenantDatabaseRouter>();

        await using DbContext sealer = await router.OpenAsync(
            router.AccountDatabase,
            TenantDatabaseAccess.Sealer,
            default
        );
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await router.OpenAsync(
                router.AccountDatabase,
                TenantDatabaseAccess.Retention,
                default
            )
        );
        Assert.Null(((TenantContext)sealer).Principal);
    }

    [Fact]
    public void Single_router_reports_a_principal_only_for_registered_roles()
    {
        using ServiceProvider bare = Services().BuildServiceProvider();
        ITenantDatabaseRouter single =
            bare.GetRequiredService<ITenantDatabaseRouter>();
        Assert.IsAssignableFrom<ISingleTenantDatabaseRouter>(single);
        Assert.True(single.HasPrincipal(TenantDatabaseAccess.Application));
        Assert.False(single.HasPrincipal(TenantDatabaseAccess.Sealer));
        Assert.False(single.HasPrincipal(TenantDatabaseAccess.Retention));
        Assert.False(single.HasPrincipal((TenantDatabaseAccess)99));

        using ServiceProvider full = Services(
                _ => new MarkedFactory("sealer"),
                _ => new MarkedFactory("retention")
            )
            .BuildServiceProvider();
        single = full.GetRequiredService<ITenantDatabaseRouter>();
        Assert.True(single.HasPrincipal(TenantDatabaseAccess.Sealer));
        Assert.True(single.HasPrincipal(TenantDatabaseAccess.Retention));
        Assert.False(single.HasPrincipal((TenantDatabaseAccess)99));
    }

    [Fact]
    public void An_undefined_access_role_is_refused()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            services.RequireTenantDatabaseAccess((TenantDatabaseAccess)99)
        );
        Assert.Empty(services);
    }

    [Fact]
    public async Task A_router_that_lists_a_null_database_refuses_to_start()
    {
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                TenantDatabaseStartCheck.CheckAsync(
                    new FakeTenantRouter { List = _ => new([null]) },
                    default
                )
            );
        Assert.Equal(
            "The tenant database router listed a null database.",
            error.Message
        );
    }

    [Fact]
    public async Task Retention_without_a_principal_refuses_to_start()
    {
        using IHost refused = Host(services =>
            services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Retention)
        );
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                refused.StartAsync()
            );
        Assert.Contains("retention", error.Message, StringComparison.Ordinal);

        using IHost started = Host(
            services =>
                services.RequireTenantDatabaseAccess(
                    TenantDatabaseAccess.Retention
                ),
            retention: _ => new MarkedFactory("retention")
        );
        await started.StartAsync();
        await started.StopAsync();
    }

    [Theory]
    [InlineData(TenantDatabaseAccess.Retention, false)]
    [InlineData(TenantDatabaseAccess.Sealer, false)]
    [InlineData(TenantDatabaseAccess.Application, true)]
    public async Task Every_router_of_several_is_asked_for_the_principals(
        TenantDatabaseAccess missing,
        bool starts
    )
    {
        using IHost host = Host(services =>
        {
            services.RequireTenantDatabaseAccess(TenantDatabaseAccess.Sealer);
            services.RequireTenantDatabaseAccess(
                TenantDatabaseAccess.Retention
            );
            services.AddSingleton<ITenantDatabaseRouter>(
                new FakeTenantRouter(0, 1)
                {
                    Principal = access => access != missing,
                }
            );
        });
        Exception? error = await Record.ExceptionAsync(() => host.StartAsync());
        Assert.Equal(starts, error is null);
        Assert.Equal(!starts, error is InvalidOperationException);
        await host.StopAsync();
    }

    [Fact]
    public void Principal_factories_after_another_router_are_refused()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ITenantDatabaseRouter>(new FakeTenantRouter(0));

        services.AddTasselliSingleTenantDatabase<TenantContext>();
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliSingleTenantDatabase<TenantContext>(
                retentionContextFactory: _ => new MarkedFactory("retention")
            )
        );
        Assert.Single(services, descriptor =>
            descriptor.ServiceType == typeof(ITenantDatabaseRouter)
        );
    }

    [Fact]
    public async Task A_single_database_can_have_the_index_it_has_elsewhere()
    {
        HostApplicationBuilder builder =
            Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(
                new HostApplicationBuilderSettings()
            );
        builder.Services.AddDbContextFactory<TenantContext>(options =>
            options.UseInMemoryDatabase("tenancy-index")
        );
        builder.Services.AddTasselliSingleTenantDatabase<TenantContext>(3);
        // A feature that registers the router itself keeps this one.
        builder.Services.AddTasselliSingleTenantDatabase<TenantContext>();
        using IHost host = builder.Build();
        await host.StartAsync();
        ITenantDatabaseRouter router =
            host.Services.GetRequiredService<ITenantDatabaseRouter>();

        Assert.Equal(3, router.AccountDatabase.Index);
        Assert.Equal<short>(
            [3],
            (await ToListAsync(router.AllAsync(default))).Select(database =>
                database.Index
            )
        );
        Assert.Equal<short>(
            [3],
            (await router.SnapshotAsync(default)).Databases.Select(database =>
                database.Index
            )
        );
        Assert.Equal(3, (await router.ForScopeAsync("any", default))!.Index);
        Assert.Equal(3, (await router.ForIndexAsync(3, default))!.Index);
        Assert.Null(await router.ForIndexAsync(0, default));
        await using DbContext context = await router.OpenAsync(
            new(3),
            TenantDatabaseAccess.Application,
            default
        );
        Assert.Equal((short)3, await router.IndexOfAsync(context, default));
        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await router.OpenAsync(
                new(0),
                TenantDatabaseAccess.Application,
                default
            )
        );
        await host.StopAsync();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void An_index_after_another_router_is_refused(short index)
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            services.AddTasselliSingleTenantDatabase<TenantContext>(-1)
        );
        Assert.Empty(services);
        services.AddTasselliSingleTenantDatabase<TenantContext>();

        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliSingleTenantDatabase<TenantContext>(index)
        );
    }

    [Theory]
    [InlineData(new short[] { 0, -1 }, 0, "negative")]
    [InlineData(new short[] { 0, 3, 3 }, 0, "twice")]
    [InlineData(new short[] { 1, 2 }, 0, "account database")]
    public async Task Negative_and_duplicate_indexes_refuse_to_start(
        short[] indexes,
        short account,
        string message
    )
    {
        using IHost host = Host(services =>
        {
            services.AddSingleton<ITenantDatabaseRouter>(
                new FakeTenantRouter(indexes) { AccountDatabase = new(account) }
            );
            services.RequireTenantDatabaseAccess(
                TenantDatabaseAccess.Application
            );
        });

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.Contains(message, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_router_whose_index_lookup_disagrees_refuses_to_start()
    {
        using IHost host = Host(services =>
        {
            services.AddSingleton<ITenantDatabaseRouter>(
                new FakeTenantRouter(0, 1) { Knows = index => index != 1 }
            );
            services.RequireTenantDatabaseAccess(
                TenantDatabaseAccess.Application
            );
        });

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.Contains(
            "ForIndexAsync(1)",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task A_valid_host_router_starts_after_one_check()
    {
        var router = new FakeTenantRouter(0, 1, 7);
        using IHost host = Host(services =>
        {
            services.AddSingleton<ITenantDatabaseRouter>(router);
            services.RequireTenantDatabaseAccess(
                TenantDatabaseAccess.Retention
            );
        });

        // A host router chooses its own credentials, so only the built-in one
        // is checked for a retention principal.
        await host.StartAsync();
        await host.StopAsync();
        Assert.Equal(1, router.Listings);
    }

    private static IHost Host(
        Action<IServiceCollection> configure,
        Func<IServiceProvider, IDbContextFactory<TenantContext>>? retention =
            null
    )
    {
        HostApplicationBuilder builder =
            Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(
                new HostApplicationBuilderSettings()
            );
        builder.Services.AddDbContextFactory<TenantContext>(options =>
            options.UseInMemoryDatabase(
                "tenancy-" + Guid.NewGuid().ToString("N")
            )
        );
        configure(builder.Services);
        builder.Services.AddTasselliSingleTenantDatabase<TenantContext>(
            retentionContextFactory: retention
        );
        return builder.Build();
    }

    private static ServiceCollection Services(
        Func<IServiceProvider, IDbContextFactory<TenantContext>>? sealer = null,
        Func<IServiceProvider, IDbContextFactory<TenantContext>>? retention =
            null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddDbContextFactory<TenantContext>(options =>
            options.UseInMemoryDatabase(
                "tenancy-" + Guid.NewGuid().ToString("N")
            )
        );
        services.AddTasselliSingleTenantDatabase<TenantContext>(
            sealer,
            retention
        );
        return services;
    }

    private static DbContextOptions<T> Options<T>()
        where T : DbContext =>
        new DbContextOptionsBuilder<T>()
            .UseInMemoryDatabase("tenancy-" + Guid.NewGuid().ToString("N"))
            .Options;

    private static async Task<List<T>> ToListAsync<T>(IAsyncEnumerable<T> items)
    {
        var list = new List<T>();
        await foreach (T item in items)
        {
            list.Add(item);
        }
        return list;
    }

    private sealed class TenantContext(DbContextOptions<TenantContext> options)
        : DbContext(options)
    {
        public string? Principal { get; init; }
    }

    private sealed class OtherContext(DbContextOptions<OtherContext> options)
        : DbContext(options);

    private sealed class MarkedFactory(string principal)
        : IDbContextFactory<TenantContext>
    {
        public TenantContext CreateDbContext() =>
            new(Options<TenantContext>()) { Principal = principal };
    }
}
