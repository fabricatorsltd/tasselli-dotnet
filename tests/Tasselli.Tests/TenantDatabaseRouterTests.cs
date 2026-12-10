using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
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
        var single = (ISingleTenantDatabaseRouter)
            bare.GetRequiredService<ITenantDatabaseRouter>();
        Assert.True(single.HasPrincipal(TenantDatabaseAccess.Application));
        Assert.False(single.HasPrincipal(TenantDatabaseAccess.Sealer));
        Assert.False(single.HasPrincipal(TenantDatabaseAccess.Retention));
        Assert.False(single.HasPrincipal((TenantDatabaseAccess)99));

        using ServiceProvider full = Services(
                _ => new MarkedFactory("sealer"),
                _ => new MarkedFactory("retention")
            )
            .BuildServiceProvider();
        single = (ISingleTenantDatabaseRouter)
            full.GetRequiredService<ITenantDatabaseRouter>();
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
                    new NullListedRouter(),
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

    [Fact]
    public void Principal_factories_after_another_router_are_refused()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ITenantDatabaseRouter>(new ListedRouter([0], 0));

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
                new ListedRouter(indexes, account)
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
                new ListedRouter([0, 1], 0, lookupMisses: 1)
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
        var router = new ListedRouter([0, 1, 7], 0);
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

    private sealed class ListedRouter(
        short[] indexes,
        short account,
        short? lookupMisses = null
    ) : ITenantDatabaseRouter
    {
        public int Listings { get; private set; }

        public TenantDatabase AccountDatabase => new(account);

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<TenantDatabase?>(null);

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                indexes.Contains(index) && index != lookupMisses
                    ? new TenantDatabase(index)
                    : null
            );

        public async IAsyncEnumerable<TenantDatabase> AllAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken
        )
        {
            Listings++;
            foreach (short index in indexes)
            {
                await Task.Yield();
                yield return new TenantDatabase(index);
            }
        }

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<short?>(null);

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class NullListedRouter : ITenantDatabaseRouter
    {
        public TenantDatabase AccountDatabase => new(0);

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<TenantDatabase?>(null);

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<TenantDatabase?>(new(index));

        public async IAsyncEnumerable<TenantDatabase> AllAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken
        )
        {
            await Task.Yield();
            yield return null!;
        }

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<short?>(null);

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
