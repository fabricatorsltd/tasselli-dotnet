using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// What AddTasselliTenantDatabases refuses, and what a host without it keeps.
public sealed class TenantCatalogRegistrationTests
{
    [Theory]
    [InlineData("schema")]
    [InlineData("refresh short")]
    [InlineData("refresh long")]
    [InlineData("staleness short")]
    [InlineData("staleness long")]
    [InlineData("identity short")]
    [InlineData("identity long")]
    [InlineData("scope")]
    public async Task Options_outside_their_range_stop_the_start(string wrong)
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        IHost host = fixture.Build(options =>
        {
            switch (wrong)
            {
                case "schema":
                    options.RequiredSchemaVersion = -1;
                    break;
                case "refresh short":
                    options.RefreshInterval = TimeSpan.FromMilliseconds(999);
                    break;
                case "refresh long":
                    options.RefreshInterval = TimeSpan.FromSeconds(301);
                    options.MaximumStaleness = TimeSpan.FromHours(1);
                    break;
                case "staleness short":
                    options.MaximumStaleness = TimeSpan.FromSeconds(59);
                    break;
                case "staleness long":
                    options.MaximumStaleness = TimeSpan.FromMinutes(61);
                    break;
                case "identity short":
                    options.IdentityInterval = TimeSpan.FromSeconds(9);
                    break;
                case "identity long":
                    options.IdentityInterval = TimeSpan.FromMinutes(61);
                    break;
                default:
                    options.TenantOfScope = null!;
                    break;
            }
        });

        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            host.StartAsync()
        );
    }

    [Fact]
    public async Task The_defaults_are_the_documented_ones()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        IHost host = await fixture.StartAsync();

        Assert.Equal(
            new TenantCatalogSettings(
                0,
                TimeSpan.FromSeconds(30),
                TimeSpan.FromMinutes(5),
                TimeSpan.FromMinutes(5)
            ),
            host.Catalog().Settings
        );
    }

    [Fact]
    public async Task A_host_does_not_start_when_the_catalog_cannot_be_read()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        fixture.Account.Before = (_, _) => throw new IOException("down");
        IHost host = fixture.Build();

        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            host.StartAsync()
        );
    }

    [Fact]
    public async Task A_tenant_that_is_down_does_not_stop_the_start()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        fixture.Tenants.Before = (_, _) => throw new IOException("down");

        await fixture.StartAsync();

        Assert.Equal(0, fixture.Tenants.Opened);
    }

    [Fact]
    public async Task A_missing_mapping_is_named()
    {
        using IHost account = Bare(services =>
            services.AddTasselliTenantDatabases<BareAccountDb, TenantDb>(
                (options, connection) => options.UseSqlite(connection)
            )
        );

        InvalidOperationException error =
            await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
                account.StartAsync()
            );

        Assert.Equal(
            "Call ApplyTasselliTenantCatalog in OnModelCreating of BareAccountDb.",
            error.Message
        );

        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        using IHost tenant = Bare(services =>
        {
            services.AddDbContextFactory<AccountDb>(options =>
                options.UseSqlite(fixture.AccountConnection)
            );
            services.AddSingleton(new LogSink(fixture.Logs));
            services.AddSingleton<Microsoft.Extensions.Logging.ILoggerProvider>(
                provider => provider.GetRequiredService<LogSink>()
            );
            services.Replace(ServiceDescriptor.Singleton(fixture.Protector));
            services.AddTasselliTenantDatabases<AccountDb, BareTenantDb>(
                (options, connection) => options.UseSqlite(connection)
            );
        });
        await tenant.StartAsync();
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            tenant
                .Scope()
                .RunAsync("a", _ => Task.CompletedTask, CancellationToken.None)
        );
        Assert.Contains(fixture.Logs, line =>
            line.Text
            == "BareTenantDb does not map the identity row of a tenant database. Call ApplyTasselliTenantIdentity in OnModelCreating."
        );
        await tenant.StopAsync();
    }

    [Fact]
    public void The_account_and_the_tenants_need_two_types()
    {
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddTasselliTenantDatabases<
                TenantDb,
                TenantDb
            >((_, _) => { })
        );
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddTasselliTenantDatabases<
                BaseDb,
                DerivedDb
            >((_, _) => { })
        );
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddTasselliTenantDatabases<
                DerivedDb,
                BaseDb
            >((_, _) => { })
        );
    }

    [Fact]
    public void A_router_that_is_already_there_is_refused()
    {
        IServiceCollection services =
            new ServiceCollection().AddTasselliSingleTenantDatabase<AccountDb>();

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                services.AddTasselliTenantDatabases<AccountDb, TenantDb>(
                    (_, _) => { }
                )
            );

        Assert.Contains(
            "before the features",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_tenant_context_with_a_connection_of_its_own_stops_the_start(
        bool first
    )
    {
        static void Own(IServiceCollection services) =>
            services.AddDbContextFactory<TenantDb>(options =>
                options.UseSqlite("Data Source=:memory:")
            );
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        IHost host = fixture.Build(
            before: first ? Own : null,
            after: first ? null : Own
        );

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync()
            );

        Assert.Contains(
            "ConfigureDbContext",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task A_scope_or_a_factory_that_replaces_the_catalog_stops_the_start()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        Action<IServiceCollection>[] others =
        [
            services => services.AddSingleton<ITenantScope, TenantScope>(),
            services =>
                services.AddSingleton<
                    IDbContextFactory<TenantDb>,
                    OtherFactory
                >(),
        ];

        foreach (Action<IServiceCollection> other in others)
        {
            IHost host = fixture.Build(after: other);
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    host.StartAsync()
                );
            Assert.Contains(
                "Another registration replaced",
                error.Message,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task A_host_without_a_factory_of_the_account_context_does_not_start()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        IHost host = fixture.Build(after: services =>
            services.RemoveAll<IDbContextFactory<AccountDb>>()
        );

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync()
            );

        Assert.Contains(
            "IDbContextFactory",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task A_host_without_a_protector_does_not_start()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        IHost host = fixture.Build(after: services =>
            services.RemoveAll<ISecretProtector>()
        );

        OptionsValidationException error =
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync()
            );

        Assert.Contains(
            "ISecretProtector",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData(TenantDatabaseAccess.Sealer, "AccountSealerContextFactory")]
    [InlineData(
        TenantDatabaseAccess.Retention,
        "AccountRetentionContextFactory"
    )]
    public async Task A_role_without_an_account_factory_stops_the_start(
        TenantDatabaseAccess access,
        string option
    )
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync();
        IHost host = fixture.Build(after: services =>
            services.RequireTenantDatabaseAccess(access)
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );

        Assert.Contains(option, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_catalog_is_read_again_while_the_host_runs()
    {
        await using CatalogFixture fixture = await CatalogFixture.CreateAsync(
            false,
            "a"
        );
        IHost host = await fixture.StartAsync(options =>
            options.RefreshInterval = TimeSpan.FromSeconds(1)
        );
        await fixture.SetStateAsync("a", TenantState.Suspended);

        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        while (host.Catalog().Last!.Of("a")!.IsActive)
        {
            await Task.Delay(20, limit.Token);
        }

        await Assert.ThrowsAsync<TenantSuspendedException>(() =>
            host.OwnerInAsync("a")
        );

        // A catalog that hangs does not hold the shutdown: neither its own limit
        // nor the one of the host ends the wait before the guard.
        host.Catalog().ReadLimit = TimeSpan.FromHours(1);
        host
            .Services.GetRequiredService<IOptions<HostOptions>>()
            .Value.ShutdownTimeout = TimeSpan.FromHours(1);
        var reading = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var hold = new TaskCompletionSource();
        fixture.Account.Before = (_, _) =>
        {
            reading.TrySetResult();
            return hold.Task;
        };
        await reading.Task.WaitAsync(limit.Token);
        await host.StopAsync().WaitAsync(limit.Token);
        hold.SetResult();
    }

    [Fact]
    public void A_host_that_registers_nothing_sees_no_change()
    {
        IServiceCollection services = new ServiceCollection()
            .AddLogging()
            .AddDbContextFactory<TenantDb>(options =>
                options.UseSqlite("Data Source=:memory:")
            )
            .AddTasselliSingleTenantDatabase<TenantDb>();
        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Null(provider.GetService<ITenantScope>());
        Assert.IsType<SingleTenantDatabaseRouter<TenantDb>>(
            provider.GetRequiredService<ITenantDatabaseRouter>()
        );
        Assert.DoesNotContain(services, item =>
            item.ServiceType.Assembly == typeof(TenantCatalog).Assembly
            || item.ImplementationType?.Assembly
                == typeof(TenantCatalog).Assembly
        );
        using TenantDb context = provider
            .GetRequiredService<IDbContextFactory<TenantDb>>()
            .CreateDbContext();
        Assert.NotNull(context);
        // Nothing maps the catalog by itself.
        using var bare = new BareTenantDb(
            new DbContextOptionsBuilder<BareTenantDb>()
                .UseSqlite("Data Source=:memory:")
                .Options
        );
        Assert.Equal(
            typeof(Note),
            Assert.Single(bare.Model.GetEntityTypes()).ClrType
        );
    }

    private static IHost Bare(Action<IServiceCollection> configure)
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddLogging();
        builder.Services.AddSingleton<ISecretProtector>(
            new Tasselli.Security.DataProtection.DataProtectionSecretProtector(
                new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider()
            )
        );
        builder.Services.AddDbContextFactory<BareAccountDb>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        configure(builder.Services);
        return builder.Build();
    }

    private class BaseDb(DbContextOptions options) : DbContext(options);

    private sealed class DerivedDb(DbContextOptions options) : BaseDb(options);

    private sealed class OtherFactory : IDbContextFactory<TenantDb>
    {
        public TenantDb CreateDbContext() => throw new NotSupportedException();
    }
}
