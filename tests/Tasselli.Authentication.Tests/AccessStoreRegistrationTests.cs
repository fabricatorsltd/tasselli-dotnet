using System.Collections.Concurrent;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;
using AuditRow = (
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditRecord Event,
    Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditAccessRecord Detail
);

namespace Tasselli.Integrations.Tests;

// Startup checks of AddTasselliAccessStore: they read the models and the
// snapshot only, so the connection strings name files that are never opened.
public sealed class AccessStoreRegistrationTests
{
    [Fact]
    public async Task AContextWithEveryMappingStartsAndResolvesTheServices()
    {
        await using ServiceProvider provider = Services<FullContext>()
            .BuildServiceProvider();

        Check<FullContext>(provider);
        Assert.IsType<EfAccessPolicyStore<FullContext>>(
            provider.GetRequiredService<IAccessPolicyStore>()
        );
        Assert.IsType<EfAccessTenantSnapshots<FullContext>>(
            provider.GetRequiredService<IAccessTenantSnapshots>()
        );
        // One store behind both interfaces.
        Assert.Same(
            provider.GetRequiredService<IAccessPolicyStore>(),
            provider.GetRequiredService<EfAccessPolicyStore<FullContext>>()
        );
    }

    [Fact]
    public async Task AContextWithoutTheAccessAuditDetailFailsAtStart()
    {
        await using ServiceProvider provider = Services<NoDetailContext>()
            .BuildServiceProvider();

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                Check<NoDetailContext>(provider)
            );
        Assert.Contains(
            "AuthenticationAuditAccessConfiguration",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheStoreRegistersTheRememberedFactorStoreAndItsPurge()
    {
        await using ServiceProvider provider = Services<FullContext>()
            .BuildServiceProvider();

        Check<FullContext>(provider);
        EfRememberedFactorStore<FullContext> store = Assert.IsType<
            EfRememberedFactorStore<FullContext>
        >(provider.GetRequiredService<IRememberedFactorStore>());
        Assert.Same(
            store,
            provider.GetRequiredService<IRememberedFactorPurge>()
        );
        Assert.Same(
            store,
            provider.GetRequiredService<IRememberedFactorStore>()
        );
    }

    [Fact]
    public async Task WithRememberedFactorAContextWithoutTheTableOrTheAccountsFailsAtStart()
    {
        await using ServiceProvider noTable = Services<NoRememberedContext>(
                relaxation: true
            )
            .BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                Check<NoRememberedContext>(noTable)
            );
        Assert.Contains(
            "RememberedFactorConfiguration",
            error.Message,
            StringComparison.Ordinal
        );

        await using ServiceProvider noAccounts = Services<NoAccountsContext>(
                relaxation: true
            )
            .BuildServiceProvider();
        error = Assert.Throws<OptionsValidationException>(() =>
            Check<NoAccountsContext>(noAccounts)
        );
        Assert.Contains(
            "AuthenticationAccountConfiguration",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task WithRememberedFactorTheSessionStoreContextMustMapTheTable()
    {
        ServiceCollection split = Services<FullContext>(relaxation: true);
        split.AddDbContextFactory<NoRememberedContext>(options =>
            options.UseSqlite("Data Source=unused-split.db")
        );
        split.AddStrongAuthenticationStore<NoRememberedContext>();
        await using ServiceProvider apart = split.BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                Check<FullContext>(apart)
            );
        Assert.Contains(
            "context of the session store",
            error.Message,
            StringComparison.Ordinal
        );

        ServiceCollection shared = Services<FullContext>(relaxation: true);
        shared.AddStrongAuthenticationStore<FullContext>();
        await using ServiceProvider together = shared.BuildServiceProvider();
        Check<FullContext>(together);

        // Without RememberedFactor the session store needs no table.
        ServiceCollection off = Services<FullContext>();
        off.AddDbContextFactory<NoRememberedContext>(options =>
            options.UseSqlite("Data Source=unused-split.db")
        );
        off.AddStrongAuthenticationStore<NoRememberedContext>();
        await using ServiceProvider without = off.BuildServiceProvider();
        Check<FullContext>(without);
    }

    [Fact]
    public async Task WithRememberedFactorTheSessionStoreContextMustReachTheSameTable()
    {
        // Another schema, on the same database: revoke-all would miss the
        // grants the login reads.
        ServiceCollection schema = Services<FullContext>(relaxation: true);
        schema.AddDbContextFactory<OtherSchemaContext>(options =>
            options.UseSqlite("Data Source=unused-FullContext.db")
        );
        schema.AddStrongAuthenticationStore<OtherSchemaContext>();
        await using ServiceProvider otherSchema = schema.BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                Check<FullContext>(otherSchema)
            );
        Assert.Contains(
            "another table name or schema",
            Assert.Single(error.Failures),
            StringComparison.Ordinal
        );

        // The same mappings on another database.
        ServiceCollection database = Services<FullContext>(relaxation: true);
        database.AddDbContextFactory<TwinContext>(options =>
            options.UseSqlite("Data Source=unused-other.db")
        );
        database.AddStrongAuthenticationStore<TwinContext>();
        await using ServiceProvider otherDatabase =
            database.BuildServiceProvider();
        error = Assert.Throws<OptionsValidationException>(() =>
            Check<FullContext>(otherDatabase)
        );
        Assert.Contains(
            "different data sources or databases",
            Assert.Single(error.Failures),
            StringComparison.Ordinal
        );

        // The same mappings on the same database start.
        ServiceCollection twin = Services<FullContext>(relaxation: true);
        twin.AddDbContextFactory<TwinContext>(options =>
            options.UseSqlite("Data Source=unused-FullContext.db")
        );
        twin.AddStrongAuthenticationStore<TwinContext>();
        await using ServiceProvider together = twin.BuildServiceProvider();
        Check<FullContext>(together);

        // Without RememberedFactor neither is checked.
        ServiceCollection off = Services<FullContext>();
        off.AddDbContextFactory<OtherSchemaContext>(options =>
            options.UseSqlite("Data Source=unused-other.db")
        );
        off.AddStrongAuthenticationStore<OtherSchemaContext>();
        await using ServiceProvider without = off.BuildServiceProvider();
        Check<FullContext>(without);
    }

    [Fact]
    public async Task WithRememberedFactorTheSessionStoreContextMustMapTheAccessAuditDetail()
    {
        // Revoking every session writes the revocation row of the grants
        // through the session store's own context.
        ServiceCollection split = Services<FullContext>(relaxation: true);
        split.AddDbContextFactory<SessionsWithoutDetailContext>(options =>
            options.UseSqlite("Data Source=unused-FullContext.db")
        );
        split.AddStrongAuthenticationStore<SessionsWithoutDetailContext>();
        await using ServiceProvider apart = split.BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                Check<FullContext>(apart)
            );
        Assert.Contains(
            "AuthenticationAuditAccessConfiguration to the context of the session store",
            Assert.Single(error.Failures),
            StringComparison.Ordinal
        );

        ServiceCollection off = Services<FullContext>();
        off.AddDbContextFactory<SessionsWithoutDetailContext>(options =>
            options.UseSqlite("Data Source=unused-FullContext.db")
        );
        off.AddStrongAuthenticationStore<SessionsWithoutDetailContext>();
        await using ServiceProvider without = off.BuildServiceProvider();
        Check<FullContext>(without);
    }

    [Fact]
    public async Task WithoutRememberedFactorAContextNeedsNeitherTheTableNorTheAccounts()
    {
        await using ServiceProvider noTable = Services<NoRememberedContext>()
            .BuildServiceProvider();
        Check<NoRememberedContext>(noTable);

        await using ServiceProvider noAccounts = Services<NoAccountsContext>()
            .BuildServiceProvider();
        Check<NoAccountsContext>(noAccounts);

        // The purge of the hosted work is a no-op without the table.
        Assert.Equal(
            0,
            await noTable
                .GetRequiredService<IRememberedFactorPurge>()
                .PurgeAsync(Now, default)
        );
    }

    [Fact]
    public async Task WithRememberedFactorAFullContextStarts()
    {
        await using ServiceProvider provider = Services<FullContext>(
                relaxation: true
            )
            .BuildServiceProvider();
        Check<FullContext>(provider);
    }

    [Fact]
    public async Task AContextWithoutTheZoneAndRuleTablesFailsAtStart()
    {
        await using ServiceProvider provider = Services<NoZonesContext>()
            .BuildServiceProvider();

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                Check<NoZonesContext>(provider)
            );
        Assert.Contains(
            "NetworkZoneConfiguration",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task WithTheChainOnTheIdentityContextMustMapTheAccessDetail()
    {
        ServiceCollection missing = Services<ChainedContext>();
        missing.AddDbContextFactory<IdentityWithoutDetailContext>(options =>
            options.UseSqlite("Data Source=unused-identity.db")
        );
        missing.AddTasselliAccessChain<IdentityWithoutDetailContext>();
        await using (ServiceProvider provider = missing.BuildServiceProvider())
        {
            OptionsValidationException error =
                Assert.Throws<OptionsValidationException>(() =>
                    Check<ChainedContext>(provider)
                );
            Assert.Contains(
                "access chain",
                error.Message,
                StringComparison.Ordinal
            );
        }

        ServiceCollection mapped = Services<ChainedContext>();
        mapped.AddTasselliAccessChain<ChainedContext>();
        await using (ServiceProvider provider = mapped.BuildServiceProvider())
        {
            Check<ChainedContext>(provider);
        }
    }

    [Fact]
    public async Task WithTheChainOnTheStoreContextMustMapTheChain()
    {
        ServiceCollection services = Services<FullContext>();
        services.AddDbContextFactory<ChainedContext>(options =>
            options.UseSqlite("Data Source=unused-chain.db")
        );
        services.AddTasselliAccessChain<ChainedContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            Check<FullContext>(provider)
        );
    }

    [Fact]
    public async Task ASnapshotWithoutARuntimeBlockSourceFailsAtStart()
    {
        await using ServiceProvider provider = Services<FullContext>(
                runtimeSource: false
            )
            .BuildServiceProvider();

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                Check<FullContext>(provider)
            );
        Assert.Contains(
            "runtimeSourceSince",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ANeverRegisteredSnapshotFailsAtStart()
    {
        await using ServiceProvider provider = Services<FullContext>(
                snapshot: false
            )
            .BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            Check<FullContext>(provider)
        );
    }

    // The runtime block refresh runs with AddTasselliAccess, not here.
    [Fact]
    public async Task CapturingAddressesNeedsTheSourcesTableOnTheStoreContext()
    {
        ServiceCollection services = Services<FullContext>();
        services.AddTasselliAccessContext(options =>
            options.CaptureIpAddress = true
        );
        await using ServiceProvider provider = services.BuildServiceProvider();

        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                Check<FullContext>(provider)
            );

        Assert.Contains(
            "AuthenticationAuditAccessSourceConfiguration",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task CapturingAddressesWithTheSourcesTableMappedStartsAndTheHostedPortIsTheStore()
    {
        ServiceCollection services = Services<SourcesContext>();
        services.AddTasselliAccessContext(options =>
            options.CaptureIpAddress = true
        );
        await using ServiceProvider provider = services.BuildServiceProvider();

        Check<SourcesContext>(provider);

        Assert.Same(
            provider.GetRequiredService<EfAccessPolicyStore<SourcesContext>>(),
            provider.GetRequiredService<IAccessHostedStore>()
        );
        Assert.True(
            provider
                .GetRequiredService<EfAccessPolicyStore<SourcesContext>>()
                .CapturesSources
        );
    }

    [Fact]
    public async Task WithoutAddressCaptureTheSourcesTableIsOptional()
    {
        ServiceCollection services = Services<FullContext>();
        services.AddTasselliAccessContext(options =>
            options.CaptureUserAgent = true
        );
        await using ServiceProvider provider = services.BuildServiceProvider();

        Check<FullContext>(provider);

        Assert.False(
            provider
                .GetRequiredService<EfAccessPolicyStore<FullContext>>()
                .CapturesSources
        );
        // Nothing to prune either: the table is not there.
        Assert.Equal(
            0,
            await provider
                .GetRequiredService<EfAccessPolicyStore<FullContext>>()
                .PruneSourcesAsync(Now, 10, default)
        );
    }

    [Fact]
    public async Task TheStoreAloneRegistersNoHostedService()
    {
        await using ServiceProvider provider = Services<FullContext>()
            .BuildServiceProvider();

        Assert.Empty(provider.GetServices<IHostedService>());
    }

    [Fact]
    public async Task ARunningHostLoadsTheBlocksIntoTheSnapshotItAlreadyHas()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        await f.Store()
            .PutBlockAsync(
                new SourceBlock(
                    "scanner",
                    ["203.0.113.7"],
                    "x",
                    f.Clock.Now.AddDays(1)
                ),
                f.ByStaff,
                default
            );
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<AccessStoreContext>>(f);
        services.AddSingleton<IAuthenticationStateProtector>(f.Protector);
        services.AddSingleton<TimeProvider>(f.Clock);
        services.Configure<InteractiveSessionOptions>(options =>
        {
            options.Authority = "authority";
            options.ApplicationId = "app";
        });
        // Each registration twice, in both orders.
        services.AddTasselliAccess(AccessGateHost.Socket());
        services.AddTasselliAccessStore<AccessStoreContext>();
        services.AddTasselliAccess(AccessGateHost.Socket());
        services.AddTasselliAccessStore<AccessStoreContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();

        IHostedService[] hosted = [.. provider.GetServices<IHostedService>()];
        Assert.Equal(2, hosted.Length);
        IHostedService service = Assert.Single(hosted, candidate =>
            candidate.GetType().Name == "AccessBlockRefreshService"
        );
        IHostedService work = Assert.Single(hosted, candidate =>
            candidate.GetType().Name == "AccessHostedService"
        );
        AccessPolicySnapshot snapshot =
            provider.GetRequiredService<AccessPolicySnapshot>();
        Assert.True(snapshot.HasRuntimeSource);
        Assert.Equal(0, snapshot.Blocks.RuntimeCount);
        await service.StartAsync(default);

        // The one snapshot AddTasselliAccess owns.
        Assert.Same(
            snapshot,
            provider.GetRequiredService<AccessPolicySnapshot>()
        );
        Assert.Equal(
            AccessBlockStatus.Blocked,
            snapshot
                .Blocks.Match(
                    System.Net.IPAddress.Parse("203.0.113.7"),
                    f.Clock.Now
                )
                .Status
        );
        await service.StopAsync(default);

        // The hosted work of the same host, over the real store: the standing
        // snapshot at start and, at stop, the hour of a refusal counted since.
        await work.StartAsync(default);
        provider
            .GetRequiredService<AccessRefusals>()
            .Refuse(
                new AccessDecision(
                    AccessOutcome.Deny,
                    null,
                    "b:scanner",
                    AccessReason.Block,
                    null
                ),
                null
            );
        await work.StopAsync(default);
        Assert.Single(
            await f.EventsAsync("Authentication.StandingBlocksSnapshot")
        );
        AuditRow row = Assert.Single(
            await f.EventsAsync("Authentication.AccessEvaluated")
        );
        Assert.Equal("refused-hour", row.Detail.Kind);
        Assert.Equal("scanner", row.Detail.BlockId);
    }

    [Fact]
    public async Task TheStoreAndTheSnapshotsUseTheRegisteredClockAndLogger()
    {
        await using var f = new AccessStoreFixture(false);
        await f.InitializeAsync();
        var clock = new ManualClock
        {
            Now = new DateTimeOffset(2031, 5, 6, 7, 8, 9, TimeSpan.Zero),
        };
        var categories = new ConcurrentQueue<string>();
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<AccessStoreContext>>(f);
        services.AddSingleton<IAuthenticationStateProtector>(f.Protector);
        services.AddSingleton<TimeProvider>(clock);
        services.AddLogging();
        using var sink = new Categories(categories);
        services.AddSingleton<ILoggerProvider>(sink);
        services.Configure<InteractiveSessionOptions>(options =>
        {
            options.Authority = "authority";
            options.ApplicationId = "app";
        });
        services.AddSingleton(
            AccessPolicySnapshot.Create([], [], [], null, Options(), Now)
        );
        services.AddTasselliAccessStore<AccessStoreContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();

        await provider
            .GetRequiredService<IAccessPolicyStore>()
            .PutZoneAsync(
                AccessStoreFixture.Tenant,
                TenantZone("office", "203.0.113.0/24"),
                f.ByStaff,
                default
            );
        Assert.Equal(
            clock.Now.UtcTicks,
            Assert.Single(await f.ZoneRowsAsync()).UpdatedUtcTicks
        );

        // The snapshot is reloaded once 30 seconds pass on that clock.
        IAccessTenantSnapshots snapshots =
            provider.GetRequiredService<IAccessTenantSnapshots>();
        Assert.NotNull(
            await snapshots.GetAsync(AccessStoreFixture.Tenant, default)
        );
        int reads = f.Creates;
        clock.Now = clock.Now.AddSeconds(31);
        Assert.NotNull(
            await snapshots.GetAsync(AccessStoreFixture.Tenant, default)
        );
        Assert.Equal(reads + 1, f.Creates);

        // A failed read is logged under the access category.
        f.Down = true;
        clock.Now = clock.Now.AddSeconds(31);
        Assert.Null(
            await snapshots.GetAsync(AccessStoreFixture.Tenant, default)
        );
        Assert.Contains("Tasselli.Authentication.Access", categories);
    }

    private static void Check<TContext>(IServiceProvider provider)
        where TContext : DbContext =>
        _ = provider
            .GetRequiredService<IOptions<AccessStoreCheck<TContext>>>()
            .Value;

    private static ServiceCollection Services<TContext>(
        bool snapshot = true,
        bool runtimeSource = true,
        bool relaxation = false
    )
        where TContext : DbContext
    {
        var services = new ServiceCollection();
        services.AddDbContextFactory<TContext>(options =>
            options.UseSqlite(
                "Data Source=unused-" + typeof(TContext).Name + ".db"
            )
        );
        services.AddSingleton<IAuthenticationStateProtector>(
            new DataProtectionAuthenticationStateProtector(
                new EphemeralDataProtectionProvider()
            )
        );
        services.Configure<InteractiveSessionOptions>(options =>
        {
            options.Authority = "authority";
            options.ApplicationId = "app";
        });
        if (snapshot)
        {
            services.AddSingleton(
                AccessPolicySnapshot.Create(
                    relaxation ? [Zone("office", "203.0.113.0/24")] : [],
                    [],
                    [],
                    null,
                    Options(),
                    runtimeSource ? Now : null,
                    relaxation ? ["office"] : default
                )
            );
        }
        services.AddTasselliAccessStore<TContext>();
        return services;
    }

    // Records the category of every error, as a log sink filtering by
    // category would see it.
    private sealed class Categories(ConcurrentQueue<string> categories)
        : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) =>
            new Sink(categoryName, categories);

        public void Dispose() { }

        private sealed class Sink(
            string category,
            ConcurrentQueue<string> categories
        ) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state)
                where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter
            )
            {
                if (logLevel >= LogLevel.Error)
                {
                    categories.Enqueue(category);
                }
            }
        }
    }

    private sealed class FullContext(DbContextOptions<FullContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
            modelBuilder.ApplyConfiguration(new AccessRuleConfiguration());
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new RememberedFactorConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration()
            );
        }
    }

    private sealed class OtherSchemaContext(
        DbContextOptions<OtherSchemaContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new RememberedFactorConfiguration("security")
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration()
            );
        }
    }

    private sealed class TwinContext(DbContextOptions<TwinContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new RememberedFactorConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration()
            );
        }
    }

    private sealed class SessionsWithoutDetailContext(
        DbContextOptions<SessionsWithoutDetailContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new RememberedFactorConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
        }
    }

    private sealed class NoRememberedContext(
        DbContextOptions<NoRememberedContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
            modelBuilder.ApplyConfiguration(new AccessRuleConfiguration());
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration()
            );
        }
    }

    private sealed class NoAccountsContext(
        DbContextOptions<NoAccountsContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
            modelBuilder.ApplyConfiguration(new AccessRuleConfiguration());
            modelBuilder.ApplyConfiguration(
                new RememberedFactorConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration()
            );
        }
    }

    private sealed class SourcesContext(
        DbContextOptions<SourcesContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
            modelBuilder.ApplyConfiguration(new AccessRuleConfiguration());
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new RememberedFactorConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessSourceConfiguration()
            );
        }
    }

    private sealed class NoDetailContext(
        DbContextOptions<NoDetailContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
            modelBuilder.ApplyConfiguration(new AccessRuleConfiguration());
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
        }
    }

    private sealed class NoZonesContext(
        DbContextOptions<NoZonesContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration()
            );
        }
    }

    private sealed class ChainedContext(
        DbContextOptions<ChainedContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(new NetworkZoneConfiguration());
            modelBuilder.ApplyConfiguration(new AccessRuleConfiguration());
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccountConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new RememberedFactorConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditAccessConfiguration()
            );
            modelBuilder.ApplyTasselliAccessChainTables();
        }
    }

    private sealed class IdentityWithoutDetailContext(
        DbContextOptions<IdentityWithoutDetailContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAuditConfiguration()
            );
            modelBuilder.ApplyTasselliAccessChainTables();
        }
    }
}
