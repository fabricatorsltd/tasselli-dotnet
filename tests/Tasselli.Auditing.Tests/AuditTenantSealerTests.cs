using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Secrets;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// One collection: both classes write to index 1 and one counts its measurements.
[Collection("Audit tenant sealer")]
public sealed class AuditTenantSealerTests
{
    private static readonly AuditActor Worker = new(
        "worker-1",
        AuditActorKind.Service
    );

    [Theory]
    [InlineData("Records:s1.c-acme", "Own")]
    [InlineData("Records:s1.", "Foreign")]
    [InlineData("Records:s1.other", "Foreign")]
    [InlineData("Records:s2.c-acme", "Foreign")]
    [InlineData("Records:s01.c-acme", "Foreign")]
    [InlineData("Records:s99999.c-acme", "Foreign")]
    [InlineData("Access:s1.c-acme", "Foreign")]
    [InlineData("Records:S1.c-acme", "Foreign")]
    [InlineData("Records:default", "Legacy")]
    [InlineData("Records:sales", "Legacy")]
    [InlineData("Records:s1", "Legacy")]
    [InlineData("Records:s1x.c-acme", "Legacy")]
    public void TheDatabasePrefixPlacesAChain(string chainId, string place) =>
        Assert.Equal(
            Enum.Parse<ChainPlace>(place),
            AuditChainClosing.Classify(chainId, 1)
        );

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ThreeTenantDatabasesAndAnAccountDatabaseOfAnotherTypeAreSealed(
        bool catalog
    ) => ThreeTenantsAndAnAccountAsync(false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresThreeTenantDatabasesAndAnAccountDatabaseOfAnotherTypeAreSealed() =>
        ThreeTenantsAndAnAccountAsync(postgres: true);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresThreeTenantDatabasesOfTheCatalogAreSealed() =>
        ThreeTenantsAndAnAccountAsync(postgres: true, catalog: true);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresTwoDriversNeverSealAChainTwice()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: true,
            3
        );
        using AuditTenantSealer first = tenants.Sealer();
        using AuditTenantSealer second = tenants.Sealer();
        string[] companies = ["c-acme", "c-zeta"];
        var written = new ConcurrentDictionary<string, int>();

        // Writers keep adding while both drivers seal every database.
        TenantDatabase[] tenantDatabases =
        [
            .. tenants.Databases.Where(database => database.Index > 0),
        ];
        var writers = Task.WhenAll(
            tenantDatabases.Select(database =>
                Task.Run(async () =>
                {
                    for (int round = 0; round < 15; round++)
                    {
                        foreach (string company in companies)
                        {
                            string partition = $"s{database.Index}.{company}";
                            await tenants.WriteAsync(database.Index, partition);
                            written.AddOrUpdate(
                                "Records:" + partition,
                                1,
                                (_, count) => count + 1
                            );
                        }
                    }
                })
            )
        );
        long sealedEntries = 0;
        async Task DriveAsync(AuditTenantSealer sealer)
        {
            while (!writers.IsCompleted)
            {
                foreach (TenantDatabase database in tenants.Databases)
                {
                    Interlocked.Add(
                        ref sealedEntries,
                        await sealer.SealDatabaseAsync(database)
                    );
                }
            }
            foreach (TenantDatabase database in tenants.Databases)
            {
                Interlocked.Add(
                    ref sealedEntries,
                    await sealer.SealDatabaseAsync(database)
                );
            }
        }
        await Task.WhenAll(DriveAsync(first), DriveAsync(second), writers);
        foreach (TenantDatabase database in tenants.Databases)
        {
            Interlocked.Add(
                ref sealedEntries,
                await first.SealDatabaseAsync(database)
            );
        }

        Assert.Equal(90, written.Values.Sum());
        Assert.Equal(90, sealedEntries);
        foreach (TenantDatabase database in tenantDatabases)
        {
            AuditFixture fixture = tenants.Tenant(database.Index);
            await using AuditTestContext context = fixture.CreateDbContext();
            List<AuditSealRecord> seals = await context
                .Set<AuditSealRecord>()
                .ToListAsync();
            Assert.Equal(
                seals.Count,
                seals.Select(seal => seal.EntryId).Distinct().Count()
            );
            Assert.Empty(await context.Set<AuditPendingRecord>().ToListAsync());
            foreach (string company in companies)
            {
                string chain = $"Records:s{database.Index}.{company}";
                List<long> sequences =
                [
                    .. seals
                        .Where(seal => seal.ChainId == chain)
                        .Select(seal => seal.Sequence)
                        .Order(),
                ];
                Assert.Equal(written[chain], sequences.Count);
                Assert.Equal(
                    Enumerable
                        .Range(1, sequences.Count)
                        .Select(item => (long)item),
                    sequences
                );
                AuditFixture.Consistent(
                    await tenants.VerifyAsync(fixture, chain)
                );
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task LegacyDefaultChainsAreSealedClosedAnchoredAndVerifiable(
        bool catalog
    ) => LegacyChainsAsync(false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresLegacyDefaultChainsAreSealedClosedAnchoredAndVerifiable() =>
        LegacyChainsAsync(postgres: true);

    [Fact]
    public async Task AForeignChainIsCountedNotSealedAndIsNoWork()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        await tenants.WriteAsync(1, "s2.c-acme");
        await tenants.WriteAsync(1, "s1.c-acme");
        var counted = new ConcurrentQueue<short>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (instrument.Name == "tasselli.audit.foreign_chains")
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, state) =>
            {
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    // Tests run in parallel: count only this test's index.
                    if (
                        tag.Key == "tasselli.database"
                        && tag.Value is short index
                        && tenants.Owns(index)
                    )
                    {
                        counted.Enqueue(index);
                    }
                }
            }
        );
        listener.Start();

        TenantDatabase database = tenants.Databases[0];
        Assert.Equal(1, await sealer.SealDatabaseAsync(database));
        // The foreign chain is excluded until the next scan: no work, no
        // second count.
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));

        Assert.Single(counted);
        await using AuditTestContext context = tenants
            .Tenant(1)
            .CreateDbContext();
        Assert.False(
            await context
                .Set<AuditSealRecord>()
                .AnyAsync(seal => seal.ChainId == "Records:s2.c-acme")
        );
        Assert.True(
            await context
                .Set<AuditPendingRecord>()
                .AnyAsync(row => row.ChainId == "Records:s2.c-acme")
        );
    }

    [Fact]
    public async Task ADatabaseWithoutAuditTablesIsSkipped()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1,
            plainAccount: true
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        Assert.Equal(0, await sealer.SealDatabaseAsync(tenants.Databases[^1]));
        Assert.Equal(0, await sealer.SealDatabaseAsync(tenants.Databases[^1]));
        await sealer.MaintainDatabaseAsync(tenants.Databases[^1]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheHostedDriverSealsEveryDatabaseAndTheRegisteredTargets(
        bool catalog
    )
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            2,
            catalog: catalog
        );
        await using var identity = new AuditFixture();
        await identity.InitializeAsync();
        await identity.AddBatchesAsync("a", "b");
        await tenants.WriteAsync(1, "s1.c-acme");
        await tenants.WriteAsync(2, "s2.c-acme");
        await tenants.WriteAccountAsync("s0.c-account");

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(tenants.Clock);
        services.AddSingleton<ITenantDatabaseRouter>(tenants.Router);
        services.AddSingleton(
            new AuditSealingTarget(
                new EfRecordsChainSource<AuditTestContext>(identity)
            )
        );
        services.AddSingleton<ISecretProtector>(AuditFixture.Protector);
        services.AddSingleton<
            IAuditPartitionResolver,
            TenantPartitionResolver
        >();
        services.AddDbContextFactory<AuditTestContext>(options =>
            options.UseSqlite(
                "Data Source=" + tenants.Tenant(1).Path + ";Pooling=False"
            )
        );
        services.AddTasselliAuditTrail<AuditTestContext>();
        services.AddTasselliAuditTenantSealer<AuditTestContext>(options =>
        {
            options.PrefixedPartitionsOnly = true;
            options.Signing = new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            };
        });
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );
        Assert.NotNull(
            provider
                .GetRequiredService<IOptions<AuditTenantSealerOptions>>()
                .Value
        );
        // The work hint rides on the contexts of TContext.
        await using (
            AuditTestContext context = await provider
                .GetRequiredService<IDbContextFactory<AuditTestContext>>()
                .CreateDbContextAsync()
        )
        {
            Assert.Contains(
                context
                    .GetService<IDbContextOptions>()
                    .Extensions.OfType<CoreOptionsExtension>()
                    .Single()
                    .Interceptors!,
                item => item is AuditWorkHintForwarder
            );
        }
        AuditTenantSealer hosted = Assert.Single(
            provider.GetServices<IHostedService>().OfType<AuditTenantSealer>()
        );
        await hosted.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(30)
            );
            while (
                await tenants.SealedAsync(1) < 1
                || await tenants.SealedAsync(2) < 1
                || await tenants.SealedAccountAsync() < 1
                || await SealedAsync(identity) < 2
            )
            {
                await Task.Delay(50, timeout.Token);
            }
        }
        finally
        {
            await hosted.StopAsync(default);
        }

        // A save through the registered context factory commits entries
        // and the work hint asks the router for the context's database.
        int asked = tenants.IndexQueries;
        using (provider.GetRequiredService<IAuditScope>().RunAs(Worker))
        {
            await using AuditTestContext context = await provider
                .GetRequiredService<IDbContextFactory<AuditTestContext>>()
                .CreateDbContextAsync();
            context.Add(new AuditBatch { Tenant = "s1.c-acme", Name = "hint" });
            await context.SaveChangesAsync();
        }
        Assert.True(tenants.IndexQueries > asked);
    }

    // The documented recipe: records in the tenant databases, the access chain
    // of a company in the identity database, one sealer for both.
    [Fact]
    public async Task AnAccessChainIsSealedAndVerifiedUnderTheTenantSealer()
    {
        const string chainId = "Access:s1.c-acme";
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        await using var identity = AccessChainFixture.WithContext(
            resolver: new CompanyPartitionResolver()
        );
        await identity.InitializeAsync();
        await identity.LoginAsync();
        await identity.FailAsync();
        List<AuthenticationAuditRecord> audits = await identity.AuditsAsync();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(identity.Clock);
        services.AddSingleton<ITenantDatabaseRouter>(tenants.Router);
        services.AddSingleton<ISecretProtector>(AuditFixture.Protector);
        services.AddSingleton(identity.StateProtector);
        services.AddSingleton<IDbContextFactory<AccessChainContext>>(identity);
        services.AddDbContextFactory<AuditTestContext>(options =>
            options.UseSqlite(
                "Data Source=" + tenants.Tenant(1).Path + ";Pooling=False"
            )
        );
        services.AddTasselliAuditTrail<AuditTestContext>();
        services.AddTasselliAuditTenantSealer<AuditTestContext>(options =>
        {
            options.PrefixedPartitionsOnly = true;
            options.CheckpointEvery = 1;
            options.Signing.Keys = [new("k1", AuditFixture.Pem())];
        });
        int sealerContexts = 0;
        services.AddTasselliAccessChain<AccessChainContext>(
            sealerContextFactory: _ => new CountingFactory(identity, () =>
                sealerContexts++
            )
        );
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );
        // The checks that run when the host starts.
        provider.GetRequiredService<IStartupValidator>().Validate();
        AuditTenantSealer sealer = Assert.Single(
            provider.GetServices<IHostedService>().OfType<AuditTenantSealer>()
        );

        Assert.True(audits.Count >= 2);
        Assert.Equal(audits.Count, await identity.PendingCountAsync());
        Assert.Equal(audits.Count, await sealer.SealTargetsAsync());
        Assert.Equal(0, await identity.PendingCountAsync());
        Assert.True(sealerContexts > 0);

        IAuditChainSource source = Assert.Single(
            provider.GetServices<IAuditChainSource>(),
            item => item.Stream == AuditStream.Access
        );
        Task<AuditVerificationReport> VerifyAsync() =>
            new AuditChainVerifier([]).VerifySourceAsync(
                source,
                chainId,
                provider.GetRequiredService<IAuditCheckpointSigner>().PublicKeys
            );
        AuditVerificationReport intact = await VerifyAsync();
        Assert.True(intact.IsValid);
        Assert.Empty(intact.Issues);
        Assert.Equal(audits.Count, intact.EntriesChecked);
        Assert.True(intact.CheckpointsVerified >= 1);

        Guid changed = audits[0].Id;
        await using (AccessChainContext context = identity.CreateDbContext())
        {
            await context
                .Set<AuthenticationAuditRecord>()
                .Where(row => row.Id == changed)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.EventCode, "Forged.Event")
                );
        }
        AuditVerificationReport altered = await VerifyAsync();
        Assert.False(altered.IsValid);
        Assert.Contains(altered.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ContentAltered
            && issue.EntryId == changed
        );
    }

    [Fact]
    public async Task TheRegistrationNeedsTheOptInAndRefusesTheSingleSealer()
    {
        var single = new ServiceCollection();
        single.AddLogging();
        single.AddDbContextFactory<AuditTestContext>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        single.AddTasselliSingleTenantDatabase<AuditTestContext>();
        single.AddTasselliAuditTenantSealer<AuditTestContext>(_ => { });
        await using (ServiceProvider provider = single.BuildServiceProvider())
        {
            OptionsValidationException error =
                Assert.Throws<OptionsValidationException>(() =>
                    provider
                        .GetRequiredService<
                            IOptions<AuditTenantSealerOptions>
                        >()
                        .Value
                );
            Assert.Contains("PrefixedPartitionsOnly", error.Message);
        }

        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        var both = new ServiceCollection();
        both.AddLogging();
        both.AddSingleton<ITenantDatabaseRouter>(tenants.Router);
        both.AddDbContextFactory<AuditTestContext>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        both.AddTasselliAuditSealer<AuditTestContext>(_ => { });
        both.AddTasselliAuditTenantSealer<AuditTestContext>(options =>
            options.PrefixedPartitionsOnly = true
        );
        await using (ServiceProvider provider = both.BuildServiceProvider())
        {
            OptionsValidationException error =
                Assert.Throws<OptionsValidationException>(() =>
                    provider
                        .GetRequiredService<
                            IOptions<AuditTenantSealerOptions>
                        >()
                        .Value
                );
            Assert.Contains("cannot be combined", error.Message);
        }

        // Built without the options validation, the sealer refuses too.
        ArgumentException refused = Assert.Throws<ArgumentException>(() =>
            new AuditTenantSealer(
                tenants.Router,
                [],
                [],
                Options.Create(new AuditTenantSealerOptions()),
                tenants.Signer,
                [],
                tenants.Clock,
                NullLogger<AuditTenantSealer>.Instance
            )
        );
        Assert.Equal("options", refused.ParamName);
    }

    [Fact]
    public async Task IdleOwnAndTargetChainsGetTheirIntervalCheckpoint()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        await using var identity = new AuditFixture();
        await identity.InitializeAsync();
        using var sealer = new AuditTenantSealer(
            tenants.Router,
            [new AuditSealingTarget(identity.Source)],
            [],
            Options.Create(
                new AuditTenantSealerOptions
                {
                    PrefixedPartitionsOnly = true,
                    BatchSize = 3,
                    CheckpointEvery = 3,
                }
            ),
            tenants.Signer,
            [],
            tenants.Clock,
            NullLogger<AuditTenantSealer>.Instance
        );
        TenantDatabase database = tenants.Databases[0];
        // The first seal of a chain signs it; the second is not due yet.
        foreach (string name in new[] { "a", "b" })
        {
            await tenants.WriteAsync(1, "s1.c-acme");
            await identity.AddBatchesAsync(name);
            Assert.Equal(1, await sealer.SealDatabaseAsync(database));
            Assert.Equal(1, await sealer.SealTargetsAsync());
        }

        tenants.Advance(TimeSpan.FromHours(2));
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        Assert.Equal(0, await sealer.SealTargetsAsync());
        Assert.Equal(
            2,
            (
                await tenants
                    .Tenant(1)
                    .Source.LastCheckpointAsync("Records:s1.c-acme", default)
            )!.Sequence
        );
        Assert.Equal(
            2,
            (
                await identity.Source.LastCheckpointAsync(
                    "Records:default",
                    default
                )
            )!.Sequence
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SealingRunsInTheFrameOfEachDatabaseASuspendedOneIncluded(
        bool catalog
    )
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            2,
            catalog: catalog
        );
        FakeTenantRouter router = tenants.Router;
        var anchor = new RecordingAnchor { Frame = () => router.Current };
        using AuditTenantSealer sealer = tenants.Sealer(anchor);
        foreach (short index in new short[] { 1, 2 })
        {
            for (int entry = 0; entry < 3; entry++)
            {
                await tenants.WriteAsync(index, $"s{index}.c-acme");
            }
        }
        await tenants.SuspendAsync(2);
        void AssertFramed(params short[] databases)
        {
            Assert.Equal<short>(databases, router.Opened.Distinct().Order());
            Assert.All(router.Openings, opening =>
                Assert.Equal(
                    opening.Index == 0 ? null : opening.Index,
                    opening.Frame
                )
            );
            router.Openings.Clear();
        }
        router.Openings.Clear();
        router.Runs.Clear();

        // The pass maintains its database too, in the frame it already has.
        tenants.Advance(TimeSpan.FromHours(2));
        await Task.WhenAll(await sealer.Passes.StartDueAsync(default));
        Assert.Equal<short>([0, 1, 2], router.Runs.Order());
        AssertFramed(0, 1, 2);
        Assert.Equal(2, anchor.Frames.Count);
        Assert.Equal((short?)1, anchor.Frames["Records:s1.c-acme"]);
        Assert.Equal((short?)2, anchor.Frames["Records:s2.c-acme"]);

        TenantDatabase database = new(2);
        await tenants.WriteAsync(2, "s2.c-acme");
        Assert.Equal(1, await sealer.SealDatabaseAsync(database));
        AssertFramed(2);
        await sealer.MaintainDatabaseAsync(database);
        AssertFramed(2);
        await sealer.RequeueOrphansAsync(database);
        AssertFramed(2);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ATenantThatCannotBeUsedStopsNoOther(bool catalog)
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            2,
            catalog: catalog
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        await tenants.WriteAsync(1, "s1.c-acme");
        await tenants.WriteAsync(2, "s2.c-acme");
        await tenants.BreakAsync(1);

        await Task.WhenAll(await sealer.Passes.StartDueAsync(default));

        Assert.Equal(0, await tenants.SealedAsync(1));
        Assert.Equal(1, await tenants.SealedAsync(2));
    }

    [Fact]
    public async Task ARowLeftOutOfTheListFailsItsPassesAndStopsNoOther()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            2
        );
        // The last row names no database at all.
        using var listed = new ListedTenants(
            tenants.Clock,
            tenants.Open,
            new("a", 1),
            new("b", 2),
            new("c", 0)
        );
        tenants.Replace(listed.Router);
        using AuditTenantSealer sealer = tenants.Sealer();
        await tenants.WriteAsync(1, "s1.c-acme");

        await Task.WhenAll(await sealer.Passes.StartDueAsync(default));

        Assert.Equal(1, await tenants.SealedAsync(1));
        Assert.Equal<short>([-1, 0, 1, 2], listed.Router.Runs.Order());
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            sealer.SealDatabaseAsync(new(-1))
        );
    }

    [Fact]
    public async Task ACatalogOutageKeepsTheListOfThePasses()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            2,
            catalog: true
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        await Task.WhenAll(await sealer.Passes.StartDueAsync(default));

        tenants.Catalog!.Unreachable = true;
        // The passes read the list again, which fails.
        tenants.Advance(TimeSpan.FromMinutes(2));
        await tenants.WriteAsync(1, "s1.c-acme");
        await tenants.WriteAsync(2, "s2.c-acme");
        await Task.WhenAll(await sealer.Passes.StartDueAsync(default));

        Assert.True(tenants.Catalog.Refused > 0);
        Assert.Equal(1, await tenants.SealedAsync(1));
        Assert.Equal(1, await tenants.SealedAsync(2));
    }

    [Fact]
    public async Task APassMaintainsItsDatabaseOncePerIntervalAndOrphansAreRequeued()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        TenantDatabase database = tenants.Databases[0];
        // An entry that lost its pending row, and a pending row of another
        // database's chain that matches no entry.
        await tenants.WriteAsync(1, "s1.c-acme");
        await using (
            AuditTestContext context = tenants.Tenant(1).CreateDbContext()
        )
        {
            await context.Set<AuditPendingRecord>().ExecuteDeleteAsync();
            context.Add(
                new AuditPendingRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = "Records:s2.c-acme",
                    RecordedUtcTicks = tenants.Clock.GetUtcNow().UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }

        tenants.Advance(TimeSpan.FromHours(2));
        await Task.WhenAll(await sealer.Passes.StartDueAsync(default));
        await using (
            AuditTestContext context = tenants.Tenant(1).CreateDbContext()
        )
        {
            Assert.False(await context.Set<AuditPendingRecord>().AnyAsync());
            context.Add(
                new AuditPendingRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = "Records:s2.c-acme",
                    RecordedUtcTicks = tenants
                        .Clock.GetUtcNow()
                        .AddHours(-2)
                        .UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }

        // The next pass comes before the maintenance interval ends.
        tenants.Advance(TimeSpan.FromSeconds(10));
        IReadOnlyList<Task> passes = await sealer.Passes.StartDueAsync(default);
        await Task.WhenAll(passes);
        Assert.Equal(2, passes.Count);
        await using (
            AuditTestContext context = tenants.Tenant(1).CreateDbContext()
        )
        {
            Assert.True(await context.Set<AuditPendingRecord>().AnyAsync());
        }
        Assert.Equal(1, await sealer.RequeueOrphansAsync(database));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailedMaintenanceDoesNotFailThePass(bool stopping)
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using var cancel = new CancellationTokenSource();
        // An OperationCanceledException not caused by the pass's token, or
        // any other error while the pass stops.
        var router = new FakeTenantRouter(tenants.Router)
        {
            List = _ => new([tenants.Databases[0]]),
            Open = (database, access, cancellationToken) =>
                access == TenantDatabaseAccess.Application
                    ? throw Failure()
                    : tenants.Router.OpenAsync(
                        database,
                        access,
                        cancellationToken
                    ),
        };
        using var sealer = new AuditTenantSealer(
            router,
            [],
            [],
            Options.Create(
                new AuditTenantSealerOptions { PrefixedPartitionsOnly = true }
            ),
            tenants.Signer,
            [],
            tenants.Clock,
            NullLogger<AuditTenantSealer>.Instance
        );
        tenants.Advance(TimeSpan.FromHours(2));
        await Task.WhenAll(await sealer.Passes.StartDueAsync(cancel.Token));

        // A failed pass would skip the database for 30 seconds.
        tenants.Advance(TimeSpan.FromSeconds(10));
        await Assert.Single(await sealer.Passes.StartDueAsync(default));

        Exception Failure()
        {
            if (!stopping)
            {
                return new OperationCanceledException();
            }
            cancel.Cancel();
            return new InvalidOperationException();
        }
    }

    [Fact]
    public async Task ALegacyChainLeasedElsewhereOrNotAnchoredIsClosedAtALaterScan()
    {
        var anchor = new RecordingAnchor { Refusing = true };
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using AuditTenantSealer sealer = tenants.Sealer(anchor);
        TenantDatabase database = tenants.Databases[0];
        EfRecordsChainSource<AuditTestContext> legacy = tenants
            .Tenant(1)
            .Source;
        await tenants.WriteAsync(1, "default");
        await tenants
            .LegacySealer()
            .SealAsync(legacy, "Records:default", "old-node", default);
        tenants.Advance(TimeSpan.FromHours(2));
        long now = tenants.Clock.GetUtcNow().UtcTicks;
        Assert.NotNull(
            await legacy.TryLeaseAsync(
                "Records:default",
                "old-node",
                now,
                now + TimeSpan.TicksPerHour,
                default
            )
        );

        // Leased by an old node: left open for the next scan.
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        Assert.Equal("old-node", await tenants.HeadOwnerAsync(1));
        await legacy.ReleaseAsync("Records:default", "old-node", default);

        // The anchor refuses the final checkpoint: left open again.
        tenants.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        Assert.Single(anchor.Anchored);
        Assert.Null(await tenants.HeadOwnerAsync(1));

        anchor.Refusing = false;
        tenants.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        Assert.Equal("tasselli:closed:s1", await tenants.HeadOwnerAsync(1));
    }

    [Fact]
    public async Task TheHostedDriverRunsTheMaintenanceWithoutTargetsThroughItsFailures()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        var maintenance = new ScriptedMaintenance();
        using var hosted = new AuditTenantSealer(
            tenants.Router,
            [],
            [maintenance],
            Options.Create(
                new AuditTenantSealerOptions
                {
                    PrefixedPartitionsOnly = true,
                    PollInterval = TimeSpan.FromMilliseconds(10),
                    IdleInterval = TimeSpan.FromMilliseconds(10),
                }
            ),
            tenants.Signer,
            [],
            tenants.Clock,
            NullLogger<AuditTenantSealer>.Instance
        );
        await hosted.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(2)
            );
            // Due OrphanAge after the start, then once per interval.
            while (maintenance.Calls < 1)
            {
                tenants.Advance(TimeSpan.FromHours(1));
                await Task.Delay(20, timeout.Token);
            }
            await Task.Delay(200, timeout.Token);
            Assert.Equal(1, maintenance.Calls);
            while (maintenance.Calls < 3)
            {
                tenants.Advance(TimeSpan.FromDays(1));
                await Task.Delay(20, timeout.Token);
            }
        }
        finally
        {
            await hosted.StopAsync(default);
        }
        Assert.True(hosted.ExecuteTask!.IsCompletedSuccessfully);
    }

    [Fact]
    public void TenantSealerOptionsAcceptTheirBoundsAndRefuseTheNextValue()
    {
        var tick = TimeSpan.FromTicks(1);
        foreach (
            (Action<AuditTenantSealerOptions> configure, bool expected) in new (
                Action<AuditTenantSealerOptions>,
                bool
            )[]
            {
                (options => options.Parallelism = 1, true),
                (options => options.Parallelism = 0, false),
                (options => options.Parallelism = 256, true),
                (options => options.Parallelism = 257, false),
                (
                    options =>
                        options.PollInterval = TimeSpan.FromMilliseconds(10),
                    true
                ),
                (
                    options =>
                        options.PollInterval =
                            TimeSpan.FromMilliseconds(10) - tick,
                    false
                ),
                (options => options.IdleInterval = options.PollInterval, true),
                (
                    options =>
                        options.IdleInterval = options.PollInterval - tick,
                    false
                ),
                (
                    options =>
                        options.CheckpointScanInterval = TimeSpan.FromSeconds(
                            1
                        ),
                    true
                ),
                (
                    options =>
                        options.CheckpointScanInterval =
                            TimeSpan.FromSeconds(1) - tick,
                    false
                ),
                (
                    options =>
                        options.MaintenanceInterval = TimeSpan.FromMinutes(1),
                    true
                ),
                (
                    options =>
                        options.MaintenanceInterval =
                            TimeSpan.FromMinutes(1) - tick,
                    false
                ),
                (options => options.OrphanAge = TimeSpan.FromMinutes(1), true),
                (
                    options =>
                        options.OrphanAge = TimeSpan.FromMinutes(1) - tick,
                    false
                ),
                (
                    options => options.OrphanWindow = options.OrphanAge + tick,
                    true
                ),
                (options => options.OrphanWindow = options.OrphanAge, false),
                (options => options.ChainsPerPass = 1, true),
                (options => options.ChainsPerPass = 0, false),
                (options => options.ChainsPerPass = 10_000, true),
                (options => options.ChainsPerPass = 10_001, false),
            }
        )
        {
            var options = new AuditTenantSealerOptions();
            configure(options);
            Assert.Equal(expected, options.IsValid());
        }
    }

    [Fact]
    public async Task OnlyAPassThatSealedEntriesRunsAgainAtOnce()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        await tenants.WriteAsync(1, "s1.c-acme");

        // Database 1 seals its entry, the account database finds nothing.
        Assert.Equal(2, await RunDuePassesAsync(sealer));
        Assert.Equal(1, await tenants.SealedAsync(1));
        // Only the database that sealed is passed again at once, until it
        // finds nothing.
        Assert.Equal(1, await RunDuePassesAsync(sealer));
        Assert.Equal(0, await RunDuePassesAsync(sealer));
    }

    [Fact]
    public async Task ALegacyChainAfterAFullPageOfOpenHeadsIsClosed()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        EfRecordsChainSource<AuditTestContext> legacy = tenants
            .Tenant(1)
            .Source;
        await tenants.WriteAsync(1, "sales");
        await tenants
            .LegacySealer()
            .SealAsync(legacy, "Records:sales", "old-node", default);
        await using (
            AuditTestContext context = tenants.Tenant(1).CreateDbContext()
        )
        {
            // 500 own heads at genesis sort before it: a full page.
            for (int index = 0; index < 500; index++)
            {
                string chainId = $"Records:s1.c-x{index:D3}";
                context.Add(
                    new AuditChainHeadRecord
                    {
                        ChainId = chainId,
                        ChainHash = AuditHashes.Genesis(chainId),
                    }
                );
            }
            await context.SaveChangesAsync();
        }
        tenants.Advance(TimeSpan.FromHours(2));

        Assert.Equal(0, await sealer.SealDatabaseAsync(tenants.Databases[0]));
        Assert.Equal(
            "tasselli:closed:s1",
            await tenants.HeadOwnerAsync(1, "Records:sales")
        );
    }

    [Fact]
    public async Task ALegacyChainWithAPendingEntryStaysOpen()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using var sealer = new AuditTenantSealer(
            tenants.Router,
            [],
            [],
            Options.Create(
                new AuditTenantSealerOptions
                {
                    PrefixedPartitionsOnly = true,
                    BatchSize = 3,
                    CheckpointEvery = 3,
                    ChainsPerPass = 1,
                }
            ),
            tenants.Signer,
            [],
            tenants.Clock,
            NullLogger<AuditTenantSealer>.Instance
        );
        EfRecordsChainSource<AuditTestContext> legacy = tenants
            .Tenant(1)
            .Source;
        await tenants.WriteAsync(1, "default");
        await tenants
            .LegacySealer()
            .SealAsync(legacy, "Records:default", "old-node", default);
        tenants.Advance(TimeSpan.FromHours(2));
        // The older pending chain takes the pass's only slot, so the legacy
        // chain keeps its pending entry while its last seal is long quiet.
        await tenants.WriteAsync(1, "s1.c-acme");
        tenants.Advance(TimeSpan.FromTicks(1));
        await tenants.WriteAsync(1, "default");

        Assert.Equal(1, await sealer.SealDatabaseAsync(tenants.Databases[0]));
        Assert.Null(await tenants.HeadOwnerAsync(1));
    }

    [Fact]
    public async Task ALegacyChainQuietForExactlyTheOrphanAgeIsClosed()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        EfRecordsChainSource<AuditTestContext> legacy = tenants
            .Tenant(1)
            .Source;
        await tenants.WriteAsync(1, "default");
        await tenants
            .LegacySealer()
            .SealAsync(legacy, "Records:default", "old-node", default);
        tenants.Advance(new AuditTenantSealerOptions().OrphanAge);

        Assert.Equal(0, await sealer.SealDatabaseAsync(tenants.Databases[0]));
        Assert.Equal("tasselli:closed:s1", await tenants.HeadOwnerAsync(1));
    }

    [Fact]
    public async Task TheNextScanComesExactlyOneScanIntervalLater()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        TenantDatabase database = tenants.Databases[0];
        EfRecordsChainSource<AuditTestContext> legacy = tenants
            .Tenant(1)
            .Source;
        await tenants.WriteAsync(1, "default");
        await tenants
            .LegacySealer()
            .SealAsync(legacy, "Records:default", "old-node", default);
        tenants.Advance(TimeSpan.FromHours(2));
        long now = tenants.Clock.GetUtcNow().UtcTicks;
        Assert.NotNull(
            await legacy.TryLeaseAsync(
                "Records:default",
                "old-node",
                now,
                now + TimeSpan.TicksPerHour,
                default
            )
        );
        // The scan finds it leased by an old node and leaves it open.
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        await legacy.ReleaseAsync("Records:default", "old-node", default);
        TimeSpan interval =
            new AuditTenantSealerOptions().CheckpointScanInterval;

        tenants.Advance(interval - TimeSpan.FromTicks(1));
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        Assert.Null(await tenants.HeadOwnerAsync(1));
        tenants.Advance(TimeSpan.FromTicks(1));
        Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        Assert.Equal("tasselli:closed:s1", await tenants.HeadOwnerAsync(1));
    }

    [Fact]
    public async Task APassMaintainsItsDatabaseExactlyWhenItsMaintenanceIsDue()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        var options = new AuditTenantSealerOptions();
        // A pending row of another database's chain that matches no entry:
        // only the maintenance removes it.
        await using (
            AuditTestContext context = tenants.Tenant(1).CreateDbContext()
        )
        {
            context.Add(
                new AuditPendingRecord
                {
                    EntryId = Guid.NewGuid(),
                    ChainId = "Records:s2.c-acme",
                    RecordedUtcTicks = tenants.Clock.GetUtcNow().UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }
        // Database 1 is due OrphanAge and a 64th of the interval after the
        // start.
        tenants.Advance(
            options.OrphanAge
                + TimeSpan.FromTicks(options.MaintenanceInterval.Ticks / 64)
        );

        await RunDuePassesAsync(sealer);

        await using AuditTestContext left = tenants.Tenant(1).CreateDbContext();
        Assert.False(await left.Set<AuditPendingRecord>().AnyAsync());
    }

    [Fact]
    public async Task TheHostedDriverMaintainsExactlyOrphanAgeAfterItsStart()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        await using var identity = new AuditFixture();
        await identity.InitializeAsync();
        int[] opened = [0];
        var maintenance = new ScriptedMaintenance();
        using var hosted = new AuditTenantSealer(
            tenants.Router,
            [
                new AuditSealingTarget(
                    new EfRecordsChainSource<AuditTestContext>(_ =>
                    {
                        Interlocked.Increment(ref opened[0]);
                        return ValueTask.FromResult<DbContext>(
                            identity.CreateDbContext()
                        );
                    })
                ),
            ],
            [maintenance],
            Options.Create(
                new AuditTenantSealerOptions
                {
                    PrefixedPartitionsOnly = true,
                    PollInterval = TimeSpan.FromMilliseconds(10),
                    IdleInterval = TimeSpan.FromMilliseconds(10),
                }
            ),
            tenants.Signer,
            [],
            tenants.Clock,
            NullLogger<AuditTenantSealer>.Instance
        );
        await hosted.StartAsync(default);
        try
        {
            using var timeout = new CancellationTokenSource(
                TimeSpan.FromSeconds(2)
            );
            // A pass over the target opens two contexts: a third open means
            // the first pass, maintenance check included, ran.
            while (Volatile.Read(ref opened[0]) < 3)
            {
                await Task.Delay(10, timeout.Token);
            }
            Assert.Equal(0, maintenance.Calls);
            tenants.Advance(new AuditTenantSealerOptions().OrphanAge);
            while (maintenance.Calls < 1)
            {
                await Task.Delay(10, timeout.Token);
            }
        }
        finally
        {
            await hosted.StopAsync(default);
        }
    }

    private static async Task<int> RunDuePassesAsync(AuditTenantSealer sealer)
    {
        IReadOnlyList<Task> passes = await sealer.Passes.StartDueAsync(default);
        await Task.WhenAll(passes);
        return passes.Count;
    }

    private static async Task ThreeTenantsAndAnAccountAsync(
        bool postgres,
        bool catalog = false
    )
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres,
            3,
            catalog: catalog
        );
        using AuditTenantSealer sealer = tenants.Sealer();
        foreach (short index in new short[] { 1, 2, 3 })
        {
            await tenants.WriteAsync(index, $"s{index}.c-acme");
            await tenants.WriteAsync(index, $"s{index}.c-acme");
            await tenants.WriteAsync(index, $"s{index}.c-zeta");
        }
        await tenants.WriteAccountAsync("s0.c-account");
        await tenants.WriteAccountAsync("s0.c-account");

        long total = 0;
        foreach (TenantDatabase database in tenants.Databases)
        {
            total += await sealer.SealDatabaseAsync(database);
        }
        Assert.Equal(11, total);
        foreach (short index in new short[] { 1, 2, 3 })
        {
            AuditFixture fixture = tenants.Tenant(index);
            Assert.Equal(3, await tenants.SealedAsync(index));
            AuditFixture.Consistent(
                await tenants.VerifyAsync(fixture, $"Records:s{index}.c-acme")
            );
            AuditFixture.Consistent(
                await tenants.VerifyAsync(fixture, $"Records:s{index}.c-zeta")
            );
        }
        Assert.Equal(2, await tenants.SealedAccountAsync());
        AuditFixture.Consistent(
            await new AuditChainVerifier([]).VerifySourceAsync(
                tenants.AccountSource(),
                "Records:s0.c-account",
                tenants.Signer.PublicKeys,
                new AuditVerificationOptions()
            )
        );
        // Nothing left: a pass reports no work.
        foreach (TenantDatabase database in tenants.Databases)
        {
            Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        }
    }

    private static async Task LegacyChainsAsync(
        bool postgres,
        bool catalog = false
    )
    {
        var anchor = new RecordingAnchor();
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres,
            2,
            catalog: catalog
        );
        using AuditTenantSealer sealer = tenants.Sealer(anchor);

        // Database 1: entries written before the upgrade, some sealed by the
        // single-database sealer with a checkpoint, two still pending.
        await tenants.WriteAsync(1, "default");
        await tenants.WriteAsync(1, "default");
        await tenants
            .LegacySealer()
            .SealAsync(
                tenants.Tenant(1).Source,
                "Records:default",
                "old-node",
                default
            );
        await tenants.WriteAsync(1, "default");
        await tenants.WriteAsync(1, "default");
        // Database 2: everything sealed and covered by a checkpoint that was
        // never anchored.
        await tenants.WriteAsync(2, "default");
        await tenants
            .LegacySealer(checkpointEvery: 1)
            .SealAsync(
                tenants.Tenant(2).Source,
                "Records:default",
                "old-node",
                default
            );
        AuditCheckpoint covering = (
            await tenants
                .Tenant(2)
                .Source.LastCheckpointAsync("Records:default", default)
        )!;
        Assert.Null(covering.ExternalReceipt);
        // A legacy head at genesis: leased once, nothing ever sealed.
        Assert.NotNull(
            await tenants
                .Tenant(1)
                .Source.TryLeaseAsync(
                    "Records:empty",
                    "old-node",
                    tenants.Clock.GetUtcNow().UtcTicks,
                    tenants.Clock.GetUtcNow().UtcTicks + 1,
                    default
                )
        );
        await tenants
            .Tenant(1)
            .Source.ReleaseAsync("Records:empty", "old-node", default);

        // The first pass seals the pending entries; the chains are not
        // closed while they were active within OrphanAge.
        Assert.Equal(2, await sealer.SealDatabaseAsync(tenants.Databases[0]));
        Assert.Equal(0, await sealer.SealDatabaseAsync(tenants.Databases[1]));
        Assert.Null(await tenants.HeadOwnerAsync(1));

        tenants.Advance(TimeSpan.FromHours(2));
        foreach (TenantDatabase database in tenants.Databases)
        {
            Assert.Equal(0, await sealer.SealDatabaseAsync(database));
        }

        foreach (short index in new short[] { 1, 2 })
        {
            Assert.Equal(
                "tasselli:closed:s" + index,
                await tenants.HeadOwnerAsync(index)
            );
            AuditFixture fixture = tenants.Tenant(index);
            AuditChainHead head = (
                await fixture.Source.ReadHeadAsync("Records:default", default)
            )!;
            AuditCheckpoint final = (
                await fixture.Source.LastCheckpointAsync(
                    "Records:default",
                    default
                )
            )!;
            Assert.Equal(head.Sequence, final.Sequence);
            Assert.Equal("receipt:" + final.Id, final.ExternalReceipt);
            Assert.Contains(anchor.Anchored, item => item.Id == final.Id);
            Assert.Equal(index, anchor.Databases[final.Id]);
            AuditVerificationReport report = await tenants.VerifyAsync(
                fixture,
                "Records:default"
            );
            Assert.Empty(report.Issues);
        }
        // The genesis head has nothing to sign and is not closed.
        Assert.Null(await tenants.HeadOwnerAsync(1, "Records:empty"));
        // Database 2 kept its covering checkpoint: no duplicate was signed.
        Assert.Equal(
            covering.Id,
            (
                await tenants
                    .Tenant(2)
                    .Source.LastCheckpointAsync("Records:default", default)
            )!.Id
        );

        // An old node writes again: the entry stays pending, unsealed, and
        // the chain still verifies up to its final checkpoint.
        await tenants.WriteAsync(1, "default");
        Assert.Equal(0, await sealer.SealDatabaseAsync(tenants.Databases[0]));
        // Listed again without the excluded closed chain.
        Assert.Equal(0, await sealer.SealDatabaseAsync(tenants.Databases[0]));
        tenants.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(0, await sealer.SealDatabaseAsync(tenants.Databases[0]));
        Assert.Equal(4, await tenants.SealedAsync(1));

        // A sealer of an old node gets no lease on the closed head, and no
        // sealer may take the reserved closed owner.
        EfRecordsChainSource<AuditTestContext> legacy = tenants
            .Tenant(1)
            .Source;
        long now = tenants.Clock.GetUtcNow().UtcTicks;
        Assert.Null(
            await legacy.TryLeaseAsync(
                "Records:default",
                "old-node",
                now,
                now + TimeSpan.TicksPerMinute,
                default
            )
        );
        Assert.Equal(
            0,
            await tenants
                .LegacySealer()
                .SealAsync(legacy, "Records:default", "old-node", default)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            tenants
                .LegacySealer()
                .SealAsync(
                    legacy,
                    "Records:default",
                    "tasselli:closed:s1",
                    default
                )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            legacy.ReleaseAsync(
                "Records:default",
                "tasselli:closed:s1",
                default
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            legacy.ReleaseAsync(
                "Records:default",
                "TASSELLI:CLOSED:S1",
                default
            )
        );
        Assert.Equal("tasselli:closed:s1", await tenants.HeadOwnerAsync(1));
        Assert.Equal(4, await tenants.SealedAsync(1));
        AuditVerificationReport whole = await tenants.VerifyAsync(
            tenants.Tenant(1),
            "Records:default"
        );
        Assert.Equal(1, whole.Waiting);
        Assert.Equal(
            new(AuditVerificationIssueKind.Unauthenticated, 4),
            Assert.Single(whole.Issues)
        );
        Assert.Empty(
            (
                await new AuditChainVerifier([]).VerifySourceAsync(
                    legacy,
                    "Records:default",
                    tenants.Signer.PublicKeys,
                    new AuditVerificationOptions { ToSequence = 4 }
                )
            ).Issues
        );
    }

    private static async Task<int> SealedAsync(AuditFixture fixture)
    {
        await using AuditTestContext context = fixture.CreateDbContext();
        return await context.Set<AuditSealRecord>().CountAsync();
    }

    private sealed class CompanyPartitionResolver : IAuditPartitionResolver
    {
        public ValueTask<string> ResolveAsync(
            AuditPartitionRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(AuditPartitions.Company(1, "acme"));
    }

    private sealed class CountingFactory(
        IDbContextFactory<AccessChainContext> inner,
        Action created
    ) : IDbContextFactory<AccessChainContext>
    {
        public AccessChainContext CreateDbContext()
        {
            created();
            return inner.CreateDbContext();
        }
    }

    private sealed class RecordingAnchor : IAuditCheckpointAnchor
    {
        public ConcurrentQueue<AuditCheckpoint> Anchored { get; } = new();

        public ConcurrentDictionary<Guid, short> Databases { get; } = new();

        // The frame each chain was anchored in.
        public Func<short?>? Frame { get; init; }

        public ConcurrentDictionary<string, short?> Frames { get; } = new();

        public bool Refusing { get; set; }

        public ValueTask<string?> AnchorAsync(
            AuditCheckpoint checkpoint,
            short databaseIndex,
            CancellationToken cancellationToken
        )
        {
            Databases[checkpoint.Id] = databaseIndex;
            return AnchorAsync(checkpoint, cancellationToken);
        }

        public ValueTask<string?> AnchorAsync(
            AuditCheckpoint checkpoint,
            CancellationToken cancellationToken
        )
        {
            Anchored.Enqueue(checkpoint);
            Frames[checkpoint.ChainId] = Frame?.Invoke();
            return ValueTask.FromResult<string?>(
                Refusing ? null : "receipt:" + checkpoint.Id
            );
        }
    }
}

// Counts its calls: the second throws OperationCanceledException while the
// host runs, the third throws InvalidOperationException once it stops.
internal sealed class ScriptedMaintenance : IAuditMaintenance
{
    private int _calls;

    public int Calls => Volatile.Read(ref _calls);

    public async Task MaintainAsync(CancellationToken cancellationToken)
    {
        switch (Interlocked.Increment(ref _calls))
        {
            case 2:
                throw new OperationCanceledException();
            case 3:
                await Task.Delay(Timeout.Infinite, cancellationToken)
                    .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                throw new InvalidOperationException();
        }
    }
}

[AuditedRecord]
internal sealed class AuditAccountProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Tenant { get; set; } = "";
    public string Email { get; set; } = "";
    public Guid Version { get; set; } = Guid.NewGuid();
}

// The account database has its own context type with the audit tables.
internal sealed class AuditAccountContext(
    DbContextOptions<AuditAccountContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder.Entity<AuditAccountProfile>(profile =>
        {
            profile.ToTable("profiles");
            profile.Property(row => row.Version).IsConcurrencyToken();
            profile.IsAuditedRecord(options => options.EntityType("profile"));
        });
    }
}

// An account database without the audit trail.
internal sealed class PlainAccountContext(
    DbContextOptions<PlainAccountContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.Entity<AuditNote>().ToTable("notes");
}

// Tenant databases 1 to N (AuditTestContext) and the account database 0
// (another context type) behind a test router.
internal sealed class TenantDatabases : IAsyncDisposable
{
    private static readonly AuditActor Worker = new(
        "worker-1",
        AuditActorKind.Service
    );

    // The database a seeding write claims: the writer's guard checks the
    // context against it, so a test can place a chain in any database.
    private static readonly AsyncLocal<short?> Claimed = new();

    private readonly Dictionary<short, AuditFixture> _tenants = [];
    private readonly Dictionary<
        short,
        DbContextOptions<AuditTestContext>
    > _seeded = [];
    private readonly ServiceProvider _seeder;
    private readonly DbContextOptions _account;
    private readonly bool _postgres;
    private readonly string _accountPath;

    public TestClock Clock { get; }

    public int IndexQueries => Router.IndexQueries;

    // A delegate, so the router hands each context to its caller to dispose.
    public Func<short, DbContext> Open =>
        index => index == 0 ? OpenAccount() : _tenants[index].CreateDbContext();

    public PemAuditCheckpointSigner Signer { get; }

    public IReadOnlyList<TenantDatabase> Databases { get; }

    public FakeTenantRouter Router { get; private set; }

    // Set when the databases of the tenants sit behind the catalog router.
    public CatalogTenants<AuditTestContext>? Catalog { get; private set; }

    private TenantDatabases(bool postgres, int count, bool plainAccount)
    {
        _postgres = postgres;
        for (short index = 1; index <= count; index++)
        {
            _tenants[index] = new AuditFixture(postgres, tenants: true);
        }
        Clock = _tenants[1].Clock;
        _accountPath = Path.Combine(
            Path.GetTempPath(),
            "tasselli-account-" + Guid.NewGuid().ToString("N") + ".db"
        );
        if (plainAccount)
        {
            var options = new DbContextOptionsBuilder<PlainAccountContext>();
            Configure(options);
            _account = options.Options;
        }
        else
        {
            var options = new DbContextOptionsBuilder<AuditAccountContext>();
            Configure(options);
            _account = options
                .UseTasselliAuditTrail(_tenants[1].Services)
                .Options;
        }
        Signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        Databases =
        [
            .. _tenants.Keys.Select(index => new TenantDatabase(index)),
            new TenantDatabase(0),
        ];
        Router = new FakeTenantRouter
        {
            Knows = index => Databases.Any(item => item.Index == index),
            List = _ => new(Databases),
            IndexOf = context => ValueTask.FromResult(IndexOf(context)),
            Open = (database, _, _) =>
                ValueTask.FromResult(Open(database.Index)),
        };
        var seeding = new ServiceCollection();
        seeding.AddLogging();
        seeding.AddSingleton<TimeProvider>(Clock);
        seeding.AddSingleton<ISecretProtector>(AuditFixture.Protector);
        seeding.AddSingleton<
            IAuditPartitionResolver,
            TenantPartitionResolver
        >();
        seeding.AddSingleton<ITenantDatabaseRouter>(
            new FakeTenantRouter
            {
                Knows = index => index >= 0,
                List = _ => throw new NotSupportedException(),
                IndexOf = _ => ValueTask.FromResult(Claimed.Value),
            }
        );
        seeding.AddTasselliAuditTrail<AuditTestContext>();
        _seeder = seeding.BuildServiceProvider();
        foreach ((short index, AuditFixture fixture) in _tenants)
        {
            string connection;
            using (AuditTestContext context = fixture.CreateDbContext())
            {
                connection = context.Database.GetConnectionString()!;
            }
            var options = new DbContextOptionsBuilder<AuditTestContext>();
            if (postgres)
            {
                TestServer.UseConnection(options, connection);
            }
            else
            {
                options.UseSqlite(connection);
            }
            _seeded[index] = options.UseTasselliAuditTrail(_seeder).Options;
        }
    }

    public static async Task<TenantDatabases> CreateAsync(
        bool postgres,
        int count,
        bool plainAccount = false,
        bool catalog = false
    )
    {
        var databases = new TenantDatabases(postgres, count, plainAccount);
        await databases.InitializeAsync(catalog);
        return databases;
    }

    public async Task SuspendAsync(short index)
    {
        if (Catalog is { } catalog)
        {
            await catalog.SuspendAsync(index);
        }
        else
        {
            Router.Suspended.Add(index);
        }
    }

    // The tenant of one database cannot be used.
    public async Task BreakAsync(short index)
    {
        if (Catalog is { } catalog)
        {
            await catalog.BreakAsync(index);
        }
        else
        {
            Router.Unavailable.Add(index);
        }
    }

    public void Replace(FakeTenantRouter router) => Router = router;

    public bool Owns(short index) => index >= 1 && _tenants.ContainsKey(index);

    public AuditFixture Tenant(short index) => _tenants[index];

    public AuditTenantSealer Sealer(IAuditCheckpointAnchor? anchor = null) =>
        new(
            Router,
            [],
            [],
            Options.Create(
                new AuditTenantSealerOptions
                {
                    PrefixedPartitionsOnly = true,
                    BatchSize = 3,
                    CheckpointEvery = 3,
                }
            ),
            Signer,
            anchor is null ? [] : [anchor],
            Clock,
            NullLogger<AuditTenantSealer>.Instance
        );

    // The single-database sealer of 0.31.0, signing with the same key.
    public AuditChainSealer LegacySealer(long checkpointEvery = 3) =>
        new(
            new AuditSealerSettings
            {
                BatchSize = 3,
                CheckpointEvery = checkpointEvery,
            },
            Signer,
            [],
            Clock
        );

    public void Advance(TimeSpan by)
    {
        foreach (AuditFixture fixture in _tenants.Values)
        {
            fixture.Clock.Advance(by);
        }
    }

    public async Task WriteAsync(short index, string partition)
    {
        AuditFixture fixture = _tenants[index];
        // A company partition goes through a writer whose router places it
        // where the test wants; a legacy one through the unrouted fixture.
        bool company = AuditPartitions.TryParse(
            partition,
            out AuditCompanyPartition named
        );
        Claimed.Value = company ? named.Index : null;
        using (fixture.Scope.RunAs(Worker))
        {
            await using AuditTestContext context = company
                ? new AuditTestContext(_seeded[index])
                : fixture.CreateDbContext();
            context.Add(new AuditBatch { Tenant = partition, Name = "n" });
            await context.SaveChangesAsync();
        }
    }

    public async Task WriteAccountAsync(string partition)
    {
        using (_tenants[1].Scope.RunAs(Worker))
        {
            await using DbContext context = OpenAccount();
            context.Add(new AuditAccountProfile { Tenant = partition });
            await context.SaveChangesAsync();
        }
    }

    public async Task<int> SealedAsync(short index)
    {
        await using AuditTestContext context = _tenants[index]
            .CreateDbContext();
        return await context.Set<AuditSealRecord>().CountAsync();
    }

    public async Task<int> SealedAccountAsync()
    {
        await using DbContext context = OpenAccount();
        return await context.Set<AuditSealRecord>().CountAsync();
    }

    public async Task<string?> HeadOwnerAsync(
        short index,
        string chainId = "Records:default"
    )
    {
        await using AuditTestContext context = _tenants[index]
            .CreateDbContext();
        return await context
            .Set<AuditChainHeadRecord>()
            .Where(head => head.ChainId == chainId)
            .Select(head => head.LeaseOwner)
            .SingleAsync();
    }

    public EfRecordsChainSource<DbContext> AccountSource() =>
        new(_ => ValueTask.FromResult(OpenAccount()));

    public Task<AuditVerificationReport> VerifyAsync(
        AuditFixture fixture,
        string chainId
    ) =>
        new AuditChainVerifier([]).VerifySourceAsync(
            fixture.Source,
            chainId,
            Signer.PublicKeys,
            new AuditVerificationOptions()
        );

    public async ValueTask DisposeAsync()
    {
        if (Catalog is { } catalog)
        {
            await catalog.DisposeAsync();
        }
        if (_postgres)
        {
            await using DbContext account = OpenAccount();
            await account.Database.EnsureDeletedAsync();
        }
        else if (File.Exists(_accountPath))
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            File.Delete(_accountPath);
        }
        foreach (AuditFixture fixture in _tenants.Values)
        {
            await fixture.DisposeAsync();
        }
        await _seeder.DisposeAsync();
        Signer.Dispose();
    }

    private async Task InitializeAsync(bool catalog)
    {
        foreach (AuditFixture fixture in _tenants.Values)
        {
            await fixture.InitializeAsync();
        }
        await using DbContext account = OpenAccount();
        await account.Database.EnsureCreatedAsync();
        if (catalog)
        {
            await UseCatalogAsync();
        }
    }

    // The account database stays the one of the harness.
    private async Task UseCatalogAsync()
    {
        Catalog = await CatalogTenants<AuditTestContext>.CreateAsync(
            _postgres,
            _tenants.ToDictionary(
                pair => pair.Key,
                pair =>
                    (Func<AuditTestContext>)(() => pair.Value.CreateDbContext())
            ),
            roles: TenantDatabaseAccess.Sealer
        );
        ITenantDatabaseRouter router = Catalog.Router;
        Router = new FakeTenantRouter(router)
        {
            Running = () => Catalog.Running,
            Principal = _ => true,
            IndexOf = async context =>
                await router.IndexOfAsync(context, default) ?? IndexOf(context),
            Open = (database, access, cancellationToken) =>
                database.Index == 0
                    ? ValueTask.FromResult(Open(0))
                    : router.OpenAsync(database, access, cancellationToken),
        };
    }

    private DbContext OpenAccount() =>
        _account switch
        {
            DbContextOptions<AuditAccountContext> audited =>
                new AuditAccountContext(audited),
            DbContextOptions<PlainAccountContext> plain =>
                new PlainAccountContext(plain),
            _ => throw new InvalidOperationException(),
        };

    private void Configure(DbContextOptionsBuilder options)
    {
        if (_postgres)
        {
            TestServer.Use(options, "auditacct");
        }
        else
        {
            options.UseSqlite(
                "Data Source="
                    + _accountPath
                    + ";Pooling=False;Default Timeout=30"
            );
        }
    }

    // The writer's database guard: a SQLite tenant is known by its file.
    private short? IndexOf(DbContext context)
    {
        string? connection = context.Database.GetConnectionString();
        return _tenants
            .Where(tenant =>
                !tenant.Value.Postgres
                && connection?.Contains(
                    tenant.Value.Path,
                    StringComparison.Ordinal
                ) == true
            )
            .Select(tenant => (short?)tenant.Key)
            .FirstOrDefault();
    }
}
