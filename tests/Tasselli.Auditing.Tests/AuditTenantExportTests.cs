using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

public sealed class AuditTenantExportTests
{
    private const string GoldenInspectionHash =
        "9a31cd7bb4e7c9c881019a8d62a1a46f522393297aad961379bb1017bfa737f0";

    private const string GoldenInspectionJson = """
        {"id":"0192f1d2-3c4b-7a00-8000-000000000001","chainId":"Access:default","occurredUtcTicks":638000000000000000,"authorityHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","accountKey":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","eventCode":"Audit.Exported","actorKey":"auditor-1","sessionId":null,"commitment":null,"inspection":{"chainId":"Records:default","fromSequence":1,"toSequence":9,"format":"JsonLines","includesProtectedValues":true,"performedByKey":"auditor-1","onBehalfOfKey":null},"contentHash":"9a31cd7bb4e7c9c881019a8d62a1a46f522393297aad961379bb1017bfa737f0"}
        """;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ExportAndVerifyReachTenantDatabasesWithoutAContextFactory(
        bool catalog
    ) => ReachTenantDatabasesAsync(false, catalog);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresExportAndVerifyReachTenantDatabasesWithoutAContextFactory() =>
        ReachTenantDatabasesAsync(true);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresExportAndVerifyReachTheTenantDatabasesOfTheCatalog() =>
        ReachTenantDatabasesAsync(true, true);

    [Fact]
    public async Task OneDatabaseHostsKeepTheirRegisteredSources()
    {
        await using var tenant = new AuditFixture();
        await using var access = AccessChainFixture.WithContext();
        var sources = new AuditChainSources([tenant.Source, access.Source]);
        Assert.Same(
            tenant.Source,
            await sources.ForChainAsync("Records:default", default)
        );
        Assert.Same(
            tenant.Source,
            await sources.ForChainAsync("Records:s0.c-acme", default)
        );
        // Another index is another database: never this one's source.
        Assert.Null(await sources.ForChainAsync("Records:s1.c-acme", default));
        Assert.Same(
            tenant.Source,
            await sources.ForChainAsync("Records:s1.legacy", default)
        );
        Assert.NotNull(
            await sources.ForChainAsync("Access:s1.c-acme", default)
        );
        Assert.Same(
            tenant.Source,
            await sources.ForDatabaseAsync("Records:default", 0, default)
        );
        Assert.Null(
            await sources.ForDatabaseAsync("Records:default", 1, default)
        );
        Assert.Same(
            access.Source,
            await sources.ForChainAsync("Access:default", default)
        );
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            (
                await Assert.ThrowsAsync<AuditException>(async () =>
                    await sources.ForDatabaseAsync(
                        "Records:s0.c-acme",
                        0,
                        default
                    )
                )
            ).Code
        );
    }

    [Fact]
    public async Task LegacyReachOpensDatabaseZeroAndNoNegativeIndex()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            1
        );
        var services = new ServiceCollection();
        services.AddSingleton<ITenantDatabaseRouter>(tenants.Router);
        services.Configure<AuditPartitionOptions>(options =>
            options.PrefixedPartitionsOnly = true
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        var sources = new TenantAuditChainSources(provider);

        Assert.NotNull(
            await sources.ForDatabaseAsync("Records:default", 0, default)
        );
        Assert.Null(
            await sources.ForDatabaseAsync("Records:default", -1, default)
        );
    }

    [Fact]
    public async Task AHostRouterOrTheOptInRoutesByThePrefix()
    {
        await using var tenants = new TestTenants(false);

        // A host router routes without the opt-in: its writer already
        // refuses unprefixed partitions, so an unprefixed chain is legacy.
        await using (
            ServiceProvider plain = ExportServices(tenants, optIn: false)
        )
        {
            IAuditChainSource registered = Assert.Single(
                plain.GetServices<IAuditChainSource>()
            );
            IAuditChainSources sources =
                plain.GetRequiredService<IAuditChainSources>();
            IAuditChainSource? routed = await sources.ForChainAsync(
                "Records:s1.c-acme",
                default
            );
            Assert.NotNull(routed);
            Assert.NotSame(registered, routed);
            Assert.Null(
                await sources.ForChainAsync("Records:s5.c-acme", default)
            );
            Assert.Null(
                await sources.ForChainAsync("Records:default", default)
            );
        }

        // The tenant sealer's own opt-in sets the shared one.
        await using (
            ServiceProvider sealing = ExportServices(
                tenants,
                optIn: false,
                more: services =>
                    services.AddTasselliAuditTenantSealer<AuditTestContext>(
                        options => options.PrefixedPartitionsOnly = true
                    )
            )
        )
        {
            Assert.True(
                sealing
                    .GetRequiredService<IOptions<AuditPartitionOptions>>()
                    .Value.PrefixedPartitionsOnly
            );
            IAuditChainSources sources =
                sealing.GetRequiredService<IAuditChainSources>();
            Assert.Null(
                await sources.ForChainAsync("Records:default", default)
            );
            Assert.NotSame(
                Assert.Single(sealing.GetServices<IAuditChainSource>()),
                await sources.ForChainAsync("Records:s1.c-acme", default)
            );
        }

        // The opt-in without a router stops the host.
        await using ServiceProvider missing = ExportServices(null, optIn: true);
        Assert.Contains(
            "ITenantDatabaseRouter",
            Assert
                .Throws<OptionsValidationException>(() =>
                    missing
                        .GetRequiredService<IOptions<AuditPartitionOptions>>()
                        .Value
                )
                .Message
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheSingleDatabaseSealerRefusesAHostRouter(bool hostRouter)
    {
        await using var tenant = new AuditFixture();
        await tenant.InitializeAsync();
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.Services.AddSingleton<IDbContextFactory<AuditTestContext>>(
            tenant
        );
        if (hostRouter)
        {
            builder.Services.AddSingleton<ITenantDatabaseRouter>(
                new FakeTenantRouter(0, 1)
            );
        }
        else
        {
            builder.Services.AddTasselliSingleTenantDatabase<AuditTestContext>();
        }
        builder.Services.AddTasselliAuditTrail<AuditTestContext>();
        builder.Services.AddTasselliAuditSealer<AuditTestContext>(options =>
            options.Signing = new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        using IHost host = builder.Build();
        if (hostRouter)
        {
            Assert.Contains(
                "AddTasselliAuditTenantSealer",
                (
                    await Assert.ThrowsAsync<OptionsValidationException>(() =>
                        host.StartAsync()
                    )
                ).Message
            );
            return;
        }
        await host.StartAsync();
        await host.StopAsync();
    }

    // Setup, partition, whether the writer accepts it; the export sources
    // and the entry reader must reach exactly the chains the writer accepts.
    [Theory]
    [InlineData("none", "default", true)]
    [InlineData("none", "s0.c-x", true)]
    [InlineData("none", "s1.c-x", false)]
    [InlineData("built-in", "default", true)]
    [InlineData("built-in", "s0.c-x", true)]
    [InlineData("built-in", "s1.c-x", false)]
    [InlineData("built-in+opt-in", "default", false)]
    [InlineData("built-in+opt-in", "s0.c-x", true)]
    [InlineData("built-in+opt-in", "s1.c-x", false)]
    [InlineData("built-in at 1", "default", true)]
    [InlineData("built-in at 1", "s0.c-x", false)]
    [InlineData("built-in at 1", "s1.c-x", true)]
    [InlineData("built-in at 1+opt-in", "default", false)]
    [InlineData("built-in at 1+opt-in", "s0.c-x", false)]
    [InlineData("built-in at 1+opt-in", "s1.c-x", true)]
    [InlineData("host", "default", false)]
    [InlineData("host", "s0.c-x", true)]
    [InlineData("host", "s1.c-x", true)]
    [InlineData("host+opt-in", "default", false)]
    [InlineData("host+opt-in", "s0.c-x", true)]
    [InlineData("host+opt-in", "s1.c-x", true)]
    public async Task TheWriterTheExportSourcesAndTheReaderFollowOneRule(
        string setup,
        string partition,
        bool written
    )
    {
        await using var tenant = new AuditFixture();
        await tenant.InitializeAsync();
        short index = 0;
        var host = new FakeTenantRouter(0, 1)
        {
            IndexOf = _ => new(index),
            Open = (_, _, _) =>
                ValueTask.FromResult<DbContext>(tenant.CreateDbContext()),
        };
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(tenant);
        if (setup.StartsWith("built-in at 1", StringComparison.Ordinal))
        {
            services.AddTasselliSingleTenantDatabase<AuditTestContext>(1);
        }
        else if (setup.StartsWith("built-in", StringComparison.Ordinal))
        {
            services.AddTasselliSingleTenantDatabase<AuditTestContext>();
        }
        else if (setup.StartsWith("host", StringComparison.Ordinal))
        {
            services.AddSingleton<ITenantDatabaseRouter>(host);
        }
        services.Configure<AuditPartitionOptions>(options =>
            options.PrefixedPartitionsOnly = setup.EndsWith(
                "+opt-in",
                StringComparison.Ordinal
            )
        );
        services.AddTasselliAuditTrail<AuditTestContext>();
        services.AddTasselliAuditExport();
        services.AddTasselliAuditEntryReader<AuditTestContext>();
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );

        // The writer's context is on the database the partition names.
        index = partition.StartsWith("s1.", StringComparison.Ordinal)
            ? (short)1
            : (short)0;
        await using AuditTestContext context = tenant.CreateDbContext();
        bool accepted;
        try
        {
            await provider
                .GetRequiredService<AuditEntryWriter>()
                .GuardAsync(context, partition, default);
            accepted = true;
        }
        catch (AuditException error)
            when (error.Code == AuditErrorCodes.InvalidPartition)
        {
            accepted = false;
        }
        bool reached =
            await provider
                .GetRequiredService<IAuditChainSources>()
                .ForChainAsync("Records:" + partition, default)
            is not null;
        bool read =
            await provider
                .GetRequiredService<IAuditEntryReader>()
                .ListAsync(new AuditEntryQuery(partition), default)
            is not null;
        Assert.Equal(written, accepted);
        Assert.Equal(accepted, reached);
        Assert.Equal(accepted, read);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ADatabaseIsReachedUnderTheIndexItWasGiven(bool optIn)
    {
        await using var tenant = new AuditFixture();
        await tenant.InitializeAsync();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(tenant);
        services.AddTasselliSingleTenantDatabase<AuditTestContext>(1);
        services.Configure<AuditPartitionOptions>(options =>
            options.PrefixedPartitionsOnly = optIn
        );
        services.AddTasselliAuditTrail<AuditTestContext>();
        services.AddTasselliAuditExport();
        services.AddTasselliAuditChainReader<AuditTestContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        IAuditChainSources sources =
            provider.GetRequiredService<IAuditChainSources>();
        IAuditChainReader chains =
            provider.GetRequiredService<IAuditChainReader>();

        foreach (short index in new short[] { 0, 1 })
        {
            Assert.Equal(
                index == 1,
                await sources.ForDatabaseAsync(
                    "Records:default",
                    index,
                    default
                )
                    is not null
            );
            Assert.Equal(
                index == 1,
                await chains.ListAsync(
                    new AuditChainQuery(AuditStream.Records)
                    {
                        DatabaseIndex = index,
                    },
                    default
                )
                    is not null
            );
            Assert.Equal(
                index == 1,
                await chains.TotalAsync(AuditStream.Records, index, default)
                    is not null
            );
        }
    }

    [Fact]
    public Task InspectionRecorderAcceptsRevealViewAndRetireEvents() =>
        RecordNewInspectionCodesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresInspectionRecorderAcceptsRevealViewAndRetireEvents() =>
        RecordNewInspectionCodesAsync(true);

    [Fact]
    public void AnInspectionWithoutADatabaseHashesAsBefore()
    {
        AccessAuditContent content = InspectionContent(null);
        string hash = content.ComputeHash();
        // Pinned before the database field existed (0.31.0 encoding).
        Assert.Equal(GoldenInspectionHash, hash);
        Assert.Equal(GoldenInspectionJson, content.ToJson(hash).GetRawText());
    }

    [Fact]
    public void AnInspectionWithADatabaseCommitsIt()
    {
        AccessAuditContent content = InspectionContent(2);
        string hash = content.ComputeHash();
        Assert.NotEqual(GoldenInspectionHash, hash);
        Assert.NotEqual(InspectionContent(3).ComputeHash(), hash);
        JsonElement json = content.ToJson(hash);
        Assert.Equal(
            2,
            json.GetProperty("inspection").GetProperty("database").GetInt16()
        );
        Assert.Equal(hash, new AccessAuditContentHasher().Compute(json));
    }

    [Fact]
    public Task InspectionRecorderRefusesChainIdsThatParseAsNoChain() =>
        RefuseInvalidInspectionChainsAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresInspectionRecorderRefusesChainIdsThatParseAsNoChain() =>
        RefuseInvalidInspectionChainsAsync(true);

    /// <summary>Writes count batches into partition as a service actor.</summary>
    internal static async Task AddEntriesAsync(
        AuditFixture tenant,
        string partition,
        int count
    )
    {
        using (
            tenant.Scope.RunAs(new AuditActor("job-1", AuditActorKind.Service))
        )
        {
            for (int index = 0; index < count; index++)
            {
                await using AuditTestContext context = tenant.CreateDbContext();
                context.Add(
                    new AuditBatch { Tenant = partition, Name = "B-" + index }
                );
                await context.SaveChangesAsync();
                tenant.Clock.Advance(TimeSpan.FromSeconds(1));
            }
        }
    }

    /// <summary>
    /// Database 1 holds s1.c-acme (3 entries), written through a router that
    /// places its contexts on index 1, as the partition guard requires;
    /// database 2 holds the legacy default chain (3 entries), written as a
    /// pre-upgrade single database host would, and a one-entry copy of
    /// s1.c-acme planted row by row, as someone with database access could,
    /// which a correct router never serves. Every chain is sealed with signer.
    /// </summary>
    internal static async Task<TestTenants> TenantDatabasesAsync(
        bool postgres,
        IAuditCheckpointSigner signer
    )
    {
        var tenants = new TestTenants(postgres);
        AuditFixture first = tenants.Tenants[1];
        AuditFixture second = tenants.Tenants[2];
        await first.InitializeAsync();
        await second.InitializeAsync();
        await AddEntriesAsync(first, "s1.c-acme", 3);
        await AddEntriesAsync(second, "default", 3);
        foreach (
            (AuditFixture tenant, string chainId) in new[]
            {
                (first, "Records:s1.c-acme"),
                (second, "Records:default"),
            }
        )
        {
            await new AuditChainSealer(
                tenant.Settings,
                signer,
                [],
                tenant.Clock
            ).SealAsync(tenant.Source, chainId, "sealer-a", default);
        }
        await PlantCopyAsync(first, second, "Records:s1.c-acme");
        return tenants;
    }

    /// <summary>
    /// Copies the first sealed entry of chainId and a head at it into
    /// target. Audit rows are not audited records, so the partition guard
    /// never sees them.
    /// </summary>
    internal static async Task PlantCopyAsync(
        AuditFixture source,
        AuditFixture target,
        string chainId
    )
    {
        await using AuditTestContext from = source.CreateDbContext();
        AuditSealRecord seal = await from.Set<AuditSealRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.ChainId == chainId && row.Sequence == 1);
        AuditEntryRecord entry = await from.Set<AuditEntryRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.Id == seal.EntryId);
        await using AuditTestContext to = target.CreateDbContext();
        to.AddRange(entry, seal);
        to.Add(
            new AuditChainHeadRecord
            {
                ChainId = chainId,
                Sequence = 1,
                ChainHash = seal.ChainHash,
            }
        );
        await to.SaveChangesAsync();
        Assert.Equal(
            1,
            await to.Set<AuditSealRecord>()
                .CountAsync(row => row.ChainId == chainId)
        );
    }

    /// <summary>The entries line count and the manifest of a JSON Lines bundle.</summary>
    internal static (int Entries, JsonElement Manifest) Bundle(byte[] body)
    {
        string[] lines = System
            .Text.Encoding.UTF8.GetString(body)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
        int entries = lines.Count(line =>
            line.StartsWith("{\"type\":\"entry\"", StringComparison.Ordinal)
        );
        using var manifest = JsonDocument.Parse(lines[^1]);
        return (entries, manifest.RootElement.Clone());
    }

    private static async Task ReachTenantDatabasesAsync(
        bool postgres,
        bool catalog = false
    )
    {
        using var signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        await using TestTenants tenants = await TenantDatabasesAsync(
            postgres,
            signer
        );
        if (catalog)
        {
            await tenants.UseCatalogAsync();
        }
        var recorder = new CollectingRecorder();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<ITenantDatabaseRouter>(tenants.Router);
        services.Configure<AuditPartitionOptions>(options =>
            options.PrefixedPartitionsOnly = true
        );
        services.AddSingleton<IAuditInspectionRecorder>(recorder);
        services.AddTasselliAuditExport(options =>
            options.PublicKeys = [.. signer.PublicKeys]
        );
        services.AddTasselliAuditTrail<AuditTestContext>();
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );

        // No IDbContextFactory<AuditTestContext>: resolving every source
        // succeeds, and only using the Records one says why it cannot.
        Assert.Null(provider.GetService<IDbContextFactory<AuditTestContext>>());
        IAuditChainSource registered = Assert.Single(
            provider.GetServices<IAuditChainSource>()
        );
        Assert.Contains(
            "IAuditChainSources",
            (
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    registered.ReadHeadAsync("Records:s1.c-acme", default)
                )
            ).Message
        );

        IAuditExporter exporter = provider.GetRequiredService<IAuditExporter>();
        IAuditChainSources sources =
            provider.GetRequiredService<IAuditChainSources>();
        AuditChainVerifier verifier =
            provider.GetRequiredService<AuditChainVerifier>();

        // The prefix names database 1, never the copy in database 2.
        using (var output = new MemoryStream())
        {
            AuditExportResult result = await exporter.ExportAsync(
                output,
                new AuditExportRequest(
                    "Records:s1.c-acme",
                    AuditExportFormat.JsonLines
                ),
                default
            );
            Assert.Equal(3, result.Entries);
            output.Position = 0;
            Assert.True(
                (
                    await verifier.VerifyBundleAsync(output, signer.PublicKeys)
                ).IsValid
            );
        }
        IAuditChainSource? routed = await sources.ForChainAsync(
            "Records:s1.c-acme",
            default
        );
        Assert.NotNull(routed);
        AuditVerificationReport report = await verifier.VerifySourceAsync(
            routed,
            "Records:s1.c-acme",
            signer.PublicKeys
        );
        Assert.True(report.IsValid);
        Assert.Equal(3, report.LastSequence);

        // An unprefixed chain names no database; an unknown index has none.
        Assert.Null(await sources.ForChainAsync("Records:default", default));
        // The catalog reads for an unknown index at most once a second.
        tenants.Advance(TimeSpan.FromSeconds(2));
        Assert.Null(await sources.ForChainAsync("Records:s9.c-acme", default));
        Assert.Null(await sources.ForChainAsync("Records:s01.c-acme", default));
        tenants.Advance(TimeSpan.FromSeconds(2));
        Assert.Null(
            await sources.ForDatabaseAsync("Records:default", 9, default)
        );

        // Legacy reach names the database.
        IAuditChainSource? legacy = await sources.ForDatabaseAsync(
            "Records:default",
            new TenantDatabase(2),
            default
        );
        Assert.NotNull(legacy);
        Assert.True(
            (
                await verifier.VerifySourceAsync(
                    legacy,
                    "Records:default",
                    signer.PublicKeys
                )
            ).IsValid
        );
        using (var output = new MemoryStream())
        {
            AuditExportResult result = await exporter.ExportAsync(
                output,
                new TenantDatabase(2),
                new AuditExportRequest(
                    "Records:default",
                    AuditExportFormat.JsonLines
                ),
                default
            );
            Assert.Equal(3, result.Entries);
            output.Position = 0;
            Assert.True(
                (
                    await verifier.VerifyBundleAsync(output, signer.PublicKeys)
                ).IsValid
            );
        }

        // A prefixed partition or an Access chain names its own source.
        foreach (
            string chainId in new[] { "Records:s1.c-acme", "Access:default" }
        )
        {
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        exporter.ExportAsync(
                            Stream.Null,
                            new TenantDatabase(1),
                            new AuditExportRequest(
                                chainId,
                                AuditExportFormat.JsonLines
                            ),
                            default
                        )
                    )
                ).Code
            );
        }
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            exporter.ExportAsync(
                Stream.Null,
                new AuditExportRequest(
                    "Records:default",
                    AuditExportFormat.JsonLines
                ),
                default
            )
        );
        Assert.Collection(
            recorder.Inspections,
            item => Assert.Equal("Records:s1.c-acme", item.ChainId),
            item =>
            {
                Assert.Equal("Records:default", item.ChainId);
                Assert.Equal((short)2, item.Database);
            }
        );
        Assert.Null(recorder.Inspections[0].Database);
    }

    private static async Task RecordNewInspectionCodesAsync(bool postgres)
    {
        await using var f = AccessChainFixture.WithContext(postgres);
        await f.InitializeAsync();
        var recorder = new EfAuditInspectionRecorder<AccessChainContext>(
            f,
            f.StateProtector,
            f.Clock
        );
        foreach (
            string code in new[]
            {
                AuditInspection.Revealed,
                AuditInspection.Viewed,
                AuditInspection.Retired,
                AuditInspection.Exported,
            }
        )
        {
            await recorder.RecordAsync(
                new AuditInspection(code, "Records:t1", 1, 9)
                {
                    Format = "JsonLines",
                    IncludesProtectedValues = code == AuditInspection.Revealed,
                    SubjectKey = "auditor-1",
                    Database = code == AuditInspection.Exported ? 2 : null,
                },
                default
            );
        }
        foreach (
            string code in new[]
            {
                "Audit.Deleted",
                "Audit.revealed",
                "Authentication.Verified",
            }
        )
        {
            await Assert.ThrowsAsync<ArgumentException>(async () =>
                await recorder.RecordAsync(
                    new AuditInspection(code, "Records:t1", 1, 9),
                    default
                )
            );
        }
        Assert.Equal(1, await f.CountAsync(AuditInspection.Revealed));
        Assert.Equal(1, await f.CountAsync(AuditInspection.Viewed));
        Assert.Equal(1, await f.CountAsync(AuditInspection.Retired));
        Assert.Equal(4, await f.SealAsync("Access:t1"));
        AuditFixture.Consistent(await f.VerifyAsync("Access:t1"));
        await using (AccessChainContext db = f.CreateDbContext())
        {
            Assert.Equal(
                ["Records:t1", "Records:t1", "Records:t1", "Records:t1@2"],
                (
                    await db.Set<AuthenticationAuditInspectionRecord>()
                        .Select(row => row.ChainId)
                        .ToListAsync()
                ).Order(StringComparer.Ordinal)
            );
        }
        // The sealed content reads the database back into the hashed details.
        await foreach (
            AuditChainItem item in f.Source.ReadSealedAsync(
                "Access:t1",
                1,
                long.MaxValue,
                default
            )
        )
        {
            JsonElement inspection = item.Content!.Value.GetProperty(
                "inspection"
            );
            Assert.Equal(
                "Records:t1",
                inspection.GetProperty("chainId").GetString()
            );
            Assert.Equal(
                item.Content.Value.GetProperty("eventCode").GetString()
                    == AuditInspection.Exported,
                inspection.TryGetProperty("database", out _)
            );
        }
    }

    private static async Task RefuseInvalidInspectionChainsAsync(bool postgres)
    {
        await using var f = AccessChainFixture.WithContext(postgres);
        await f.InitializeAsync();
        var recorder = new EfAuditInspectionRecorder<AccessChainContext>(
            f,
            f.StateProtector,
            f.Clock
        );
        // "Records:default@3" would otherwise read back as a reach of
        // database 3 that never happened.
        foreach (
            AuditInspection refused in new[]
            {
                new AuditInspection(
                    AuditInspection.Exported,
                    "Records:default@3",
                    1,
                    9
                ),
                new AuditInspection(
                    AuditInspection.Exported,
                    "Records:Default",
                    1,
                    9
                ),
                new AuditInspection(AuditInspection.Verified, "default", 1, 9),
                new AuditInspection(
                    AuditInspection.Exported,
                    "Records:default",
                    1,
                    9
                )
                {
                    Database = -1,
                },
            }
        )
        {
            Assert.Equal(
                AuditErrorCodes.InvalidPartition,
                (
                    await Assert.ThrowsAsync<AuditException>(async () =>
                        await recorder.RecordAsync(refused, default)
                    )
                ).Code
            );
        }
        Assert.Equal(0, await f.CountAsync(AuditInspection.Exported));
        Assert.Equal(0, await f.CountAsync(AuditInspection.Verified));

        // The rows of one chain: plain and with a database, never a chain
        // whose id only starts with the same text.
        foreach (
            (string chainId, short? database) in new (string, short?)[]
            {
                ("Records:t1", null),
                ("Records:t1", 2),
                ("Records:t10", null),
                ("Records:t10", 4),
                ("Records:t1-x", null),
            }
        )
        {
            await recorder.RecordAsync(
                new AuditInspection(AuditInspection.Exported, chainId, 1, 9)
                {
                    Database = database,
                },
                default
            );
        }
        await using AccessChainContext db = f.CreateDbContext();
        Assert.Equal(
            ["Records:t1", "Records:t1@2"],
            (
                await EfStrongAuthenticationStore<AccessChainContext>
                    .InspectionsOf(
                        db.Set<AuthenticationAuditInspectionRecord>(),
                        "Records:t1"
                    )
                    .Select(row => row.ChainId)
                    .ToListAsync()
            ).Order(StringComparer.Ordinal)
        );
    }

    private static ServiceProvider ExportServices(
        TestTenants? tenants,
        bool optIn,
        Action<IServiceCollection>? more = null
    )
    {
        var services = new ServiceCollection();
        services.AddLogging();
        if (tenants is not null)
        {
            services.AddSingleton<ITenantDatabaseRouter>(tenants.Router);
        }
        if (optIn)
        {
            services.Configure<AuditPartitionOptions>(options =>
                options.PrefixedPartitionsOnly = true
            );
        }
        services.AddTasselliAuditTrail<AuditTestContext>();
        services.AddTasselliAuditExport();
        more?.Invoke(services);
        return services.BuildServiceProvider(validateScopes: true);
    }

    private static AccessAuditContent InspectionContent(short? database) =>
        new(
            Guid.Parse("0192f1d2-3c4b-7a00-8000-000000000001"),
            "Access:default",
            638_000_000_000_000_000,
            new string('a', 64),
            new string('b', 64),
            AuditInspection.Exported,
            "auditor-1",
            null,
            null
        )
        {
            Inspection = new AccessInspectionDetails(
                "Records:default",
                1,
                9,
                "JsonLines",
                true,
                "auditor-1",
                null
            )
            {
                Database = database,
            },
        };

    private sealed class CollectingRecorder : IAuditInspectionRecorder
    {
        public List<AuditInspection> Inspections { get; } = [];

        public ValueTask RecordAsync(
            AuditInspection inspection,
            CancellationToken cancellationToken
        )
        {
            Inspections.Add(inspection);
            return ValueTask.CompletedTask;
        }
    }
}

/// <summary>
/// AuditFixture databases with indexes 1 and 2 behind a router; contexts
/// open with the fixture's options, no IDbContextFactory is registered.
/// </summary>
internal sealed class TestTenants : IAsyncDisposable
{
    public IReadOnlyDictionary<short, AuditFixture> Tenants { get; }

    private readonly bool _postgres;
    private CatalogTenants<AuditTestContext>? _catalog;

    public FakeTenantRouter Router { get; private set; }

    public TestTenants(bool postgres)
    {
        _postgres = postgres;
        Tenants = new Dictionary<short, AuditFixture>
        {
            // The router its writer sees knows database 1 only.
            [1] = new(postgres, tenants: true, register: services =>
                services.AddSingleton<ITenantDatabaseRouter>(
                    new FakeTenantRouter(1) { IndexOf = _ => new(1) }
                )
            ),
            [2] = new(postgres, tenants: true),
        };
        Router = new FakeTenantRouter(1, 2)
        {
            IndexOf = _ => new((short?)null),
            Open = (database, _, _) =>
                ValueTask.FromResult<DbContext>(
                    Tenants[database.Index].CreateDbContext()
                ),
        };
    }

    // Puts the two databases behind the catalog router, once they exist.
    public async Task UseCatalogAsync()
    {
        _catalog = await CatalogTenants<AuditTestContext>.CreateAsync(
            _postgres,
            Tenants.ToDictionary(
                pair => pair.Key,
                pair =>
                    (Func<AuditTestContext>)(() => pair.Value.CreateDbContext())
            )
        );
        Router = new FakeTenantRouter(_catalog.Router);
    }

    public void Advance(TimeSpan by) => _catalog?.Advance(by);

    public async ValueTask DisposeAsync()
    {
        if (_catalog is { } catalog)
        {
            await catalog.DisposeAsync();
        }
        foreach (AuditFixture tenant in Tenants.Values)
        {
            await tenant.DisposeAsync();
        }
    }
}
