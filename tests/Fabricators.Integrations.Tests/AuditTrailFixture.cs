using System.Collections.Immutable;
using System.Security.Cryptography;
using Fabricators.Application.Auditing;
using Fabricators.Application.Security.Secrets;
using Fabricators.Auditing;
using Fabricators.Auditing.EntityFrameworkCore;
using Fabricators.Security.DataProtection;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Integrations.Tests;

[AuditedRecord]
internal sealed class AuditBatch
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Tenant { get; set; } = "t1";
    public string Name { get; set; } = "";
    public int Quantity { get; set; }
    public string? Secret { get; set; }
    public string? Note { get; set; }
    public AuditAddress? Address { get; set; }
    public List<AuditLine> Lines { get; set; } = [];
    public Guid Version { get; set; } = Guid.NewGuid();
}

internal sealed class AuditAddress
{
    public string City { get; set; } = "";
    public string Street { get; set; } = "";
}

internal sealed class AuditLine
{
    public Guid Id { get; set; }
    public string Sku { get; set; } = "";
    public int Count { get; set; }
}

[AuditedRecord]
internal sealed class AuditRelease
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Tenant { get; set; } = "t1";
    public string Title { get; set; } = "";
    public Guid Version { get; set; } = Guid.NewGuid();
}

[AuditedRecord]
internal sealed class AuditCounter
{
    public int Id { get; set; }
    public string Tenant { get; set; } = "t1";
    public string Name { get; set; } = "";
    public Guid Version { get; set; } = Guid.NewGuid();
}

[AuditedRecord]
internal sealed class AuditSite
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public AuditSpot Spot { get; set; } = new();
    public Guid Version { get; set; } = Guid.NewGuid();
}

internal sealed class AuditSpot
{
    public string City { get; set; } = "";
}

// A hierarchy: the attribute and the settings sit on the base type only.
[AuditedRecord]
internal class AuditDocument
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Title { get; set; } = "";
    public Guid Version { get; set; } = Guid.NewGuid();
}

internal sealed class AuditInvoice : AuditDocument
{
    public int Amount { get; set; }
}

internal sealed class AuditNote
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Text { get; set; } = "";
}

internal sealed class AuditTestContext(
    DbContextOptions<AuditTestContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyFoundationAuditTables();
        modelBuilder.Entity<AuditBatch>(batch =>
        {
            batch.ToTable("batches");
            batch.Property(row => row.Version).IsConcurrencyToken();
            batch.OwnsOne(row => row.Address);
            batch.OwnsMany(
                row => row.Lines,
                line =>
                {
                    line.ToTable("batch_lines");
                    line.HasKey(row => row.Id);
                    line.Property(row => row.Id).ValueGeneratedOnAdd();
                }
            );
            batch.IsAuditedRecord(options =>
                options
                    .EntityType("batch")
                    .Exclude(row => row.Secret)
                    .Protect(row => row.Note)
            );
        });
        modelBuilder.Entity<AuditRelease>(release =>
        {
            release.ToTable("releases");
            release.Property(row => row.Version).IsConcurrencyToken();
            release.IsAuditedRecord(options =>
                options
                    .EntityType("release")
                    .ReasonRequired(AuditReasonRequirement.Always)
            );
        });
        modelBuilder.Entity<AuditCounter>(counter =>
        {
            counter.ToTable("counters");
            counter.Property(row => row.Version).IsConcurrencyToken();
            counter.IsAuditedRecord(options => options.EntityType("counter"));
        });
        modelBuilder.Entity<AuditSite>(site =>
        {
            site.ToTable("sites");
            site.Property(row => row.Version).IsConcurrencyToken();
            site.ComplexProperty(row => row.Spot);
            site.IsAuditedRecord(options => options.EntityType("site"));
        });
        modelBuilder.Entity<AuditDocument>(document =>
        {
            document.ToTable("documents");
            document.Property(row => row.Version).IsConcurrencyToken();
            document.IsAuditedRecord(options => options.EntityType("document"));
        });
        modelBuilder.Entity<AuditInvoice>();
        modelBuilder.Entity<AuditNote>().ToTable("notes");
    }
}

// Partition from the record's Tenant; the actor's context key is its tenant.
internal sealed class TenantPartitionResolver : IAuditPartitionResolver
{
    public ValueTask<string> ResolveAsync(
        AuditPartitionRequest request,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult(
            request.Values?.GetValueOrDefault("Tenant") as string ?? "default"
        );

    public ValueTask<string?> ResolveActorPartitionAsync(
        AuditActor actor,
        string? actorContextKey,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(actorContextKey);
}

// SQLite by default; PostgreSQL through FOUNDATION_TEST_POSTGRES.
internal sealed class AuditFixture
    : IDbContextFactory<AuditTestContext>,
        IAsyncDisposable
{
    public static readonly DateTimeOffset Start = new(
        2026,
        11,
        23,
        9,
        0,
        0,
        TimeSpan.Zero
    );

    public static readonly AuditActor Staff = new(
        "staff-1",
        AuditActorKind.User
    )
    {
        DisplayName = "Ada Staff",
        ContextKey = "t1",
    };

    private readonly DbContextOptions<AuditTestContext> _options;

    public static ISecretProtector Protector { get; } =
        new DataProtectionSecretProtector(
            new EphemeralDataProtectionProvider()
        );

    public bool Postgres { get; }

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "foundation-audit-" + Guid.NewGuid().ToString("N") + ".db"
        );

    public TestClock Clock { get; } = new(Start);

    public ServiceProvider Services { get; }

    public PemAuditCheckpointSigner Signer { get; }

    public AuditSealerSettings Settings { get; }

    public EfRecordsChainSource<AuditTestContext> Source { get; }

    public IAuditScope Scope => Services.GetRequiredService<IAuditScope>();

    public IAuditTrail Trail => Services.GetRequiredService<IAuditTrail>();

    public AuditFixture(
        bool postgres = false,
        Action<AuditTrailOptions>? configure = null,
        bool tenants = false,
        long checkpointEvery = 3
    )
    {
        Postgres = postgres;
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(Clock);
        services.AddSingleton<ISecretProtector>(Protector);
        if (tenants)
        {
            services.AddSingleton<
                IAuditPartitionResolver,
                TenantPartitionResolver
            >();
        }
        services.AddFoundationAuditTrail<AuditTestContext>(configure);
        Services = services.BuildServiceProvider(validateScopes: true);
        var options = new DbContextOptionsBuilder<AuditTestContext>();
        if (postgres)
        {
            var builder = new Npgsql.NpgsqlConnectionStringBuilder(
                Environment.GetEnvironmentVariable("FOUNDATION_TEST_POSTGRES")
                    ?? throw new InvalidOperationException(
                        "A disposable PostgreSQL test server is required."
                    )
            )
            {
                Database = "foundation_audit_" + Guid.NewGuid().ToString("N"),
                IncludeErrorDetail = false,
            };
            options.UseNpgsql(builder.ConnectionString);
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        _options = options.UseFoundationAuditTrail(Services).Options;
        Signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions { Keys = [new("k1", Pem())] }
        );
        Settings = new AuditSealerSettings
        {
            BatchSize = (int)checkpointEvery,
            CheckpointEvery = checkpointEvery,
        };
        Source = new EfRecordsChainSource<AuditTestContext>(this);
    }

    public static string Pem()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportECPrivateKeyPem();
    }

    public AuditTestContext CreateDbContext() => new(_options);

    public PooledDbContextFactory<AuditTestContext> PooledFactory() =>
        new(_options);

    public async Task InitializeAsync()
    {
        await using AuditTestContext context = CreateDbContext();
        await context.Database.EnsureCreatedAsync();
    }

    public AuditChainSealer Sealer(
        IEnumerable<IAuditCheckpointAnchor>? anchors = null
    ) => new(Settings, Signer, anchors ?? [], Clock);

    public Task<long> SealAsync(string chainId = "Records:default") =>
        Sealer().SealAsync(Source, chainId, "sealer-a", CancellationToken.None);

    /// <summary>Signs a checkpoint at the head now; null when refused.</summary>
    public Task<AuditCheckpoint?> SignHeadAsync(
        string chainId = "Records:default"
    ) =>
        new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 1 },
            Signer,
            [],
            Clock
        ).CheckpointAsync(Source, chainId, CancellationToken.None);

    public Task<AuditVerificationReport> VerifyAsync(
        string chainId = "Records:default",
        ImmutableArray<AuditCheckpoint> trusted = default
    ) =>
        new AuditChainVerifier([]).VerifySourceAsync(
            Source,
            chainId,
            Signer.PublicKeys,
            new AuditVerificationOptions
            {
                TrustedCheckpoints = trusted.IsDefault ? [] : trusted,
            }
        );

    /// <summary>
    /// Asserts the chain is consistent; only the unsigned tail after the last
    /// checkpoint may be reported, as Unauthenticated.
    /// </summary>
    public static void Consistent(AuditVerificationReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        Assert.All(report.Issues, issue =>
            Assert.Equal(AuditVerificationIssueKind.Unauthenticated, issue.Kind)
        );
    }

    /// <summary>Saves one batch per name as the staff actor.</summary>
    public async Task<List<Guid>> AddBatchesAsync(params string[] names)
    {
        var ids = new List<Guid>();
        using (Scope.RunAs(Staff))
        {
            foreach (string name in names)
            {
                await using AuditTestContext context = CreateDbContext();
                var batch = new AuditBatch { Name = name };
                context.Add(batch);
                await context.SaveChangesAsync();
                ids.Add(batch.Id);
                Clock.Advance(TimeSpan.FromSeconds(1));
            }
        }
        return ids;
    }

    public async Task<List<AuditEntryRecord>> EntriesAsync()
    {
        await using AuditTestContext context = CreateDbContext();
        return await context
            .Set<AuditEntryRecord>()
            .OrderBy(row => row.RecordedUtcTicks)
            .ThenBy(row => row.Id)
            .ToListAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (Postgres)
        {
            await using AuditTestContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        await Services.DisposeAsync();
        Signer.Dispose();
        if (!Postgres && File.Exists(Path))
        {
            File.Delete(Path);
        }
    }
}
