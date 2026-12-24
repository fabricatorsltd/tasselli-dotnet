using System.Collections.Immutable;
using System.Data.Common;
using System.Globalization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// One database with the operation tables, audit_retirements and the access
// chain tables, so Audit.Retired lands in the same file the test inspects.
internal sealed class RetentionContext(
    DbContextOptions<RetentionContext> options
) : AccessChainContextBase(options, false)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder.ApplyTasselliAuditRetirements();
        // For the databases of the tenants behind the catalog router.
        modelBuilder.ApplyTasselliTenantIdentity();
    }
}

// Throws on the Nth DELETE statement, as a crash of the retention host would
// end the run there.
internal sealed class DeleteCrash : DbCommandInterceptor
{
    // The access sealer deletes access_pending rows; only retention's
    // deletes count.
    private static readonly string[] RetentionTables =
    [
        "audit_pending",
        "audit_seals",
        "audit_entries",
        "audit_checkpoints",
    ];

    private int _deletes;

    public int FailAt { get; set; }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            FailAt > 0
            && command
                .CommandText.TrimStart()
                .StartsWith("DELETE", StringComparison.OrdinalIgnoreCase)
            && RetentionTables.Any(table =>
                command.CommandText.Contains(table, StringComparison.Ordinal)
            )
            && Interlocked.Increment(ref _deletes) == FailAt
        )
        {
            throw new InvalidOperationException("Simulated crash.");
        }
        return base.NonQueryExecutingAsync(
            command,
            eventData,
            result,
            cancellationToken
        );
    }
}

// Records through the EF recorder, then seals the access chain at once with
// the access sealer's own clock, which may differ from the retention host's.
internal sealed class SealingRecorder(
    IAuditInspectionRecorder inner,
    Func<AuditInspection, Task> seal
) : IAuditInspectionRecorder
{
    public bool Seals { get; set; } = true;

    public async ValueTask RecordAsync(
        AuditInspection inspection,
        CancellationToken cancellationToken
    )
    {
        await inner.RecordAsync(inspection, cancellationToken);
        if (Seals)
        {
            await seal(inspection);
        }
    }
}

// A receipt "ts:<ticks>" attests that time; anything else attests nothing.
internal sealed class TicksReceiptTime : IAuditReceiptTime
{
    public DateTimeOffset? ReceiptTime(AuditRetirement retirement) =>
        retirement.ExternalReceipt is { } receipt
        && receipt.StartsWith("ts:", StringComparison.Ordinal)
        && long.TryParse(
            receipt[3..],
            NumberStyles.None,
            CultureInfo.InvariantCulture,
            out long ticks
        )
            ? new DateTimeOffset(ticks, TimeSpan.Zero)
            : null;
}

internal sealed class TicksAnchor(TimeProvider clock) : IAuditCheckpointAnchor
{
    public ValueTask<string?> AnchorAsync(
        AuditCheckpoint checkpoint,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<string?>(null);

    public ValueTask<string?> AnchorRetirementAsync(
        AuditRetirement retirement,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult<string?>(
            "ts:"
                + clock
                    .GetUtcNow()
                    .UtcTicks.ToString(CultureInfo.InvariantCulture)
        );
}

internal sealed class AuditRetentionFixture
    : IDbContextFactory<RetentionContext>,
        IAsyncDisposable
{
    public const string Chain = "Records:default";
    public const string AccessChain = "Access:default";

    public static readonly TimeSpan Year = TimeSpan.FromDays(365);

    private readonly DbContextOptions<RetentionContext> _options;
    private readonly AuditChainSealer _accessSealer;
    private int _written;

    public bool Postgres { get; }

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-retention-" + Guid.NewGuid().ToString("N") + ".db"
        );

    public TestClock Clock { get; }

    // The access sealer's clock: the seal time of Audit.Retired.
    public TestClock AccessClock { get; }

    public DeleteCrash Crash { get; } = new();

    public PemAuditCheckpointSigner Signer { get; }

    public AuditRetentionOptions Options { get; }

    public EfRecordsChainSource<RetentionContext> Source { get; }

    public EfAccessChainSource<RetentionContext> Access { get; }

    public SealingRecorder Recorder { get; }

    public List<IAuditCheckpointAnchor> Anchors { get; } = [];

    public ImmutableArray<AuditPublicKey> RetentionKeys
    {
        get
        {
            using var keys = new PemAuditCheckpointSigner(Options.Signing);
            return keys.PublicKeys;
        }
    }

    public ImmutableDictionary<string, TimeSpan> MinimumRetention =>
        Options.EffectiveMinimumRetention();

    public AuditRetentionFixture(
        bool postgres = false,
        DateTimeOffset? start = null
    )
    {
        Postgres = postgres;
        Clock = new(start ?? AuditFixture.Start);
        AccessClock = new(start ?? AuditFixture.Start);
        var options = new DbContextOptionsBuilder<RetentionContext>();
        if (postgres)
        {
            TestServer.Use(options, "retention");
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        _options = options.AddInterceptors(Crash).Options;
        Signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        Options = new AuditRetentionOptions
        {
            Signing = new AuditCheckpointSigningOptions
            {
                Keys = [new("r1", AuditFixture.Pem())],
            },
            Classes = new(StringComparer.Ordinal) { [""] = Year },
            CheckpointKeys = Signer.PublicKeys,
            AttestationTimeout = TimeSpan.FromSeconds(2),
            AttestationPollInterval = TimeSpan.FromMilliseconds(20),
            DeleteBatchSize = 2,
        };
        Source = new(this);
        Access = new(this);
        _accessSealer = new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 1000 },
            Signer,
            [],
            AccessClock
        );
        Recorder = new SealingRecorder(
            new EfAuditInspectionRecorder<RetentionContext>(
                this,
                new DataProtectionAuthenticationStateProtector(
                    new EphemeralDataProtectionProvider()
                ),
                Clock
            ),
            _ => SealAccessAsync()
        );
    }

    public RetentionContext CreateDbContext() => new(_options);

    public async Task InitializeAsync()
    {
        await using RetentionContext context = CreateDbContext();
        await context.Database.EnsureCreatedAsync();
    }

    public AuditRetention Retention(
        ILogger<AuditRetention>? logger = null,
        ITenantDatabaseRouter? router = null,
        AuditVerificationKeys? keys = null,
        IAuditRetirementArchive? archive = null
    ) =>
        new(
            Microsoft.Extensions.Options.Options.Create(Options),
            router
                ?? new SingleTenantDatabaseRouter<RetentionContext>(
                    this,
                    null,
                    this,
                    NullLogger.Instance
                ),
            [Access],
            [Recorder],
            Clock,
            logger ?? NullLogger<AuditRetention>.Instance,
            Anchors,
            keys,
            archive
        );

    /// <summary>The built-in capture policy over this database.</summary>
    public ChainAuditCapturePolicy CapturePolicy() =>
        new(
            new SingleTenantDatabaseRouter<RetentionContext>(
                this,
                null,
                this,
                NullLogger.Instance
            ),
            new AuditCaptureCache(),
            Clock,
            Microsoft.Extensions.Options.Options.Create(
                new AuditCapturePolicyOptions()
            ),
            Microsoft.Extensions.Options.Options.Create(
                new AuditPartitionOptions()
            )
        );

    public async Task<(AuditRetirement? Retired, bool Refused)> RetireAsync()
    {
        using AuditRetention retention = Retention();
        return await retention.RetireAsync(
            Source,
            Chain,
            CancellationToken.None
        );
    }

    /// <summary>Signs a checkpoint at the head now.</summary>
    public Task<AuditCheckpoint?> SignHeadAsync() =>
        new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 1 },
            Signer,
            [],
            Clock
        ).CheckpointAsync(Source, Chain, CancellationToken.None);

    /// <summary>
    /// Writes count entries one hour apart and seals them, with a signed
    /// checkpoint every checkpointEvery entries.
    /// </summary>
    public async Task WriteAndSealAsync(int count, long checkpointEvery = 3) =>
        await WriteAndSealAsync(count, checkpointEvery, null);

    /// <summary>
    /// As WriteAndSealAsync; entry n (1-based in this call) is a capture
    /// switch when switches names it; adjust can change entry n before it is
    /// hashed.
    /// </summary>
    public async Task WriteAndSealAsync(
        int count,
        long checkpointEvery,
        IReadOnlyDictionary<int, (string Pattern, bool Enabled)>? switches,
        Action<int, AuditEntryRecord>? adjust = null
    )
    {
        var sealer = new AuditChainSealer(
            new AuditSealerSettings
            {
                BatchSize = (int)checkpointEvery,
                CheckpointEvery = checkpointEvery,
                CheckpointInterval = TimeSpan.FromDays(10_000),
            },
            Signer,
            [],
            Clock
        );
        for (int index = 0; index < count; index++)
        {
            await using (RetentionContext context = CreateDbContext())
            {
                var entry = new AuditEntryRecord
                {
                    Id = Guid.CreateVersion7(),
                    ChainId = Chain,
                    RecordedUtcTicks = Clock.GetUtcNow().UtcTicks,
                    Stream = AuditStream.Records,
                    Action = AuditAction.Modified,
                    EntityType = "batch",
                    EntityKey =
                        "[\"b-"
                        + (++_written).ToString(CultureInfo.InvariantCulture)
                        + "\"]",
                    PerformedByKey = "staff-1",
                    ActorKind = AuditActorKind.User,
                    TransactionId = Guid.NewGuid(),
                    PayloadVersion = 1,
                    Payload = "[]",
                };
                if (
                    switches is not null
                    && switches.TryGetValue(
                        index + 1,
                        out (string Pattern, bool Enabled) item
                    )
                )
                {
                    entry.EntityType = AuditCaptureSwitches.EntityType;
                    entry.EntityKey = AuditCaptureSwitches.KeyOf(item.Pattern);
                    entry.Payload =
                        "[{\"name\":\"enabled\",\"new\":"
                        + (item.Enabled ? "true" : "false")
                        + "}]";
                }
                adjust?.Invoke(index + 1, entry);
                entry.ContentHash = entry.ToContent().ComputeHash();
                context.Add(entry);
                context.Add(
                    new AuditPendingRecord
                    {
                        EntryId = entry.Id,
                        ChainId = Chain,
                        RecordedUtcTicks = entry.RecordedUtcTicks,
                    }
                );
                await context.SaveChangesAsync();
            }
            await sealer.SealAsync(
                Source,
                Chain,
                "sealer",
                CancellationToken.None
            );
            Clock.Advance(TimeSpan.FromHours(1));
            AccessClock.Advance(TimeSpan.FromHours(1));
        }
    }

    /// <summary>Writes one entry with its pending row and does not seal it.</summary>
    public async Task<Guid> WriteUnsealedAsync()
    {
        await using RetentionContext context = CreateDbContext();
        var entry = new AuditEntryRecord
        {
            Id = Guid.CreateVersion7(),
            ChainId = Chain,
            RecordedUtcTicks = Clock.GetUtcNow().UtcTicks,
            Stream = AuditStream.Records,
            Action = AuditAction.Modified,
            EntityType = "batch",
            EntityKey = "[\"pending\"]",
            PerformedByKey = "staff-1",
            ActorKind = AuditActorKind.User,
            TransactionId = Guid.NewGuid(),
            PayloadVersion = 1,
            Payload = "[]",
        };
        entry.ContentHash = entry.ToContent().ComputeHash();
        context.AddRange(
            entry,
            new AuditPendingRecord
            {
                EntryId = entry.Id,
                ChainId = Chain,
                RecordedUtcTicks = entry.RecordedUtcTicks,
            }
        );
        await context.SaveChangesAsync();
        return entry.Id;
    }

    public Task SealAccessAsync() =>
        _accessSealer.SealAsync(
            Access,
            AccessChain,
            "access-sealer",
            CancellationToken.None
        );

    /// <summary>Moves both clocks: the retention host and the access sealer.</summary>
    public void Advance(TimeSpan by)
    {
        Clock.Advance(by);
        AccessClock.Advance(by);
    }

    public Task<AuditVerificationReport> VerifyAsync(
        Func<AuditVerificationOptions, AuditVerificationOptions>? adjust = null,
        TimeProvider? clock = null
    )
    {
        var options = new AuditVerificationOptions
        {
            RetentionKeys = RetentionKeys,
            MinimumRetention = MinimumRetention,
            AccessSource = Access,
        };
        return new AuditChainVerifier([], clock ?? Clock).VerifySourceAsync(
            Source,
            Chain,
            Signer.PublicKeys,
            adjust is null ? options : adjust(options)
        );
    }

    public async Task<string> ExportAsync(
        long? fromSequence = null,
        long? toSequence = null
    )
    {
        var exporter = new AuditExporter([Source], [], Clock, Signer);
        using var output = new MemoryStream();
        await exporter.ExportAsync(
            output,
            new AuditExportRequest(Chain, AuditExportFormat.JsonLines)
            {
                FromSequence = fromSequence,
                ToSequence = toSequence,
            },
            CancellationToken.None
        );
        return System.Text.Encoding.UTF8.GetString(output.ToArray());
    }

    public async Task<int> CountAsync<T>()
        where T : class
    {
        await using RetentionContext context = CreateDbContext();
        return await context.Set<T>().CountAsync();
    }

    public async Task<List<AuthenticationAuditRecord>> RetiredEventsAsync()
    {
        await using RetentionContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .Where(row => row.EventCode == AuditInspection.Retired)
            .ToListAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (Postgres)
        {
            await using RetentionContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        Signer.Dispose();
        if (!Postgres && File.Exists(Path))
        {
            File.Delete(Path);
        }
    }
}
