using Fabricators.Application.Security.Detection;
using Fabricators.Detection;
using Fabricators.Detection.Crypto;
using Fabricators.Detection.EntityFrameworkCore;
using Fabricators.Detection.Signals;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

internal sealed class SignalTestContext(
    DbContextOptions<SignalTestContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.AddFoundationSecurityAlertTables();
}

internal sealed class NamedSink(string name) : ISecurityAlertSink
{
    public string Name { get; } = name;

    public Task DeliverAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    ) => Task.CompletedTask;
}

// The signal path over a SQLite file with the real crypto and codecs.
internal sealed class SignalFixture
    : IDbContextFactory<SignalTestContext>,
        IAsyncDisposable
{
    private readonly DbContextOptions<SignalTestContext> _contextOptions;

    public SignalFixture(
        Action<DetectionOptions>? configure = null,
        Func<ISecurityAlertSink[], ISecurityAlertRouter>? router = null,
        string[]? sinkNames = null,
        Action<DbContextOptionsBuilder<SignalTestContext>>? customize = null,
        ISignalStore? store = null
    )
    {
        Options = new DetectionOptions { Key = DetectionTestTime.Key(1) };
        configure?.Invoke(Options);
        Sinks = [.. (sinkNames ?? ["sink-a"]).Select(n => new NamedSink(n))];
        Crypto = new DetectionCrypto(Options.Key, Options.BucketSize);
        DbContextOptionsBuilder<SignalTestContext> builder =
            new DbContextOptionsBuilder<SignalTestContext>().UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        customize?.Invoke(builder);
        _contextOptions = builder.Options;
        using (SignalTestContext context = CreateDbContext())
        {
            context.Database.EnsureCreated();
        }
        IOptions<DetectionOptions> wrapped =
            Microsoft.Extensions.Options.Options.Create(Options);
        Writer = new SecuritySignalWriter(wrapped);
        Admission = new AlertAdmission(
            Crypto,
            router?.Invoke(Sinks) ?? new DefaultAlertRouter(Sinks),
            Sinks,
            wrapped,
            NullLogger<AlertAdmission>.Instance
        );
        Store = new EfSignalStore<SignalTestContext>(
            this,
            Crypto,
            SignalCodec,
            AlertCodec,
            Admission,
            wrapped,
            Clock,
            NullLogger<EfSignalStore<SignalTestContext>>.Instance
        );
        Flush = new SignalFlushService(
            Writer,
            store ?? Store,
            wrapped,
            Clock,
            Sinks,
            NullLogger<SignalFlushService>.Instance
        );
        Eraser = new EfSecuritySignalEraser<SignalTestContext>(
            this,
            Crypto,
            SignalCodec,
            AlertCodec,
            wrapped,
            Clock
        );
        Retention = new SignalRetentionService<SignalTestContext>(
            this,
            wrapped,
            Clock,
            NullLogger<SignalRetentionService<SignalTestContext>>.Instance
        );
    }

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "foundation-signals-" + Guid.NewGuid().ToString("N") + ".db"
        );

    public DetectionOptions Options { get; }

    public TestClock Clock { get; } = DetectionTestTime.Clock();

    public NamedSink[] Sinks { get; }

    public DetectionCrypto Crypto { get; }

    public SignalPlaintextCodec SignalCodec { get; } = new();

    public AlertPlaintextCodec AlertCodec { get; } = new();

    public SecuritySignalWriter Writer { get; }

    public AlertAdmission Admission { get; }

    public EfSignalStore<SignalTestContext> Store { get; }

    public SignalFlushService Flush { get; }

    public EfSecuritySignalEraser<SignalTestContext> Eraser { get; }

    public SignalRetentionService<SignalTestContext> Retention { get; }

    public long Hour => AlertKeys.HourStart(Clock.GetUtcNow().UtcTicks);

    public SignalTestContext CreateDbContext() => new(_contextOptions);

    // Queues the signals and flushes them.
    public async Task<int> WriteAsync(params SecuritySignal[] signals)
    {
        foreach (SecuritySignal signal in signals)
        {
            Assert.True(Writer.TryWrite(signal));
        }
        int written = 0;
        int step;
        while ((step = await Flush.FlushOnceAsync()) > 0)
        {
            written += step;
        }
        return written;
    }

    public SecuritySignal Signal(
        string rule = "test.rule",
        SecuritySeverity severity = SecuritySeverity.High,
        string? source = null,
        string? placement = null,
        Guid? decoy = null,
        string? subject = null,
        string? actor = null,
        string? detail = null,
        bool drill = false,
        Guid? run = null,
        DateTimeOffset? at = null
    ) =>
        new(Guid.NewGuid(), rule, severity, at ?? Clock.GetUtcNow())
        {
            SourcePartition = source,
            PlacementKey = placement,
            DecoyEntryId = decoy,
            SubjectKey = subject,
            ActorKey = actor,
            Detail = detail,
            Drill = drill,
            DrillRunId = run,
        };

    public async Task<List<SecuritySignalRecord>> SignalRowsAsync()
    {
        await using SignalTestContext context = CreateDbContext();
        return await context
            .Set<SecuritySignalRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task<List<SecurityAlertMarkerRecord>> MarkersAsync()
    {
        await using SignalTestContext context = CreateDbContext();
        return await context
            .Set<SecurityAlertMarkerRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task<List<SecurityAlertDeliveryRecord>> DeliveryRowsAsync()
    {
        await using SignalTestContext context = CreateDbContext();
        return await context
            .Set<SecurityAlertDeliveryRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public SecuritySignal Open(SecuritySignalRecord row) =>
        SignalCodec.Decode(
            Crypto.Unseal(DetectionTableNames.Signals, row.Id, row.Sealed)
        );

    public SecurityAlert Open(SecurityAlertDeliveryRecord row) =>
        AlertCodec.Decode(
            Crypto.Unseal(DetectionTableNames.Deliveries, row.Id, row.Sealed)
        );

    public async Task<List<SecuritySignal>> SignalsAsync() =>
        [.. (await SignalRowsAsync()).Select(Open)];

    public async Task<List<SecurityAlert>> AlertsAsync() =>
        [
            .. (await DeliveryRowsAsync())
                .Select(Open)
                .OrderBy(alert => alert.FirstSeenAt)
                .ThenBy(alert => alert.Rule, StringComparer.Ordinal),
        ];

    // The counter of one cap class in the current hour.
    public async Task<int?> CapCountAsync(
        string capClass,
        string? severity,
        string? value
    )
    {
        string key = severity is null
            ? Crypto.MarkerKey("cap", [capClass, value!], Hour)
            : Crypto.MarkerKey("cap", [capClass, severity, value!], Hour);
        return (await MarkersAsync())
            .Where(marker => marker.Key == key)
            .Select(marker => (int?)marker.Count)
            .SingleOrDefault();
    }

    public ValueTask DisposeAsync()
    {
        Crypto.Dispose();
        foreach (string file in new[] { Path, Path + "-wal", Path + "-shm" })
        {
            try
            {
                File.Delete(file);
            }
            catch (IOException)
            {
                // A leftover temp file is harmless.
            }
        }
        return ValueTask.CompletedTask;
    }
}
