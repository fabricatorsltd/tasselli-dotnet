using System.Collections.Concurrent;
using System.Data.Common;
using System.Diagnostics;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;
using Tasselli.Observability;
using Tasselli.Observability.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

internal sealed class ProbeItem
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public int Count { get; set; }
}

internal sealed class ProbeContext(DbContextOptions<ProbeContext> options)
    : DbContext(options)
{
    public DbSet<ProbeItem> Items => Set<ProbeItem>();
}

// A SQLite or test server database with the same schema, so one case runs on
// each provider.
internal sealed class ProbeDatabase : IAsyncDisposable
{
    public const string Secret = "tasselli-secret-value";

    private readonly SqliteConnection? sqlite;
    private readonly string? server;

    public bool IsServer => server is not null;

    public string System =>
        !IsServer ? "sqlite"
        : TestServer.UsesSqlServer ? "microsoft.sql_server"
        : "postgresql";

    public string ExceptionType =>
        !IsServer ? "SqliteException"
        : TestServer.UsesSqlServer ? "SqlException"
        : "PostgresException";

    // A command that fails with a message that quotes Secret.
    public string FailingSql =>
        !IsServer
            ? "INSERT INTO \"no_such_table_" + Secret + "\" (a) VALUES (1)"
        : TestServer.UsesSqlServer ? "SELECT CONVERT(int, '" + Secret + "')"
        : "SELECT '" + Secret + "'::uuid";

    private ProbeDatabase(SqliteConnection? sqlite, string? server)
    {
        this.sqlite = sqlite;
        this.server = server;
    }

    public static ProbeDatabase Sqlite()
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        return new ProbeDatabase(connection, null);
    }

    public static ProbeDatabase Server() =>
        new(null, TestServer.ConnectionString(TestServer.NewDatabase("obs")));

    // SQLite only: a tasselli_probe() SQL function that runs inside the
    // driver call, where a driver would start its span.
    public void OnDriverCall(Action call) =>
        sqlite!.CreateFunction("tasselli_probe", () =>
        {
            call();
            return 1;
        });

    public ProbeContext Create(params IInterceptor[] interceptors)
    {
        var builder = new DbContextOptionsBuilder<ProbeContext>();
        if (sqlite is not null)
        {
            builder.UseSqlite(sqlite);
        }
        else
        {
            TestServer.UseConnection(builder, server!);
        }
        builder.UseTasselliDatabaseTracing().AddInterceptors(interceptors);
        return new ProbeContext(builder.Options);
    }

    // Three rows, created before any listener runs.
    public async Task<ProbeContext> SeedAsync(
        params IInterceptor[] interceptors
    )
    {
        ProbeContext db = Create(interceptors);
        await db.Database.EnsureCreatedAsync();
        db.Items.AddRange(
            new ProbeItem { Name = "a", Count = 1 },
            new ProbeItem { Name = "b", Count = 2 },
            new ProbeItem { Name = "c", Count = 3 }
        );
        await db.SaveChangesAsync();
        return db;
    }

    public async ValueTask DisposeAsync()
    {
        if (sqlite is not null)
        {
            await sqlite.DisposeAsync();
            return;
        }
        await using ProbeContext db = Create();
        await db.Database.EnsureDeletedAsync();
    }
}

// Cancels a token once the SELECT 7 command has started, so the
// provider sees a token that is already cancelled mid-command.
internal sealed class CancelOnExecuting(CancellationTokenSource source)
    : DbCommandInterceptor
{
    public override async ValueTask<
        InterceptionResult<int>
    > NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        if (command.CommandText == "SELECT 7")
        {
            await source.CancelAsync();
        }
        return result;
    }
}

// Every activity of the named sources, started and stopped.
internal sealed class SpanLog : IDisposable
{
    private readonly ActivityListener listener;
    private readonly ConcurrentQueue<Activity> started = new();
    private readonly ConcurrentQueue<Activity> stopped = new();

    public IReadOnlyCollection<Activity> Started => started;

    public IReadOnlyCollection<Activity> Stopped => stopped;

    public SpanLog(params string[] sources)
    {
        listener = new ActivityListener
        {
            ShouldListenTo = source => sources.Contains(source.Name),
            Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStarted = started.Enqueue,
            ActivityStopped = stopped.Enqueue,
        };
        ActivitySource.AddActivityListener(listener);
    }

    public Activity[] From(string source) =>
        [.. stopped.Where(x => x.Source.Name == source)];

    public void Dispose() => listener.Dispose();
}

internal sealed record SpanSnapshot(
    string Source,
    string Name,
    ActivityStatusCode Status,
    string? StatusDescription,
    Dictionary<string, object?> Tags,
    string[] Events,
    string SpanId,
    string ParentSpanId,
    string TraceId,
    string TraceState,
    string[] Links
)
{
    public string Kind { get; init; } = "";

    // The attributes of each event, which Strings() does not cover.
    public Dictionary<string, object?>[] EventTags { get; init; } = [];

    public static SpanSnapshot Of(Activity activity) =>
        new(
            activity.Source.Name,
            activity.DisplayName,
            activity.Status,
            activity.StatusDescription,
            activity.TagObjects.ToDictionary(x => x.Key, x => x.Value),
            [.. activity.Events.Select(x => x.Name)],
            activity.SpanId.ToString(),
            activity.ParentSpanId.ToString(),
            activity.TraceId.ToString(),
            activity.TraceStateString ?? "",
            [
                .. activity.Links.SelectMany(x =>
                    new[]
                    {
                        x.Context.TraceId.ToString(),
                        x.Context.SpanId.ToString(),
                        x.Context.TraceState ?? "",
                    }
                ),
            ]
        )
        {
            Kind = activity.Kind.ToString(),
            EventTags =
            [
                .. activity.Events.Select(x =>
                    x.Tags.ToDictionary(tag => tag.Key, tag => tag.Value)
                ),
            ],
        };

    // Every string the OTLP exporter sends. It names the span with
    // DisplayName; the OperationName the SDK set from the caller's text is
    // not sent.
    public IEnumerable<string> Strings() =>
        new[]
        {
            Name,
            StatusDescription ?? "",
            TraceId,
            SpanId,
            ParentSpanId,
            TraceState,
        }
            .Concat(Tags.Keys)
            .Concat(Tags.Values.Select(x => x?.ToString() ?? ""))
            .Concat(Events)
            .Concat(Links);
}

internal sealed record MetricSnapshot(
    string Meter,
    string Name,
    List<(string[] TagKeys, double[]? Bounds)> Points
)
{
    // The filtered tag keys of each exported exemplar.
    public List<string[]> Exemplars { get; init; } = [];

    // The trace id of each exported exemplar.
    public List<string> ExemplarTraceIds { get; init; } = [];
}

// AddTasselliObservability with capturing exporters registered after it, so
// they see what the Tasselli processor and views leave.
internal sealed class TelemetryProbe : IDisposable
{
    private readonly IHost host;
    private readonly ConcurrentQueue<SpanSnapshot> spans = new();
    private readonly ConcurrentQueue<MetricSnapshot> metrics = new();
    private readonly ConcurrentQueue<MetricSnapshot> redactedMetrics = new();

    public IReadOnlyCollection<SpanSnapshot> Spans => spans;

    // What both meter providers export.
    public IReadOnlyCollection<MetricSnapshot> Metrics =>
        [.. metrics, .. redactedMetrics];

    public IReadOnlyCollection<MetricSnapshot> MainMetrics => metrics;

    // What the provider of the metrics whose views drop tags exports.
    public IReadOnlyCollection<MetricSnapshot> RedactedMetrics =>
        redactedMetrics;

    public TelemetryProbe(
        Action<ObservabilityOptions> configure,
        params string[] extraSources
    )
        : this(configure, null, extraSources) { }

    // meters runs after AddTasselliObservability, as a host's own
    // WithMetrics would.
    public TelemetryProbe(
        Action<ObservabilityOptions> configure,
        Action<MeterProviderBuilder>? meters,
        params string[] extraSources
    )
        : this(configure, meters, true, extraSources) { }

    // Without redactedProvider the provider of the redacted metrics has no
    // reader and is not built, as when OTLP metrics export is off.
    public TelemetryProbe(
        Action<ObservabilityOptions> configure,
        Action<MeterProviderBuilder>? meters,
        bool redactedProvider,
        params string[] extraSources
    )
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.AddTasselliObservability(options =>
        {
            options.ServiceName = "database-fixture";
            options.EnableConsoleSink = false;
            configure(options);
        });
        builder.Services.ConfigureOpenTelemetryTracerProvider(tracing =>
            tracing
                .AddSource(extraSources)
                .AddProcessor(
                    new SimpleActivityExportProcessor(new SpanExporter(spans))
                )
        );
        if (meters is not null)
        {
            builder.Services.ConfigureOpenTelemetryMeterProvider(meters);
        }
        builder.Services.ConfigureOpenTelemetryMeterProvider(provider =>
            provider.AddReader(
                new BaseExportingMetricReader(new MetricExporter(metrics))
            )
        );
        if (redactedProvider)
        {
            builder.Services.AddSingleton(
                new RedactedMetricsReader(() =>
                    new BaseExportingMetricReader(
                        new MetricExporter(redactedMetrics)
                    )
                )
            );
        }
        host = builder.Build();
        _ = host.Services.GetRequiredService<MeterProvider>();
        _ = host.Services.GetRequiredService<TracerProvider>();
    }

    public void Clear()
    {
        spans.Clear();
        metrics.Clear();
        redactedMetrics.Clear();
    }

    public void Flush()
    {
        host.Services.GetRequiredService<TracerProvider>().ForceFlush();
        host.Services.GetRequiredService<MeterProvider>().ForceFlush();
        host.Services.GetRequiredService<RedactedMeterProvider>()
            .Provider?.ForceFlush();
    }

    public void Dispose() => host.Dispose();

    private sealed class SpanExporter(ConcurrentQueue<SpanSnapshot> sink)
        : BaseExporter<Activity>
    {
        public override ExportResult Export(in Batch<Activity> batch)
        {
            foreach (Activity activity in batch)
            {
                sink.Enqueue(SpanSnapshot.Of(activity));
            }
            return ExportResult.Success;
        }
    }

    private sealed class MetricExporter(ConcurrentQueue<MetricSnapshot> sink)
        : BaseExporter<Metric>
    {
        public override ExportResult Export(in Batch<Metric> batch)
        {
            foreach (Metric metric in batch)
            {
                var points = new List<(string[], double[]?)>();
                var exemplars = new List<string[]>();
                var traceIds = new List<string>();
                foreach (MetricPoint point in metric.GetMetricPoints())
                {
                    if (
                        point.TryGetExemplars(
                            out ReadOnlyExemplarCollection found
                        )
                    )
                    {
                        foreach (Exemplar exemplar in found)
                        {
                            var filtered = new List<string>();
                            foreach (
                                KeyValuePair<
                                    string,
                                    object?
                                > tag in exemplar.FilteredTags
                            )
                            {
                                filtered.Add(tag.Key);
                            }
                            exemplars.Add([.. filtered]);
                            traceIds.Add(exemplar.TraceId.ToHexString());
                        }
                    }
                    var keys = new List<string>();
                    foreach (KeyValuePair<string, object?> tag in point.Tags)
                    {
                        keys.Add(tag.Key);
                    }
                    double[]? bounds = null;
                    if (metric.MetricType == MetricType.Histogram)
                    {
                        var list = new List<double>();
                        foreach (
                            HistogramBucket bucket in point.GetHistogramBuckets()
                        )
                        {
                            list.Add(bucket.ExplicitBound);
                        }
                        bounds = [.. list];
                    }
                    points.Add(([.. keys], bounds));
                }
                sink.Enqueue(
                    new MetricSnapshot(metric.MeterName, metric.Name, points)
                    {
                        Exemplars = exemplars,
                        ExemplarTraceIds = traceIds,
                    }
                );
            }
            return ExportResult.Success;
        }
    }
}

// Environment variables a test sets, restored on dispose. The tests that use
// it run alone.
internal sealed class EnvironmentScope : IDisposable
{
    private readonly Dictionary<string, string?> previous = [];

    public EnvironmentScope(params (string Name, string? Value)[] values)
    {
        foreach ((string name, string? value) in values)
        {
            previous[name] = Environment.GetEnvironmentVariable(name);
            Environment.SetEnvironmentVariable(name, value);
        }
    }

    public void Dispose()
    {
        foreach (KeyValuePair<string, string?> value in previous)
        {
            Environment.SetEnvironmentVariable(value.Key, value.Value);
        }
    }
}
