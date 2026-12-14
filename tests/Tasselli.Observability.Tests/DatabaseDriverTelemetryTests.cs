using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Observability;
using Tasselli.Observability.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Driver spans and metrics of the test server's provider, through
// AddTasselliObservability, on PostgreSQL (Npgsql) or SQL Server (SqlClient).
[Collection(TelemetryRegistrationCollection.Name)]
public sealed class DatabaseDriverTelemetryTests
{
    private static readonly string[] Allowed =
    [
        "db.system.name",
        "db.system",
        "db.operation.name",
        "db.operation",
        "db.collection.name",
        "db.response.status_code",
        "db.operation.batch.size",
        "server.address",
        "server.port",
        "error.type",
    ];

    private static string DriverSource =>
        TestServer.UsesSqlServer
            ? "OpenTelemetry.Instrumentation.SqlClient"
            : "Npgsql";

    private static DatabaseProviderTelemetry Providers =>
        TestServer.UsesSqlServer
            ? DatabaseProviderTelemetry.SqlClient
            : DatabaseProviderTelemetry.Npgsql;

    [Fact]
    public async Task SqliteHasNoDriverSpans()
    {
        await using var database = ProbeDatabase.Sqlite();
        await using ProbeContext db = await database.SeedAsync();
        using var probe = new TelemetryProbe(options =>
        {
            options.IncludeDatabaseTraces = true;
            options.DatabaseProviders =
                DatabaseProviderTelemetry.Npgsql
                | DatabaseProviderTelemetry.SqlClient;
        });
        _ = await db.Items.ToListAsync();
        probe.Flush();
        SpanSnapshot span = Assert.Single(probe.Spans);
        Assert.Equal(ObservabilityRegistration.DatabaseSourceName, span.Source);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public Task DriverSpansNestUnderTheCommandSpanWithAllowedTags() =>
        DriverSpansKeepOnlyAllowedTags([]);

    // Two interceptors make EF Core await the Executing events in a
    // composite; the driver spans must still nest.
    [PostgresFact, Trait("Category", "Postgres")]
    public Task DriverSpansNestUnderTheCommandSpanWithAnotherInterceptor() =>
        DriverSpansKeepOnlyAllowedTags([], new RequestTimingDbInterceptor());

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task SqlClientSwitchesAndConventionsStillKeepOnlyAllowedTags()
    {
        if (!TestServer.UsesSqlServer)
        {
            return;
        }
        foreach (
            string? convention in new string?[]
            {
                null,
                "database",
                "database/dup",
            }
        )
        {
            await DriverSpansKeepOnlyAllowedTags([
                (
                    "OTEL_DOTNET_EXPERIMENTAL_SQLCLIENT_ENABLE_TRACE_DB_QUERY_PARAMETERS",
                    "true"
                ),
                (
                    "OTEL_DOTNET_EXPERIMENTAL_SQLCLIENT_ENABLE_RECORD_RETURNED_ROWS",
                    "true"
                ),
                (
                    "OTEL_DOTNET_EXPERIMENTAL_SQLCLIENT_ENABLE_TRACE_CONTEXT_PROPAGATION",
                    "true"
                ),
                ("OTEL_SEMCONV_STABILITY_OPT_IN", convention),
            ]);
        }
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task NpgsqlConventionsStillKeepOnlyAllowedTags()
    {
        if (TestServer.UsesSqlServer)
        {
            return;
        }
        foreach (
            string? convention in new string?[]
            {
                null,
                "database",
                "database/dup",
            }
        )
        {
            await DriverSpansKeepOnlyAllowedTags([
                ("OTEL_SEMCONV_STABILITY_OPT_IN", convention),
            ]);
        }
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task AFailedDriverSpanIsNotExportedButTheCommandSpanShowsIt()
    {
        await using var database = ProbeDatabase.Server();
        await using ProbeContext db = await database.SeedAsync();
        using var probe = new TelemetryProbe(options =>
        {
            options.IncludeDatabaseTraces = true;
            options.DatabaseProviders = Providers;
        });
        await Assert.ThrowsAnyAsync<Exception>(() =>
            db.Database.ExecuteSqlRawAsync(database.FailingSql)
        );
        Assert.ThrowsAny<Exception>(() =>
            db.Database.ExecuteSqlRaw(database.FailingSql)
        );
        probe.Flush();
        Assert.DoesNotContain(probe.Spans, x => x.Source == DriverSource);
        Assert.Equal(
            2,
            probe.Spans.Count(x =>
                x.Source == ObservabilityRegistration.DatabaseSourceName
                && x.Status == ActivityStatusCode.Error
                && (string?)x.Tags["error.type"] == database.ExceptionType
            )
        );
        Assert.DoesNotContain(probe.Spans.SelectMany(x => x.Strings()), x =>
            x.Contains(ProbeDatabase.Secret, StringComparison.Ordinal)
        );
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task TheEfCoreMeterAndDriverMetricsKeepOnlyAllowedTags()
    {
        await using var database = ProbeDatabase.Server();
        await using ProbeContext db = await database.SeedAsync();
        using var probe = new TelemetryProbe(options =>
        {
            options.IncludeDatabaseMetrics = true;
            options.DatabaseProviders = Providers;
        });
        _ = await db.Items.ToListAsync();
        db.Items.Add(new ProbeItem { Name = "m" });
        await db.SaveChangesAsync();
        probe.Flush();
        string[] names =
        [
            .. probe
                .Metrics.Where(x => x.Meter == "Microsoft.EntityFrameworkCore")
                .Select(x => x.Name)
                .Order(StringComparer.Ordinal),
        ];
        Assert.Contains("microsoft.entityframeworkcore.queries", names);
        Assert.Contains("microsoft.entityframeworkcore.savechanges", names);
        MetricSnapshot[] driver =
        [
            .. probe.Metrics.Where(x => x.Meter == DriverSource),
        ];
        Assert.NotEmpty(driver);
        string[] allowed = [.. Allowed, "db.client.connection.state"];
        foreach (MetricSnapshot metric in driver)
        {
            foreach ((string[] keys, _) in metric.Points)
            {
                Assert.All(keys, key => Assert.Contains(key, allowed));
            }
        }
        Console.WriteLine(
            "EFMETRICS "
                + string.Join(
                    "; ",
                    probe
                        .Metrics.Where(x =>
                            x.Meter == "Microsoft.EntityFrameworkCore"
                        )
                        .Select(x =>
                            x.Name
                            + " tags=["
                            + string.Join(
                                ",",
                                x.Points.SelectMany(p => p.TagKeys)
                                    .Distinct()
                                    .Order(StringComparer.Ordinal)
                            )
                            + "] buckets="
                            + string.Join(
                                "|",
                                x.Points.Select(p =>
                                    p.Bounds is null
                                        ? "-"
                                        : string.Join(",", p.Bounds)
                                )
                            )
                        )
                )
        );
        Console.WriteLine(
            "DRIVERMETRICS "
                + string.Join(
                    "; ",
                    driver.Select(x =>
                        x.Name
                        + " tags=["
                        + string.Join(
                            ",",
                            x.Points.SelectMany(p => p.TagKeys)
                                .Distinct()
                                .Order(StringComparer.Ordinal)
                        )
                        + "]"
                    )
                )
        );
    }

    private static async Task DriverSpansKeepOnlyAllowedTags(
        (string Name, string? Value)[] environment,
        params IInterceptor[] interceptors
    )
    {
        await using var database = ProbeDatabase.Server();
        await using ProbeContext db = await database.SeedAsync(interceptors);
        using var variables = new EnvironmentScope(environment);
        using var probe = new TelemetryProbe(options =>
        {
            options.IncludeDatabaseTraces = true;
            options.DatabaseProviders = Providers;
        });
        _ = await db
            .Items.Where(x => x.Name == ProbeDatabase.Secret)
            .ToListAsync();
        _ = db.Items.Where(x => x.Name == ProbeDatabase.Secret).ToList();
        db.Items.Add(new ProbeItem { Name = ProbeDatabase.Secret });
        await db.SaveChangesAsync();
        await db.Items.ExecuteUpdateAsync(x =>
            x.SetProperty(i => i.Name, ProbeDatabase.Secret)
        );
        probe.Flush();
        SpanSnapshot[] driver =
        [
            .. probe.Spans.Where(x => x.Source == DriverSource),
        ];
        SpanSnapshot[] commands =
        [
            .. probe.Spans.Where(x =>
                x.Source == ObservabilityRegistration.DatabaseSourceName
            ),
        ];
        Assert.NotEmpty(driver);
        Assert.Equal(4, commands.Length);
        foreach (SpanSnapshot span in driver)
        {
            Assert.All(span.Tags.Keys, key => Assert.Contains(key, Allowed));
            Assert.DoesNotContain("exception", span.Events);
            Assert.Null(span.StatusDescription);
            Assert.DoesNotContain(span.Strings(), x =>
                x.Contains(ProbeDatabase.Secret, StringComparison.Ordinal)
            );
            Assert.Contains(commands, x => x.SpanId == span.ParentSpanId);
        }
        Assert.DoesNotContain(probe.Spans.SelectMany(x => x.Strings()), x =>
            x.Contains(ProbeDatabase.Secret, StringComparison.Ordinal)
        );
        Console.WriteLine(
            "DRIVEREVENTS "
                + string.Join(",", driver.SelectMany(x => x.Events).Distinct())
        );
    }
}
