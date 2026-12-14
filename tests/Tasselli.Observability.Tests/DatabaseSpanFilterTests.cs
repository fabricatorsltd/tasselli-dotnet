using System.Diagnostics;
using System.Diagnostics.Metrics;
using Tasselli.Observability;

namespace Tasselli.Integrations.Tests;

// The driver span filter, the metric views and the option checks, with no
// database: a fake driver emits what a real one could.
[Collection(TelemetryRegistrationCollection.Name)]
public sealed class DatabaseSpanFilterTests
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

    private static readonly string[] Dropped =
    [
        "db.statement",
        "db.query.text",
        "db.query.summary",
        "db.user",
        "db.name",
        "db.namespace",
        "db.connection_string",
        "db.query.parameter.id",
        "db.response.returned_rows",
        "db.npgsql.data_source",
        "invented.tag",
    ];

    [Fact]
    public void ADriverSpanKeepsOnlyAllowlistedTags()
    {
        using var source = new ActivitySource("Test.Driver");
        using var probe = new TelemetryProbe(options =>
            options.AdditionalDatabaseSources.Add("Test.Driver")
        );
        using (Activity span = Start(source, "SELECT * FROM users WHERE x"))
        {
            foreach (string key in Allowed.Concat(Dropped))
            {
                span.SetTag(key, "secret-" + key);
            }
            span.SetTag("db.operation.name", "SELECT");
            span.SetTag("db.collection.name", "users");
        }
        probe.Flush();
        SpanSnapshot exported = Assert.Single(probe.Spans);
        Assert.Equal(
            Allowed.Order(StringComparer.Ordinal),
            exported.Tags.Keys.Order(StringComparer.Ordinal)
        );
        Assert.Equal("SELECT users", exported.Name);
        Assert.DoesNotContain(exported.Strings(), x =>
            x.Contains("FROM", StringComparison.Ordinal)
        );
    }

    [Theory]
    [InlineData("event")]
    [InlineData("tag")]
    [InlineData("description-tag")]
    [InlineData("status")]
    public void AFailedDriverSpanIsNotExported(string how)
    {
        using var source = new ActivitySource("Test.Driver");
        using var probe = new TelemetryProbe(options =>
            options.AdditionalDatabaseSources.Add("Test.Driver")
        );
        using (Activity span = Start(source, "q"))
        {
            span.SetTag("db.system.name", "other");
            switch (how)
            {
                case "event":
                    span.AddEvent(new ActivityEvent("exception"));
                    break;
                case "tag":
                    span.SetTag("exception.message", "bad value 'secret'");
                    break;
                case "description-tag":
                    span.SetTag("otel.status_description", "bad 'secret'");
                    break;
                default:
                    span.SetStatus(ActivityStatusCode.Error, "bad 'secret'");
                    break;
            }
        }
        probe.Flush();
        Assert.Empty(probe.Spans);
    }

    [Fact]
    public void ASpanWithoutDatabaseTagsFromAnotherSourceIsUntouched()
    {
        using var driver = new ActivitySource("Test.Driver");
        using var other = new ActivitySource("Test.Other");
        using var probe = new TelemetryProbe(
            options => options.AdditionalDatabaseSources.Add("Test.Driver"),
            "Test.Other"
        );
        using (Activity span = Start(other, "work"))
        {
            span.SetTag("custom", "value");
            span.SetStatus(ActivityStatusCode.Error, "kept");
        }
        using (Activity span = Start(other, "queried"))
        {
            span.SetTag("db.statement", "SELECT secret");
            span.SetTag("db.system", "mssql");
        }
        probe.Flush();
        SpanSnapshot plain = Assert.Single(probe.Spans, x =>
            x.Source == "Test.Other" && x.Tags.ContainsKey("custom")
        );
        Assert.Equal("work", plain.Name);
        Assert.Equal("kept", plain.StatusDescription);
        SpanSnapshot database = Assert.Single(probe.Spans, x =>
            x.Tags.ContainsKey("db.system")
        );
        Assert.Equal("mssql", database.Name);
        Assert.False(database.Tags.ContainsKey("db.statement"));
    }

    [Fact]
    public void ASpanWithNoDatabaseFieldsIsNamedDatabase()
    {
        using var source = new ActivitySource("Test.Driver");
        using var probe = new TelemetryProbe(options =>
            options.AdditionalDatabaseSources.Add("Test.Driver")
        );
        using (Start(source, "SELECT secret")) { }
        probe.Flush();
        Assert.Equal("database", Assert.Single(probe.Spans).Name);
    }

    [Fact]
    public void AdditionalSourcesAreSubscribed()
    {
        using var source = new ActivitySource("Test.Subscribed");
        Assert.False(source.HasListeners());
        using var probe = new TelemetryProbe(options =>
            options.AdditionalDatabaseSources.Add("Test.Subscribed")
        );
        Assert.True(source.HasListeners());
    }

    [Fact]
    public void DriverInstrumentsKeepOnlyAllowlistedTagsAndTheirBuckets()
    {
        using var meter = new Meter("Test.DriverMeter");
        Histogram<double> duration = meter.CreateHistogram(
            "test.duration",
            "s",
            "d",
            tags: null,
            advice: new InstrumentAdvice<double>
            {
                HistogramBucketBoundaries = [0.5, 1, 2],
            }
        );
        Counter<long> count = meter.CreateCounter<long>("test.count");
        using var probe = new TelemetryProbe(options =>
            options.AdditionalDatabaseMeters.Add("Test.DriverMeter")
        );
        var tags = new TagList
        {
            { "db.system.name", "x" },
            { "db.client.connection.pool.name", "pool" },
            { "db.client.connection.state", "idle" },
            { "server.address", "host" },
            { "secret", "s" },
        };
        duration.Record(1.5, tags);
        count.Add(1, tags);
        probe.Flush();
        string[] expected =
        [
            "db.client.connection.state",
            "db.system.name",
            "server.address",
        ];
        Assert.Equal(
            2,
            probe.Metrics.Count(x => x.Meter == "Test.DriverMeter")
        );
        foreach (
            MetricSnapshot metric in probe.Metrics.Where(x =>
                x.Meter == "Test.DriverMeter"
            )
        )
        {
            Assert.Equal(
                expected,
                Assert
                    .Single(metric.Points)
                    .TagKeys.Order(StringComparer.Ordinal)
            );
        }
        double[] bounds = Assert
            .Single(probe.Metrics, x => x.Name == "test.duration")
            .Points[0]
            .Bounds!;
        Assert.Equal([0.5, 1, 2], bounds.Where(x => !double.IsInfinity(x)));
    }

    // OpenTelemetry subscribes a source or meter whatever the case of its
    // name, so the filter and the views must match the same way. The span
    // has no db.* tag, so only its source makes it a database span.
    [Theory]
    [InlineData("Test.Driver", "test.driver")]
    [InlineData("NPGSQL", null)]
    public void ANameInAnotherCaseIsStillFiltered(
        string name,
        string? additional
    )
    {
        using var source = new ActivitySource(name);
        using var meter = new Meter(name);
        Counter<long> count = meter.CreateCounter<long>("test.case.count");
        using var probe = new TelemetryProbe(options =>
        {
            if (additional is null)
            {
                options.DatabaseProviders = DatabaseProviderTelemetry.Npgsql;
            }
            else
            {
                options.AdditionalDatabaseSources.Add(additional);
                options.AdditionalDatabaseMeters.Add(additional);
            }
        });
        string spanId;
        using (Activity span = Start(source, "SELECT secret"))
        {
            span.SetTag("invented.tag", "secret");
            spanId = span.SpanId.ToString();
        }
        count.Add(
            1,
            new TagList { { "server.address", "host" }, { "secret", "s" } }
        );
        probe.Flush();
        SpanSnapshot exported = Assert.Single(probe.Spans, x =>
            x.SpanId == spanId
        );
        Assert.Empty(exported.Tags);
        Assert.Equal("database", exported.Name);
        MetricSnapshot metric = Assert.Single(probe.Metrics, x =>
            x.Name == "test.case.count"
        );
        Assert.Equal(["server.address"], Assert.Single(metric.Points).TagKeys);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("x201")]
    [InlineData("*")]
    [InlineData("Npgsql*")]
    [InlineData("Test.Driver?")]
    public void AnInvalidAdditionalNameThrows(string name)
    {
        if (name == "x201")
        {
            name = new string('x', 201);
        }
        Assert.Throws<ArgumentException>(() =>
            Build(options => options.AdditionalDatabaseSources.Add(name))
        );
        Assert.Throws<ArgumentException>(() =>
            Build(options => options.AdditionalDatabaseMeters.Add(name))
        );
    }

    [Fact]
    public void AnUnknownProviderFlagThrows() =>
        Assert.Throws<ArgumentException>(() =>
            Build(options =>
                options.DatabaseProviders = (DatabaseProviderTelemetry)64
            )
        );

    [Fact]
    public void ANameOf200CharactersIsAccepted() =>
        Build(options =>
            options.AdditionalDatabaseSources.Add(new string('x', 200))
        );

    private static void Build(Action<ObservabilityOptions> configure)
    {
        using var probe = new TelemetryProbe(configure);
    }

    private static Activity Start(ActivitySource source, string name)
    {
        // A root span: nothing from the test host leaks in.
        Activity.Current = null;
        return source.StartActivity(name, ActivityKind.Client)
            ?? throw new InvalidOperationException(
                "The source has no listener."
            );
    }
}
