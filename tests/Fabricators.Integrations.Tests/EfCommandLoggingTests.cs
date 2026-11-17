using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using Fabricators.Observability;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Serilog.Core;
using Serilog.Events;

namespace Fabricators.Integrations.Tests;

[Collection("Process-wide Serilog")]
public sealed class EfCommandLoggingTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void HostingFailuresAreRetainedAndRawRequestEventsRequireOptIn(
        bool rawRequests
    )
    {
        var sink = new CaptureSink();
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.AddFoundationObservability(
            options =>
            {
                options.ServiceName = "startup-fixture";
                options.EnableConsoleSink = false;
                options.IncludeFrameworkRequestLogs = rawRequests;
            },
            logger => logger.WriteTo.Sink(sink)
        );
        using IHost host = builder.Build();
        ILogger logger = host
            .Services.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Microsoft.AspNetCore.Hosting.Diagnostics");
        if (logger.IsEnabled(LogLevel.Information))
        {
            logger.LogInformation(
                "Request starting {Url}",
                "/private?token=test"
            );
        }
        var failure = new InvalidOperationException("Startup fixture failure");
        logger.LogCritical(
            new EventId(6, "ApplicationStartupException"),
            failure,
            "Application startup exception"
        );
        LogEvent retained = Assert.Single(sink.Events, value =>
            value.Level == LogEventLevel.Fatal
        );
        Assert.Same(failure, retained.Exception);
        Assert.Equal(LogEventLevel.Fatal, retained.Level);
        Assert.Equal(rawRequests ? 2 : 1, sink.Events.Count);
    }

    [Fact]
    public async Task FailedRealCommandsKeepSqlContextWithDefaultEfParameterRedaction()
    {
        var sink = new CaptureSink();
        HostApplicationBuilder builder = Host.CreateApplicationBuilder();
        builder.AddFoundationObservability(
            options =>
            {
                options.ServiceName = "ef-command-failure-fixture";
                options.EnableConsoleSink = false;
            },
            logger => logger.WriteTo.Sink(sink)
        );
        using IHost host = builder.Build();
        await using var connection = new SqliteConnection(
            "DataSource=:memory:"
        );
        await connection.OpenAsync();
        DbContextOptions<DbContext> options =
            new DbContextOptionsBuilder<DbContext>()
                .UseSqlite(connection)
                .UseLoggerFactory(
                    host.Services.GetRequiredService<ILoggerFactory>()
                )
                .Options;
        await using var db = new DbContext(options);
        await db.Database.ExecuteSqlRawAsync("SELECT 1");
        using var activity = new Activity("failed-query");
        activity.SetIdFormat(ActivityIdFormat.W3C);
        activity.Start();
        const string privateValue = "synthetic-secret-must-remain-redacted";
        await Assert.ThrowsAsync<SqliteException>(() =>
            db.Database.ExecuteSqlInterpolatedAsync(
                $"SELECT {privateValue} FROM missing_failure_fixture"
            )
        );
        LogEvent command = Assert.Single(sink.Events, value =>
            value.Level == LogEventLevel.Error
            && value.Properties.TryGetValue(
                "SourceContext",
                out LogEventPropertyValue? category
            )
            && category
                .ToString()
                .Contains("Database.Command", StringComparison.Ordinal)
        );
        Assert.Contains(
            "Failed executing DbCommand",
            command.RenderMessage(CultureInfo.InvariantCulture)
        );
        Assert.Contains(
            "missing_failure_fixture",
            command.RenderMessage(CultureInfo.InvariantCulture)
        );
        Assert.Contains(
            "@p0",
            command.RenderMessage(CultureInfo.InvariantCulture)
        );
        Assert.DoesNotContain(
            privateValue,
            command.RenderMessage(CultureInfo.InvariantCulture)
        );
        Assert.Equal(
            activity.TraceId.ToString(),
            ((ScalarValue)command.Properties["TraceId"]).Value
        );
        Assert.DoesNotContain(sink.Events, value =>
            value.Level < LogEventLevel.Error
            && value.Properties.TryGetValue(
                "SourceContext",
                out LogEventPropertyValue? category
            )
            && category
                .ToString()
                .Contains("Database.Command", StringComparison.Ordinal)
        );
    }

    private sealed class CaptureSink : ILogEventSink
    {
        public ConcurrentQueue<LogEvent> Events { get; } = new();

        public void Emit(LogEvent logEvent) => Events.Enqueue(logEvent);
    }
}
